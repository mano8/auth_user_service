#!/usr/bin/env python
"""Audited operator command: evict sessions from the implicit Google link (S1A).

Run right after deploying the release that contains S1. S1 stops a Google
login from entering a PASSWORD account by email, but sessions obtained that way
before the upgrade stay valid until they expire, and API keys created from them
outlive them. This command revokes them exactly like a role change (generation
bump, session revocation, durable outbox effects); see
:mod:`auth_user_service.services.google_link_remediation`.

Each mode has its own confirmation token:

* ``--scope reported`` (default) — the accounts the read-only
  ``google_link_report`` lists, their sessions **and API keys**;
  ``--confirm REVOKE-GOOGLE-LINKED-SESSIONS``;
* ``--scope all-sessions`` — every account, fleet-wide, with or without a
  session (everyone signs in again), API keys kept;
  ``--confirm REVOKE-ALL-SESSIONS``;
* ``--scope all-sessions --include-api-keys`` — the same, and every API key of
  every account; ``--confirm REVOKE-ALL-SESSIONS-AND-API-KEYS``.

``reported`` is idempotent: a repeat run finds nothing left to revoke.
``all-sessions`` is safe to repeat but signs everyone out again; after an
interruption, resume with ``--after-user-id`` and the last ``last_user_id``
logged.

Logs the actor, the reason, the scope, account ids, and counts -- never email,
Google subject, token, JTI, API-key, or session-payload data.

Run::

    python -m auth_user_service.scripts.google_link_remediation \\
        --confirm REVOKE-GOOGLE-LINKED-SESSIONS --actor <who> --reason <why>
"""

from __future__ import annotations

import argparse
import logging
import uuid
from typing import List, Optional

from sqlmodel import Session

from auth_user_service.core.engine_sync import engine
from auth_user_service.services.google_link_remediation import (
    GoogleLinkRemediationController,
    RemediationResult,
    RemediationScope,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

#: CLI scope name -> (service scope, confirmation token it requires).
_SCOPES = {
    "reported": (RemediationScope.REPORTED, "REVOKE-GOOGLE-LINKED-SESSIONS"),
    "all-sessions": (RemediationScope.ALL_SESSIONS, "REVOKE-ALL-SESSIONS"),
}

#: The token ``--scope all-sessions --include-api-keys`` requires instead.
_ALL_WITH_KEYS_TOKEN = "REVOKE-ALL-SESSIONS-AND-API-KEYS"  # nosec B105 - a typed confirmation phrase, not a credential


def _parse_args(argv: Optional[List[str]]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="google_link_remediation",
        description=(
            "Revoke the sessions obtained through the implicit Google email link "
            "(audited, S1A)."
        ),
    )
    parser.add_argument(
        "--scope",
        choices=sorted(_SCOPES),
        default="reported",
        help="'reported' (the google_link_report accounts) or 'all-sessions'.",
    )
    parser.add_argument(
        "--confirm",
        required=True,
        help=(
            "Must be exactly the mode's token: "
            + ", ".join(f"{name}={token}" for name, (_, token) in _SCOPES.items())
            + f", all-sessions with --include-api-keys={_ALL_WITH_KEYS_TOKEN}."
        ),
    )
    parser.add_argument(
        "--include-api-keys",
        action="store_true",
        help=(
            "With --scope all-sessions, also revoke every API key of every "
            "account. 'reported' always revokes its accounts' keys."
        ),
    )
    parser.add_argument(
        "--after-user-id",
        type=uuid.UUID,
        default=None,
        help="Resume --scope all-sessions after this account id.",
    )
    parser.add_argument(
        "--actor", required=True, help="Who is performing the change (audit)."
    )
    parser.add_argument(
        "--reason", required=True, help="Why the change is made (audit)."
    )
    return parser.parse_args(argv)


def _log_batch(
    batch: RemediationResult, *, actor: str, reason: str, include_api_keys: bool
) -> None:
    """Log one committed batch: ids, counts, and where a resume starts."""
    logger.info(
        "security.google_link_remediation outcome=batch actor=%s reason=%s "
        "scope=%s include_api_keys=%s account_count=%d revoked_session_count=%d "
        "revoked_api_key_count=%d last_user_id=%s revoked_user_ids=%s",
        actor,
        reason,
        batch.scope.value,
        include_api_keys,
        batch.account_count,
        batch.revoked_session_count,
        batch.revoked_api_key_count,
        batch.user_ids[-1],
        [str(uid) for uid in batch.user_ids],
    )


def _log_result(
    result: RemediationResult, *, actor: str, reason: str, include_api_keys: bool
) -> None:
    """Log the completed run's actor, reason, scope, and counts."""
    logger.info(
        "security.google_link_remediation outcome=revoked actor=%s reason=%s "
        "scope=%s include_api_keys=%s account_count=%d revoked_session_count=%d "
        "revoked_api_key_count=%d",
        actor,
        reason,
        result.scope.value,
        include_api_keys,
        result.account_count,
        result.revoked_session_count,
        result.revoked_api_key_count,
    )


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point: exit ``2`` on a wrong token or a misplaced option."""
    args = _parse_args(argv)
    scope, token = _SCOPES[args.scope]
    if scope is not RemediationScope.ALL_SESSIONS and (
        args.include_api_keys or args.after_user_id is not None
    ):
        logger.error(
            "Refusing to proceed: --include-api-keys and --after-user-id need "
            "--scope all-sessions"
        )
        return 2
    if args.include_api_keys:
        token = _ALL_WITH_KEYS_TOKEN
    if args.confirm != token:
        logger.error(
            "Refusing to proceed: --scope %s%s needs --confirm exactly '%s'",
            args.scope,
            " --include-api-keys" if args.include_api_keys else "",
            token,
        )
        return 2
    # 'reported' always revokes its accounts' keys; the audit line says so.
    include_api_keys = args.include_api_keys or scope is RemediationScope.REPORTED
    audit = {
        "actor": args.actor,
        "reason": args.reason,
        "include_api_keys": include_api_keys,
    }
    with Session(engine) as session:
        result = GoogleLinkRemediationController.run(
            session,
            scope,
            include_api_keys=args.include_api_keys,
            after_user_id=args.after_user_id,
            on_batch=lambda batch: _log_batch(batch, **audit),
        )
    _log_result(result, **audit)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
