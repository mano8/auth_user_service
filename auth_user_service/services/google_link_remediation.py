"""Evict the sessions obtained through the implicit Google email link (S1A, N16).

S1 closed the implicit link — a Google login no longer enters a PASSWORD
account by email — but it evicts nobody: a session and refresh token obtained
through the link before the upgrade stay valid until they expire, and an API
key created from such a session outlives both (``N71``).
:class:`GoogleLinkRemediationController` revokes them the way a role change
does: bump the owner's ``auth_generation``, delete the owner's session rows, and
enqueue the durable outbox effects (Redis blacklist per access JTI plus the
user-wide v2 session-revoked event for consumer caches), one transaction per
account, under the account's row lock.

Two scopes:

* ``reported`` — the accounts the read-only S1 report lists
  (:mod:`auth_user_service.services.google_link_report`). Their API keys are
  always revoked too. A refresh needs the account's current session row, and
  that row is the one the report reads, so every refreshable session obtained
  through the link is in scope. The report can still miss an account whose row a
  later password login overwrote; the access token obtained through the link is
  then already refused by ``jti-status`` (its row is gone) and stays wire-valid
  for stateless validation only until its own expiry. ``stateless`` keeps no
  session rows, so there the report finds nobody. Idempotent: a revoked account
  no longer holds a session row, so a repeat run finds nothing to do.
* ``all_sessions`` — **every account**, fleet-wide, for an operator who does not
  want to rely on that evidence (``N79``). Accounts that hold no session row are
  included: a ``stateless`` token holder (the bump makes its refresh and its
  sensitive routes fail) and an account that only uses API keys. Keys are
  revoked only when the run asks for it (*include_api_keys*). Accounts are
  enumerated in keyset batches by id, so an interrupted run resumes with
  *after_user_id*. A repeat is safe but signs everyone out again.

Results carry ids and counts only.
"""

import uuid
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from enum import Enum
from typing import Final, Optional

from sqlmodel import Session, col, select

from auth_user_service.db_models.users import User
from auth_user_service.services.actor_lock import lock_user_rows
from auth_user_service.services.google_link_report import GoogleLinkReportController
from auth_user_service.services.revocation import (
    AccountRevocation,
    record_enqueued_metrics,
    revoke_and_enqueue_authorization_change,
)

#: Accounts enumerated per keyset batch, and so the most a resume repeats.
DEFAULT_BATCH_SIZE: Final[int] = 500


class RemediationScope(str, Enum):
    """Which accounts a remediation run revokes."""

    REPORTED = "reported"
    ALL_SESSIONS = "all_sessions"


@dataclass(frozen=True)
class RemediationResult:
    """Accounts revoked by one run or batch, and what went with them.

    ``user_ids`` is in processing order — the database's id order, which on
    MariaDB is not the lexicographic one — so its **last** entry, not its
    greatest, is where an interrupted ``all_sessions`` run resumes.
    """

    scope: RemediationScope
    user_ids: tuple[uuid.UUID, ...]
    revoked_session_count: int
    revoked_api_key_count: int = 0

    @property
    def account_count(self) -> int:
        """Number of accounts revoked."""
        return len(self.user_ids)


#: Told what each batch committed, for the operator's audit log.
BatchObserver = Callable[[RemediationResult], None]


def _result(
    scope: RemediationScope,
    done: Iterable[tuple[uuid.UUID, AccountRevocation]],
) -> RemediationResult:
    done = list(done)
    return RemediationResult(
        scope=scope,
        user_ids=tuple(user_id for user_id, _ in done),
        revoked_session_count=sum(r.session_count for _, r in done),
        revoked_api_key_count=sum(r.api_key_count for _, r in done),
    )


def _every_account(
    session: Session, *, after_user_id: Optional[uuid.UUID], batch_size: int
) -> Iterator[list[uuid.UUID]]:
    """Every account id after *after_user_id*, in keyset batches by id.

    The read transaction is ended before a batch is handed out, so that each
    account's own transaction starts at its row lock and no read on MySQL or
    MariaDB (``REPEATABLE READ``) answers from the enumeration's snapshot.
    """
    after = after_user_id
    while True:
        statement = select(User.id).order_by(col(User.id)).limit(batch_size)
        if after is not None:
            statement = statement.where(col(User.id) > after)
        user_ids = list(session.exec(statement).all())
        session.commit()
        if not user_ids:
            return
        yield user_ids
        after = user_ids[-1]


def _reported_accounts(
    session: Session, *, batch_size: int
) -> Iterator[list[uuid.UUID]]:
    """The S1 report's accounts, batched; its read transaction ended first."""
    user_ids = list(GoogleLinkReportController.run(session).user_ids)
    session.commit()
    for start in range(0, len(user_ids), batch_size):
        yield user_ids[start : start + batch_size]


def _revoke_account(
    session: Session, user_id: uuid.UUID, *, revoke_api_keys: bool
) -> Optional[AccountRevocation]:
    """Lock, revoke, and commit one account; ``None`` when it no longer exists."""
    rows = lock_user_rows(session, [user_id])
    if not rows:
        # Deleted since it was enumerated: deletion already revoked everything.
        session.rollback()
        return None
    revocation = revoke_and_enqueue_authorization_change(
        session, rows[0], revoke_api_keys=revoke_api_keys
    )
    session.add(rows[0])
    session.commit()
    record_enqueued_metrics(revocation.effects)
    return revocation


class GoogleLinkRemediationController:
    """Service behind :mod:`auth_user_service.scripts.google_link_remediation`."""

    @staticmethod
    def run(
        session: Session,
        scope: RemediationScope,
        *,
        include_api_keys: bool = False,
        after_user_id: Optional[uuid.UUID] = None,
        batch_size: int = DEFAULT_BATCH_SIZE,
        on_batch: Optional[BatchObserver] = None,
    ) -> RemediationResult:
        """Revoke every session of the accounts in *scope*.

        *include_api_keys* and *after_user_id* apply to ``all_sessions``;
        ``reported`` always revokes its accounts' keys. *on_batch* receives what
        each batch committed — also when the batch stops on an error, so the
        operator's log names exactly the accounts already revoked.
        """
        if scope is RemediationScope.ALL_SESSIONS:
            batches = _every_account(
                session, after_user_id=after_user_id, batch_size=batch_size
            )
            revoke_api_keys = include_api_keys
        else:
            batches = _reported_accounts(session, batch_size=batch_size)
            revoke_api_keys = True

        done: list[tuple[uuid.UUID, AccountRevocation]] = []
        for batch in batches:
            committed: list[tuple[uuid.UUID, AccountRevocation]] = []
            try:
                for user_id in batch:
                    revocation = _revoke_account(
                        session, user_id, revoke_api_keys=revoke_api_keys
                    )
                    if revocation is not None:
                        committed.append((user_id, revocation))
            finally:
                if on_batch is not None and committed:
                    on_batch(_result(scope, committed))
            done.extend(committed)
        return _result(scope, done)
