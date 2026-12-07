"""Account-wide revocation shared by every authorization-state mutation.

A role or activation change, an email change, a password mutation, and the
Google-link remediation all end the same way: the user's ``auth_generation`` is
bumped, every session row is deleted, and the Redis blacklist + user-wide v2
event are enqueued as durable outbox rows in the caller's transaction (3.5.1,
3.5.2). The caller owns the commit, then counts the enqueued effects.

API keys are revoked as well when the caller says so (S1E, ``N71``): a key
planted from a stolen session must not outlive the event that evicts the thief.
The flag is **true** for a credential event (password change or set, applied
email change, ``reported`` remediation), for a deactivation (3.11), and for an
``all-sessions`` remediation run that asked for it. It is **false** for a role
change or a reactivation: a key follows its owner's current role at use.

**The caller holds the account's row lock** (``SELECT … FOR UPDATE``, in the
one lock order of ``services.actor_lock``). Key creation takes the same lock
and holds it to its commit, so the two are ordered (``N78``): a creation that
committed first is revoked here, and one that waits re-decides its token on the
bumped account and is refused.

This module depends only on the generation, session, outbox, and API-key
primitives, so the route-owned superuser-set transaction
(``services.role_admin``), the password mutation service
(``services.password``), and the remediation can compose it without an import
cycle.
"""

from dataclasses import dataclass

from sqlmodel import Session

from auth_user_service.db_models.outbox import (
    EFFECT_BLACKLIST,
    EFFECT_PUBLISH,
    RevocationOutbox,
)
from auth_user_service.db_models.users import User
from auth_user_service.services import outbox_metrics
from auth_user_service.services.api_keys import ApiKeyService
from auth_user_service.services.client_sessions import (
    RevocationTarget,
    SessionController,
)
from auth_user_service.services.generation import GenerationController
from auth_user_service.services.outbox import OutboxController


@dataclass(frozen=True)
class AccountRevocation:
    """What one account's revocation did, before the caller's commit."""

    effects: list[RevocationOutbox]
    session_count: int
    api_key_count: int


def record_enqueued_metrics(rows: list[RevocationOutbox]) -> None:
    """Count the enqueued effects by type after the transaction commits."""
    blacklist = sum(1 for row in rows if row.effect_type == EFFECT_BLACKLIST)
    outbox_metrics.record_enqueued(EFFECT_BLACKLIST, blacklist)
    outbox_metrics.record_enqueued(EFFECT_PUBLISH, len(rows) - blacklist)


def revoke_and_enqueue_authorization_change(
    session: Session, db_user: User, *, revoke_api_keys: bool
) -> AccountRevocation:
    """Bump the generation, drop the user's sessions, and enqueue the side effects.

    Records the Redis blacklist + user-wide v2 event as durable outbox rows
    committed atomically with the DB revocation; a post-commit worker drains them
    (3.5.2). This replaces the best-effort post-commit push on the role-change
    path — the database delete is already authoritative (3.5.4).

    With *revoke_api_keys* every unrevoked key of the account, issuer-local and
    audience-bound alike, is revoked in the same transaction. The caller holds
    *db_user*'s row lock (see the module docstring).
    """
    new_generation = GenerationController.bump_user_generation(db_user)
    targets: list[RevocationTarget]
    targets, session_count = SessionController.capture_and_delete_user_sessions(
        session, db_user.id
    )
    api_key_count = (
        ApiKeyService.revoke_all_user_keys_in_tx(session, db_user.id)
        if revoke_api_keys
        else 0
    )
    effects = OutboxController.enqueue_role_change_effects(
        session,
        user_id=db_user.id,
        auth_generation=new_generation,
        targets=targets,
    )
    return AccountRevocation(
        effects=effects, session_count=session_count, api_key_count=api_key_count
    )
