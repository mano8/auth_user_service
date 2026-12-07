"""The one lock order, and fresh actors for privileged mutations (S1D, N89).

A dependency check is check-then-act: a request can pass ``CurrentUserFresh``,
pause, and resume after its actor was reset, remediated, or demoted. So every
sensitive route that persists something re-decides **inside the transaction
it commits**, on locked rows, through :func:`lock_fresh_actor`:

1. the singleton ``security_policy`` row, ``FOR UPDATE``, when the mutation can
   change the active canonical-superuser set (3.5.3);
2. **every user row** the transaction needs — the actor and its targets — in
   **one statement, ordered by id** (``SELECT … WHERE id IN (…) ORDER BY id FOR
   UPDATE``), refreshed from the database;
3. the actor's freshness, re-applied on that locked row: in ``stateful`` and
   ``hybrid`` the token's session row is read with a locking read (so
   MySQL/MariaDB ``REPEATABLE READ`` sees the latest commit), in ``stateless``
   its ``gen`` is compared.

This is **the one lock order** for the service: account job row (Wave 2) →
policy row (when needed) → user rows in ascending id, in one statement → the
rows below them (sessions, API keys, outbox). It generalizes the former
policy → single-user rule of ``role_admin``.

**Where the transaction starts (S1E, N78).** On MySQL/MariaDB ``REPEATABLE
READ`` the first plain read fixes the transaction's snapshot, and a request has
already read (its dependencies) before it gets here. A later plain read, such as
the API-key count, would then miss what committed while the request waited for
the lock, and MariaDB's snapshot isolation aborts a locking read of such a row
(``1020``). A mutation that creates or revokes API keys therefore passes
``from_new_snapshot=True``: the read-only transaction is ended first, so the
next one starts at the lock. It discards anything pending and releases any lock
already held, so it is only for a caller that has written and locked nothing.

The locked actor's current ``role``, ``is_superuser`` and ``is_active`` then
replace the token's claims for every authorization decision in that
transaction (the role matrix, self-promotion, the last-superuser rule, and the
audit ``actor_role``). A stale actor raises
:class:`~auth_user_service.services.freshness.StaleCredential` before anything
is written. Routes that only revoke (admin session and key revocation) are
exempt: a stale actor can only remove access there.

**Every session writer holds the owner's lock (S1F, N98).** Password login, the
Google callback, refresh, logout, the credential and role events, remediation,
deletion, and session expiry all lock the owner's user row in this order before
they read or write ``client_session``. Login and the expired-session purge get
the lock through :func:`lock_session_owner`, whose :class:`LockedOwner` the
session writers demand: :func:`require_locked_owner` refuses an owner that was
not locked in the session's **current** transaction, so a caller that skipped
the lock, or whose lock a commit already released, fails before it writes.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import SessionTransaction
from sqlmodel import Session, col, select

from auth_sdk_m8.authorization import has_superuser_privileges

from auth_user_service.db_models.security_policy import (
    SUPERUSER_SET_POLICY_KEY,
    SecurityPolicy,
)
from auth_user_service.db_models.users import User
from auth_user_service.services.freshness import (
    StaleCredential,
    TokenEvidence,
    principal_is_fresh,
)


class ActorNotAuthorized(Exception):
    """The locked actor row does not hold the privilege the mutation needs.

    The token's claims passed the route guard, but the stored account no
    longer does (a forced row, a demotion). Mapped to ``403``; nothing is
    written.
    """


#: The one client-facing detail for an under-privileged actor (``403``).
NOT_ENOUGH_PRIVILEGES_DETAIL = "The user doesn't have enough privileges"


@dataclass(frozen=True)
class LockedActor:
    """The rows :func:`lock_fresh_actor` holds for the rest of the transaction."""

    actor: User
    policy: Optional[SecurityPolicy] = None
    rows: dict[uuid.UUID, User] = field(default_factory=dict)

    def target(self, user_id: uuid.UUID) -> Optional[User]:
        """The locked row of *user_id*, or ``None`` when it does not exist."""
        return self.rows.get(user_id)


def acquire_superuser_set_lock(session: Session) -> SecurityPolicy:
    """Acquire the portable superuser-set mutation lock (3.5.3, step 1).

    ``SELECT ... FOR UPDATE`` on the singleton ``security_policy`` row. In
    production the Expand migration seeds that row; this defensively seeds it if
    absent (first run / unit-test metadata schema) and re-locks it, so the lock
    is always held on return. On SQLite ``FOR UPDATE`` is a no-op — the real
    contention behavior is certified on the engine matrix
    (``tests/integration/database/``, ``TEST-DB-01``).
    """
    policy = session.exec(
        select(SecurityPolicy)
        .where(col(SecurityPolicy.policy_key) == SUPERUSER_SET_POLICY_KEY)
        .with_for_update()
    ).first()
    if policy is None:
        policy = SecurityPolicy(
            policy_key=SUPERUSER_SET_POLICY_KEY,
            revision=0,
            updated_at=datetime.now(timezone.utc),
        )
        session.add(policy)
        session.flush()
        policy = session.exec(
            select(SecurityPolicy)
            .where(col(SecurityPolicy.policy_key) == SUPERUSER_SET_POLICY_KEY)
            .with_for_update()
        ).first()
    return policy  # type: ignore[return-value]


def lock_user_rows(session: Session, user_ids: Iterable[uuid.UUID]) -> list[User]:
    """Lock and refresh every row in *user_ids*, in one statement, by id.

    ``populate_existing`` reloads any instance already in the identity map, so
    a row the route loaded before the lock now holds the committed state.
    """
    ids = sorted(set(user_ids))
    return list(
        session.exec(
            select(User)
            .where(col(User.id).in_(ids))
            .order_by(col(User.id))
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()
    )


def lock_fresh_actor(
    session: Session,
    evidence: TokenEvidence,
    *,
    target_ids: Iterable[uuid.UUID] = (),
    with_policy: bool = False,
    from_new_snapshot: bool = False,
) -> LockedActor:
    """Lock the policy (when needed) and every user row, then re-decide the actor.

    Returns the locked actor and the locked target rows. Raises
    :class:`~auth_user_service.services.freshness.StaleCredential` when the
    actor's token is superseded, revoked, or stale on the locked rows, before
    anything is written. Runs inside the caller's transaction; the caller
    commits (or rolls back) and so releases every lock. With
    *from_new_snapshot* the caller's read-only transaction is rolled back first
    (see the module docstring).
    """
    if from_new_snapshot:
        session.rollback()
    policy = acquire_superuser_set_lock(session) if with_policy else None
    rows = lock_user_rows(session, [evidence.user_id, *target_ids])
    by_id = {row.id: row for row in rows}
    actor = by_id.get(evidence.user_id)
    if actor is None or not principal_is_fresh(
        session, evidence, owner=actor, lock=True
    ):
        raise StaleCredential("session_revoked")
    return LockedActor(actor=actor, policy=policy, rows=by_id)


class OwnerNotLocked(RuntimeError):
    """A session writer reached ``client_session`` without the owner's lock.

    A programming error, never a client answer: every session writer takes the
    owner's row lock first (S1F), so this only fires when a caller skipped it
    or a commit released it before the write.
    """


@dataclass(frozen=True)
class LockedOwner:
    """A session owner's row, locked in *transaction* (S1F).

    Only :func:`lock_session_owner` builds one. The lock lasts until that
    transaction ends, so :func:`require_locked_owner` checks that the session
    is still in it.
    """

    user: User
    transaction: SessionTransaction


def lock_session_owner(
    session: Session, user_id: uuid.UUID, *, from_new_snapshot: bool = False
) -> Optional[LockedOwner]:
    """Lock and refresh the owner's row before a session write; ``None`` if gone.

    With *from_new_snapshot* the caller's read-only transaction is rolled back
    first, exactly as in :func:`lock_fresh_actor`: a login has already read the
    account (its password check), which on MySQL/MariaDB ``REPEATABLE READ``
    would hide a commit made while it waited for the lock.
    """
    if from_new_snapshot:
        session.rollback()
    rows = lock_user_rows(session, [user_id])
    transaction = session.get_transaction()
    if not rows or transaction is None:
        return None
    return LockedOwner(user=rows[0], transaction=transaction)


def require_locked_owner(session: Session, owner: LockedOwner) -> User:
    """The locked owner row, or :class:`OwnerNotLocked` if the lock is not held.

    The lock is held only while the transaction that took it is the session's
    current one; a commit or rollback since then released it.
    """
    if (
        not isinstance(owner, LockedOwner)
        or session.get_transaction() is not owner.transaction
    ):
        raise OwnerNotLocked("session_owner_not_locked")
    return owner.user


def require_locked_superuser(actor: User) -> None:
    """Refuse unless the **locked** actor row is an active canonical superuser."""
    if not (
        actor.is_active and has_superuser_privileges(actor.role, actor.is_superuser)
    ):
        raise ActorNotAuthorized("not_enough_privileges")
