"""Fresh actors for tests of the S1D sensitive routes and locked mutations.

Every privileged mutation re-decides its actor's token under the row lock
(``lock_fresh_actor``). In the default ``stateful`` mode that needs the actor's
session row holding the token's JTI at the owner's current generation, so a
test actor is "logged in" here: a session row is added (beside any row the
test already made) and the matching evidence is returned.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlmodel import Session, col, delete, select

from auth_sdk_m8.schemas.base import AuthProviderType, RoleType

from auth_user_service.core.deps import FreshUser
from auth_user_service.db_models.sessions import ClientSession
from auth_user_service.db_models.users import User
from auth_user_service.services.actor_lock import LockedOwner, lock_session_owner
from auth_user_service.services.freshness import TokenEvidence


def login_session(session: Session, user: User) -> TokenEvidence:
    """Persist a current session row for *user*; return its token evidence."""
    now = datetime.now(timezone.utc)
    jti = str(uuid.uuid4())
    family = uuid.uuid4().hex
    session.add(
        ClientSession(
            id=str(uuid.uuid4()),
            user_id=user.id,
            provider=user.provider or AuthProviderType.PASSWORD,
            jwt_jti=jti,
            refresh_token_hash="f" * 64,
            jwt_expires_at=now + timedelta(minutes=30),
            refresh_expires_at=now + timedelta(days=7),
            revoked=False,
            auth_generation=user.auth_generation,
            session_family=family,
        )
    )
    session.commit()
    session.refresh(user)
    return TokenEvidence(
        user_id=user.id,
        jti=jti,
        generation=user.auth_generation,
        family=family,
    )


def fresh_user(session: Session, user: User) -> FreshUser:
    """The ``CurrentUserFresh`` principal of a just-logged-in *user*."""
    evidence = login_session(session, user)
    return FreshUser(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        avatar=user.avatar,
        is_active=user.is_active,
        email_verified=user.email_verified,
        is_superuser=user.is_superuser,
        role=user.role,
        token_jti=evidence.jti,
        token_generation=evidence.generation,
        token_family=evidence.family,
    )


def stale_evidence(user: User) -> TokenEvidence:
    """Evidence of a token whose session row does not exist (superseded)."""
    return TokenEvidence(
        user_id=user.id,
        jti=str(uuid.uuid4()),
        generation=user.auth_generation,
        family=uuid.uuid4().hex,
    )


def clear_other_superadmins(session: Session, keep_id: uuid.UUID) -> None:
    """Delete every SUPERADMIN except *keep_id*, with their session rows.

    Isolates the last-superuser invariant from superusers left behind by
    earlier tests on the shared test database. The unit suite's SQLite engine
    does not enforce ``ON DELETE CASCADE``, so the session rows a logged-in
    actor left behind are removed first, as the real engines' cascade would.
    """
    doomed = select(User.id).where(
        col(User.id) != keep_id, col(User.role) == RoleType.SUPERADMIN
    )
    session.exec(delete(ClientSession).where(col(ClientSession.user_id).in_(doomed)))  # type: ignore[call-overload]
    session.exec(  # type: ignore[call-overload]
        delete(User).where(
            col(User.id) != keep_id, col(User.role) == RoleType.SUPERADMIN
        )
    )
    session.flush()


def lock_owner(session: Session, user: User) -> LockedOwner:
    """Lock *user*'s row in *session*'s transaction, as every session writer must.

    ``create_client_session`` refuses an owner that was not locked in the
    current transaction (S1F); a test that writes a session row through it
    takes the lock here first.
    """
    owner = lock_session_owner(session, user.id)
    if owner is None:
        raise AssertionError(f"no user row for {user.id}")
    return owner
