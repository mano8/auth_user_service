"""S1B item 4 (contract decision 9) — email and password never change together.

``PATCH /users/update/{user_id}/`` refuses an update that would change the email
**and** set a password with ``400 email_password_change_combined``, for every
actor and every target role, superusers and self-edits included. Nothing is
written: email, hash, generation, sessions, audit rows, and outbox stay as they
were. An echoed unchanged email with a password is accepted (one password
change). Email alone and password alone behave as before.

The route check is a fast fail; the authoritative check runs in
``change_user_authorization`` against the **locked, refreshed** row (N39). On
the SQLite surrogate ``FOR UPDATE`` is a no-op, but the refresh is real, so a
row changed behind the route's back is seen here; the two-connection race is
certified in Layer B (``tests/integration/database/test_credential_change_race.py``).
A ``password`` key sent to the self-service ``PATCH /profile/update/me/`` never
changes the password.
"""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from sqlmodel import Session, func, select

from auth_sdk_m8.schemas.base import AuthProviderType, RoleType

from auth_user_service.core.security import SecurityHelper
from auth_user_service.db_models.outbox import RevocationOutbox
from auth_user_service.db_models.privileged_action_audit import PrivilegedActionAudit
from auth_user_service.db_models.sessions import ClientSession
from auth_user_service.db_models.users import User, UserUpdate, UserUpdateMe
from auth_user_service.routes.profile import update_user_me
from auth_user_service.routes.users import update_current_user
from auth_user_service.services.generation import GenerationController
from auth_user_service.services.role_admin import (
    CombinedCredentialChange,
    change_user_authorization,
    reject_combined_credential_change,
)
from tests.conftest import TEST_PASSWORD
from auth_user_service.services.actor_lock import lock_fresh_actor
from tests.utils.fresh import login_session, fresh_user

pytestmark = pytest.mark.security

_NEW_PASSWORD = "Rotated!Passw0rd"


def _make_user(db_session: Session, role: RoleType) -> User:
    user = User(
        id=uuid.uuid4(),
        email=f"{role.value.lower()}_{uuid.uuid4().hex[:8]}@example.com",
        full_name="Target",
        hashed_password=SecurityHelper.get_password_hash(TEST_PASSWORD),
        provider=AuthProviderType.PASSWORD,
        is_active=True,
        email_verified=True,
        is_superuser=role == RoleType.SUPERADMIN,
        role=role,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


def _plant_session(db_session: Session, user: User) -> str:
    now = datetime.now(timezone.utc)
    jti = uuid.uuid4().hex
    db_session.add(
        ClientSession(
            user_id=user.id,
            provider=user.provider,
            jwt_jti=jti,
            refresh_token_hash="f" * 64,
            jwt_expires_at=now + timedelta(hours=1),
            refresh_expires_at=now + timedelta(days=1),
            auth_generation=user.auth_generation,
        )
    )
    db_session.commit()
    return jti


def _count(db_session: Session, model: type) -> int:
    return db_session.exec(select(func.count()).select_from(model)).one()


def _snapshot(db_session: Session, user: User) -> dict:
    db_session.refresh(user)
    return {
        "email": user.email,
        "hash": user.hashed_password,
        "generation": user.auth_generation,
        "email_verified": user.email_verified,
        "audit": _count(db_session, PrivilegedActionAudit),
        "outbox": _count(db_session, RevocationOutbox),
    }


@pytest.fixture(params=["user", "admin", "superuser", "superuser-self"])
def target_and_actor(request, db_session, superuser):
    """Every target role, plus a superuser editing themselves."""
    if request.param == "superuser-self":
        return superuser, superuser
    role = {
        "user": RoleType.USER,
        "admin": RoleType.ADMIN,
        "superuser": RoleType.SUPERADMIN,
    }[request.param]
    return _make_user(db_session, role), superuser


def test_combined_change_is_refused_and_writes_nothing(
    db_session, target_and_actor
) -> None:
    target, actor = target_and_actor
    jti = _plant_session(db_session, target)
    before = _snapshot(db_session, target)

    with pytest.raises(HTTPException) as exc:
        update_current_user(
            session=db_session,
            current_user=fresh_user(db_session, actor),
            user_id=target.id,
            user_in=UserUpdate(
                email=f"moved_{uuid.uuid4().hex[:8]}@example.com",
                password=_NEW_PASSWORD,
            ),
        )
    assert exc.value.status_code == 400
    assert exc.value.detail == "email_password_change_combined"
    db_session.rollback()

    assert _snapshot(db_session, target) == before
    assert GenerationController.decide_jti_status(db_session, jti, target.id).active


def test_echoed_email_with_password_is_one_password_change(
    db_session, target_and_actor
) -> None:
    target, actor = target_and_actor
    jti = _plant_session(db_session, target)
    before = _snapshot(db_session, target)

    result = update_current_user(
        session=db_session,
        current_user=fresh_user(db_session, actor),
        user_id=target.id,
        user_in=UserUpdate(email=target.email.upper(), password=_NEW_PASSWORD),
    )

    after = _snapshot(db_session, target)
    assert result.revocation_enqueued is True
    assert after["email"] == before["email"]
    assert after["email_verified"] is True  # not an email change
    assert after["generation"] == before["generation"] + 1
    assert SecurityHelper.verify_password(_NEW_PASSWORD, after["hash"])
    assert after["audit"] == before["audit"] + 1
    assert not GenerationController.decide_jti_status(db_session, jti, target.id).active


def test_email_alone_still_changes_and_revokes(db_session, sample_user, superuser):
    new_email = f"alone_{uuid.uuid4().hex[:8]}@example.com"
    before = _snapshot(db_session, sample_user)

    result = update_current_user(
        session=db_session,
        current_user=fresh_user(db_session, superuser),
        user_id=sample_user.id,
        user_in=UserUpdate(email=new_email),
    )

    after = _snapshot(db_session, sample_user)
    assert result.revocation_enqueued is True
    assert after["email"] == new_email and after["email_verified"] is False
    assert after["hash"] == before["hash"]
    assert after["generation"] == before["generation"] + 1


def test_password_alone_still_changes_and_revokes(db_session, sample_user, superuser):
    before = _snapshot(db_session, sample_user)

    update_current_user(
        session=db_session,
        current_user=fresh_user(db_session, superuser),
        user_id=sample_user.id,
        user_in=UserUpdate(password=_NEW_PASSWORD),
    )

    after = _snapshot(db_session, sample_user)
    assert after["email"] == before["email"]
    assert SecurityHelper.verify_password(_NEW_PASSWORD, after["hash"])
    assert after["generation"] == before["generation"] + 1


def test_route_fast_fail_runs_before_the_service(db_session, sample_user, superuser):
    """The refusal comes before any lock, write, or audit row."""
    with (
        patch("auth_user_service.routes.users.change_user_authorization") as service,
        pytest.raises(HTTPException) as exc,
    ):
        update_current_user(
            session=db_session,
            current_user=fresh_user(db_session, superuser),
            user_id=sample_user.id,
            user_in=UserUpdate(email="x_" + sample_user.email, password=_NEW_PASSWORD),
        )
    assert exc.value.status_code == 400
    service.assert_not_called()


def test_service_refusal_is_mapped_to_400_too(db_session, sample_user, superuser):
    """Without the fast fail, the authoritative service check still answers 400."""
    before = _snapshot(db_session, sample_user)
    with (
        patch("auth_user_service.routes.users.reject_combined_credential_change"),
        pytest.raises(HTTPException) as exc,
    ):
        update_current_user(
            session=db_session,
            current_user=fresh_user(db_session, superuser),
            user_id=sample_user.id,
            user_in=UserUpdate(email="y_" + sample_user.email, password=_NEW_PASSWORD),
        )
    assert exc.value.status_code == 400
    assert exc.value.detail == "email_password_change_combined"
    db_session.rollback()
    assert _snapshot(db_session, sample_user) == before


# ── authoritative under the row lock (N39) ────────────────────────────────────


def _change_behind_the_routes_back(db_session: Session, user: User, **values) -> None:
    """Write *values* to *user*'s row, leaving the loaded instance stale.

    ``synchronize_session=False`` keeps the identity-map copy as the route
    loaded it, the way a concurrent transaction's commit would.
    """
    db_session.execute(
        sa.update(User)
        .where(User.id == user.id)  # type: ignore[arg-type]
        .values(**values)
        .execution_options(synchronize_session=False)
    )


def test_locked_row_decides_against_a_stale_route_copy(
    db_session, sample_user, superuser
) -> None:
    """A concurrent email change X→Y makes "password + echoed X" combined."""
    old_email = sample_user.email
    new_email = f"concurrent_{uuid.uuid4().hex[:8]}@example.com"
    _change_behind_the_routes_back(
        db_session,
        sample_user,
        email=new_email,
        auth_generation=sample_user.auth_generation + 1,
    )
    # The identity-map instance still holds X: the route's unlocked copy.
    assert sample_user.email == old_email
    reject_combined_credential_change(
        sample_user, UserUpdate(email=old_email, password=_NEW_PASSWORD)
    )  # the fast fail passes on the stale copy

    with pytest.raises(CombinedCredentialChange):
        change_user_authorization(
            session=db_session,
            actor=login_session(db_session, superuser),
            db_user=sample_user,
            user_in=UserUpdate(email=old_email, password=_NEW_PASSWORD),
        )
    # The lock refreshed the instance from the row.
    assert sample_user.email == new_email
    db_session.rollback()


def test_generation_bump_reads_the_locked_row(db_session, sample_user, superuser):
    """A bump committed behind the route's back is not lost."""
    loaded_generation = sample_user.auth_generation
    _change_behind_the_routes_back(
        db_session, sample_user, auth_generation=loaded_generation + 1
    )
    assert sample_user.auth_generation == loaded_generation  # stale copy

    result = change_user_authorization(
        session=db_session,
        actor=login_session(db_session, superuser),
        db_user=sample_user,
        user_in=UserUpdate(password=_NEW_PASSWORD),
    )
    assert result.auth_generation == loaded_generation + 2


@pytest.mark.parametrize(
    "update",
    [
        UserUpdate(full_name="Renamed"),
        UserUpdate(email="locked@example.com"),
        UserUpdate(password=_NEW_PASSWORD),
    ],
)
def test_every_update_locks_actor_and_target(
    db_session, sample_user, superuser, update
):
    """S1D (N89) generalizes S1B's credential lock: every update persists
    something, so every one locks the actor and the target in one statement."""
    with patch(
        "auth_user_service.services.role_admin.lock_fresh_actor",
        wraps=lock_fresh_actor,
    ) as lock:
        change_user_authorization(
            session=db_session,
            actor=login_session(db_session, superuser),
            db_user=sample_user,
            user_in=update,
        )
    lock.assert_called_once()
    assert list(lock.call_args.kwargs["target_ids"]) == [sample_user.id]


# ── self-service ──────────────────────────────────────────────────────────────


def test_password_key_on_self_service_update_is_ignored(db_session, sample_user):
    """``UserUpdateMe`` has no ``password`` field: the key never changes it."""
    old_hash = sample_user.hashed_password
    generation = sample_user.auth_generation
    request = MagicMock()
    request.client.host = "203.0.113.5"
    redis = MagicMock()
    redis.eval.return_value = [1, 1]

    update_user_me(
        request=request,
        session=db_session,
        redis=redis,
        current_user=fresh_user(db_session, sample_user),
        user_in=UserUpdateMe.model_validate(
            {"full_name": "Renamed", "password": _NEW_PASSWORD}
        ),
    )

    db_session.refresh(sample_user)
    assert sample_user.hashed_password == old_hash
    assert sample_user.auth_generation == generation
    assert sample_user.full_name == "Renamed"
