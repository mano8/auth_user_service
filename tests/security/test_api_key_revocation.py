"""S1E (N71, N78, N79) — API keys die with the credential they came from.

Security invariant: *a key planted from a stolen session does not outlive the
event that evicts the thief.* A password change or set, an applied email change,
and the Google-link remediation revoke every API key of the account in the same
transaction, issuer-local and audience-bound alike; a role change keeps them. A
superseded or stale token cannot create a new one afterwards. The
``all-sessions`` remediation reaches every account, with or without a session.

These run the real routes and services against a database session. The overlap
of a creation with an event, which needs real row locks, is in
``tests/integration/database/test_api_key_revocation_race.py``.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException, Response
from sqlalchemy.pool import StaticPool
from sqlmodel import Session, SQLModel, col, create_engine, select

from auth_sdk_m8.schemas.api_key import ApiKeyIntrospectionRequest
from auth_sdk_m8.schemas.base import AuthProviderType, RoleType

from auth_user_service.core.config import settings
from auth_user_service.core.deps import (
    FreshUser,
    get_current_api_key,
    get_current_user,
    get_current_user_fresh,
)
from auth_user_service.core.security import SecurityHelper
from auth_user_service.core.session_claims import new_session_family
from auth_user_service.db_models.api_keys import ApiKey, ApiKeyCreate
from auth_user_service.db_models.sessions import ClientSession
from auth_user_service.db_models.users import User, UserUpdate, UserUpdateMe
from auth_user_service.routes.api_keys import create_api_key
from auth_user_service.routes.login import login_refresh_token
from auth_user_service.routes.private import introspect_api_key
from auth_user_service.services.auth import AuthController
from auth_user_service.services.google_link_remediation import (
    GoogleLinkRemediationController,
    RemediationResult,
    RemediationScope,
)
from auth_user_service.services.password import (
    IncorrectCurrentPassword,
    PasswordController,
)
from auth_user_service.services.profile import ProfileController
from auth_user_service.services.role_admin import change_user_authorization
from tests.conftest import TEST_PASSWORD
from tests.security._reauth import RecordingGate
from tests.utils.fresh import fresh_user, lock_owner, login_session

pytestmark = pytest.mark.security

_NEW_PASSWORD = "Rotated!Passw0rd1"
_CONSUMER = "example-api"


# ── a database of its own: the remediation reaches every account ──────────────


@pytest.fixture
def db_session() -> Iterator[Session]:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    SQLModel.metadata.create_all(engine)
    with Session(engine) as session:
        yield session
    engine.dispose()


def _make_user(session: Session, *, role: RoleType = RoleType.USER) -> User:
    user = User(
        id=uuid.uuid4(),
        email=f"s1e_{uuid.uuid4().hex[:10]}@example.com",
        full_name="S1E User",
        hashed_password=SecurityHelper.get_password_hash(TEST_PASSWORD),
        provider=AuthProviderType.PASSWORD,
        is_active=True,
        email_verified=True,
        is_superuser=role is RoleType.SUPERADMIN,
        role=role,
    )
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


@pytest.fixture
def owner(db_session) -> User:
    return _make_user(db_session)


@pytest.fixture
def admin(db_session) -> User:
    return _make_user(db_session, role=RoleType.SUPERADMIN)


# ── keys, created by the real route and used by the real consumers ────────────


@dataclass(frozen=True)
class Keys:
    """One issuer-local key and one bound to a consumer audience."""

    local: str
    bound: str


def _create(session: Session, principal: FreshUser, **body: object) -> str:
    return create_api_key(
        session=session,
        current_user=principal,
        body=ApiKeyCreate(**body),  # type: ignore[arg-type]
    ).plaintext


def _plant_keys(session: Session, user: User) -> Keys:
    with patch(
        "auth_user_service.core.consumer_registry.get_introspection_audiences",
        return_value=frozenset({_CONSUMER}),
    ):
        principal = fresh_user(session, user)
        return Keys(
            local=_create(session, principal, name="local"),
            bound=_create(session, principal, name="bound", audiences=[_CONSUMER]),
        )


def _local_use(session: Session, plaintext: str) -> bool:
    """Whether the issuer's own ``X-API-Key`` dependency admits the key."""
    try:
        get_current_api_key(
            session=session, redis=None, response=Response(), x_api_key=plaintext
        )
    except HTTPException as ex:
        assert ex.status_code == 401
        return False
    return True


def _introspected(session: Session, plaintext: str) -> bool:
    """The ``active`` answer a remote consumer gets for the key."""
    with (
        patch(
            "auth_user_service.routes.private.authenticate_private_consumer",
            return_value=_CONSUMER,
        ),
        patch("auth_user_service.routes.private._consume_introspection_antiabuse"),
        patch("auth_user_service.routes.private._handle_api_key_redis_degraded"),
    ):
        answer = asyncio.run(
            introspect_api_key(
                body=ApiKeyIntrospectionRequest(api_key=plaintext, schema_version="1"),
                request=MagicMock(),
                response=Response(),
                session=session,
                redis=None,
            )
        )
    return bool(answer.active)


def _assert_alive(session: Session, keys: Keys) -> None:
    assert _local_use(session, keys.local)
    assert _local_use(session, keys.bound)
    assert _introspected(session, keys.bound)


def _assert_revoked(session: Session, keys: Keys) -> None:
    assert not _local_use(session, keys.local)
    assert not _local_use(session, keys.bound)
    assert not _introspected(session, keys.bound)


# ── the events ────────────────────────────────────────────────────────────────


def _self_password_change(session: Session, user: User, admin: User) -> None:
    PasswordController.change_own_password(
        session,
        user,
        current_password=TEST_PASSWORD,
        new_password=_NEW_PASSWORD,
        reauth=RecordingGate(),
    )


def _self_email_change(session: Session, user: User, admin: User) -> None:
    ProfileController.update_me(
        session,
        user,
        UserUpdateMe(
            email=f"moved_{uuid.uuid4().hex[:10]}@example.com",
            current_password=TEST_PASSWORD,
        ),
        reauth=RecordingGate(),
    )


def _admin_update(session: Session, user: User, admin: User, **fields: object) -> None:
    change_user_authorization(
        session=session,
        actor=login_session(session, admin),
        db_user=user,
        user_in=UserUpdate(**fields),  # type: ignore[arg-type]
    )


def _admin_password_set(session: Session, user: User, admin: User) -> None:
    _admin_update(session, user, admin, password=_NEW_PASSWORD)


def _admin_email_change(session: Session, user: User, admin: User) -> None:
    _admin_update(
        session, user, admin, email=f"admin_{uuid.uuid4().hex[:10]}@example.com"
    )


def _admin_deactivation(session: Session, user: User, admin: User) -> None:
    _admin_update(session, user, admin, is_active=False)


def _mark_google_linked(session: Session, user: User) -> None:
    """Give *user*'s session row the evidence the S1 report reads."""
    login_session(session, user)
    row = session.exec(
        select(ClientSession).where(col(ClientSession.user_id) == user.id)
    ).first()
    assert row is not None
    row.external_access_token = "enc-access"
    session.add(row)
    session.commit()


def _reported_remediation(session: Session, user: User, admin: User) -> None:
    _mark_google_linked(session, user)
    GoogleLinkRemediationController.run(session, RemediationScope.REPORTED)


def _fleet_remediation(session: Session, user: User, admin: User) -> None:
    GoogleLinkRemediationController.run(
        session, RemediationScope.ALL_SESSIONS, include_api_keys=True
    )


_Event = Callable[[Session, User, User], None]

_REVOKING_EVENTS: list[_Event] = [
    _self_password_change,
    _self_email_change,
    _admin_password_set,
    _admin_email_change,
    _admin_deactivation,
    _reported_remediation,
    _fleet_remediation,
]


@pytest.mark.parametrize("event", _REVOKING_EVENTS)
def test_a_key_created_before_the_event_is_refused_afterwards(
    db_session, owner, admin, event: _Event
) -> None:
    keys = _plant_keys(db_session, owner)
    _assert_alive(db_session, keys)

    event(db_session, owner, admin)

    _assert_revoked(db_session, keys)


# The fleet-wide run revokes every account's keys by design.
@pytest.mark.parametrize(
    "event", [e for e in _REVOKING_EVENTS if e is not _fleet_remediation]
)
def test_the_event_leaves_other_accounts_keys_alone(
    db_session, owner, admin, event: _Event
) -> None:
    bystander = _plant_keys(db_session, _make_user(db_session))

    event(db_session, owner, admin)

    _assert_alive(db_session, bystander)


# ── what keeps the keys ───────────────────────────────────────────────────────


def _role_change(session: Session, user: User, admin: User) -> None:
    _admin_update(session, user, admin, role=RoleType.WRITER)


def _reactivation_of_an_active_account(
    session: Session, user: User, admin: User
) -> None:
    _admin_update(session, user, admin, is_active=True)


def _echoed_email(session: Session, user: User, admin: User) -> None:
    _admin_update(session, user, admin, email=user.email)


def _own_name_change(session: Session, user: User, admin: User) -> None:
    ProfileController.update_me(
        session, user, UserUpdateMe(full_name="Renamed"), reauth=RecordingGate()
    )


def _fleet_remediation_without_keys(session: Session, user: User, admin: User) -> None:
    GoogleLinkRemediationController.run(session, RemediationScope.ALL_SESSIONS)


@pytest.mark.parametrize(
    "event",
    [
        _role_change,
        _reactivation_of_an_active_account,
        _echoed_email,
        _own_name_change,
        _fleet_remediation_without_keys,
    ],
)
def test_a_non_credential_event_keeps_the_keys(
    db_session, owner, admin, event: _Event
) -> None:
    keys = _plant_keys(db_session, owner)

    event(db_session, owner, admin)

    _assert_alive(db_session, keys)


def test_a_refused_password_change_keeps_the_keys(db_session, owner) -> None:
    keys = _plant_keys(db_session, owner)

    with pytest.raises(IncorrectCurrentPassword):
        PasswordController.change_own_password(
            db_session,
            owner,
            current_password="Wrong!Passw0rd",
            new_password=_NEW_PASSWORD,
            reauth=RecordingGate(),
        )
    db_session.rollback()

    _assert_alive(db_session, keys)


# ── no key can be planted afterwards ──────────────────────────────────────────


def _issue(session: Session, user: User) -> tuple[str, str]:
    """Log *user* in as the login route does, in the configured mode."""
    family = None if settings.is_stateless else new_session_family()
    access, refresh, jti = AuthController.create_auth_tokens(
        user=user, session_family=family
    )
    if not settings.is_stateless:
        AuthController.create_auth_session(
            session=session,
            owner=lock_owner(session, user),
            jti=jti,
            refresh_token=refresh,
            session_family=family,
        )
    return access, refresh


def _sensitive_principal(session: Session, access: str) -> FreshUser:
    with (
        patch("auth_user_service.core.deps.get_redis_client", return_value=MagicMock()),
        patch("auth_user_service.core.deps.RedisSessionManager") as manager,
    ):
        manager.return_value.is_blacklisted.return_value = False
        return get_current_user_fresh(
            token=access,
            session=session,
            current_user=get_current_user(token=access, session=session),
        )


@pytest.mark.parametrize("mode", ["stateful", "hybrid", "stateless"])
@pytest.mark.parametrize("event", [_self_password_change, _admin_email_change])
def test_a_token_from_before_the_event_cannot_create_a_key(
    db_session, owner, admin, monkeypatch, mode: str, event: _Event
) -> None:
    """Refused at the dependency, and again under the lock for a held request."""
    monkeypatch.setattr(settings, "TOKEN_MODE", mode)
    access, _ = _issue(db_session, owner)
    held = _sensitive_principal(db_session, access)

    event(db_session, owner, admin)

    with pytest.raises(HTTPException) as at_dependency:
        _sensitive_principal(db_session, access)
    assert at_dependency.value.status_code == 401
    with pytest.raises(HTTPException) as under_lock:
        _create(db_session, held, name="planted")
    assert under_lock.value.status_code == 401
    db_session.rollback()
    assert db_session.exec(select(ApiKey)).all() == []


# ── all-sessions reaches every account (N79) ──────────────────────────────────


def _refresh_status(session: Session, refresh: str) -> int:
    try:
        login_refresh_token(
            request=MagicMock(),
            response=MagicMock(),
            session=session,
            redis=None,
            refresh_token=refresh,
        )
    except HTTPException as ex:
        return ex.status_code
    return 200


def test_stateless_holders_are_signed_out_without_any_session_row(
    db_session, owner, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "TOKEN_MODE", "stateless")
    access, refresh = _issue(db_session, owner)
    assert db_session.exec(select(ClientSession)).all() == []
    with patch("auth_user_service.routes.login._enforce_refresh_rate_limit"):
        assert _refresh_status(db_session, refresh) == 200
        _sensitive_principal(db_session, access)

        # The report reads session rows, so it finds nobody here.
        reported = GoogleLinkRemediationController.run(
            db_session, RemediationScope.REPORTED
        )
        assert reported.user_ids == ()

        result = GoogleLinkRemediationController.run(
            db_session, RemediationScope.ALL_SESSIONS
        )

        assert owner.id in result.user_ids
        assert _refresh_status(db_session, refresh) == 401
    with pytest.raises(HTTPException) as sensitive:
        _sensitive_principal(db_session, access)
    assert sensitive.value.status_code == 401


@pytest.mark.parametrize("include_api_keys", [False, True])
def test_a_key_only_account_is_bumped_and_loses_its_key_only_on_request(
    db_session, owner, include_api_keys: bool
) -> None:
    keys = _plant_keys(db_session, owner)
    for row in db_session.exec(select(ClientSession)).all():
        db_session.delete(row)
    db_session.commit()
    db_session.refresh(owner)
    generation = owner.auth_generation

    result = GoogleLinkRemediationController.run(
        db_session,
        RemediationScope.ALL_SESSIONS,
        include_api_keys=include_api_keys,
    )

    assert result.user_ids == (owner.id,)
    assert result.revoked_session_count == 0
    assert result.revoked_api_key_count == (2 if include_api_keys else 0)
    db_session.refresh(owner)
    assert owner.auth_generation == generation + 1
    if include_api_keys:
        _assert_revoked(db_session, keys)
    else:
        _assert_alive(db_session, keys)


def _generations(session: Session) -> dict[uuid.UUID, int]:
    session.expire_all()
    return {u.id: u.auth_generation for u in session.exec(select(User)).all()}


def test_batches_cover_every_account_once_in_id_order(db_session) -> None:
    ids = sorted(_make_user(db_session).id for _ in range(5))
    before = _generations(db_session)
    batches: list[RemediationResult] = []

    result = GoogleLinkRemediationController.run(
        db_session,
        RemediationScope.ALL_SESSIONS,
        batch_size=2,
        on_batch=batches.append,
    )

    assert result.user_ids == tuple(ids)
    assert [b.user_ids for b in batches] == [
        tuple(ids[0:2]),
        tuple(ids[2:4]),
        tuple(ids[4:]),
    ]
    assert _generations(db_session) == {uid: gen + 1 for uid, gen in before.items()}


def test_resume_continues_after_exactly_the_processed_accounts(db_session) -> None:
    ids = sorted(_make_user(db_session).id for _ in range(5))
    before = _generations(db_session)

    result = GoogleLinkRemediationController.run(
        db_session,
        RemediationScope.ALL_SESSIONS,
        after_user_id=ids[1],
        batch_size=2,
    )

    assert result.user_ids == tuple(ids[2:])
    after = _generations(db_session)
    assert [after[uid] - before[uid] for uid in ids] == [0, 0, 1, 1, 1]


def test_an_interrupted_batch_reports_the_accounts_it_committed(db_session) -> None:
    ids = sorted(_make_user(db_session).id for _ in range(3))
    batches: list[RemediationResult] = []
    real = GoogleLinkRemediationController.run.__globals__["_revoke_account"]

    def fail_on_the_third(session, user_id, **kwargs):
        if user_id == ids[2]:
            raise RuntimeError("database went away")
        return real(session, user_id, **kwargs)

    with (
        patch(
            "auth_user_service.services.google_link_remediation._revoke_account",
            fail_on_the_third,
        ),
        pytest.raises(RuntimeError),
    ):
        GoogleLinkRemediationController.run(
            db_session, RemediationScope.ALL_SESSIONS, on_batch=batches.append
        )

    assert [b.user_ids for b in batches] == [tuple(ids[:2])]


def test_an_account_deleted_since_enumeration_is_skipped(db_session) -> None:
    ids = sorted(_make_user(db_session).id for _ in range(3))

    def delete_the_middle_after_the_first_batch(batch: RemediationResult) -> None:
        if batch.user_ids == (ids[0],):
            doomed = db_session.get(User, ids[1])
            db_session.delete(doomed)
            db_session.commit()

    # One enumeration of all three, then the middle one disappears.
    with patch(
        "auth_user_service.services.google_link_remediation._every_account",
        return_value=iter([[ids[0]], [ids[1], ids[2]]]),
    ):
        result = GoogleLinkRemediationController.run(
            db_session,
            RemediationScope.ALL_SESSIONS,
            on_batch=delete_the_middle_after_the_first_batch,
        )

    assert result.user_ids == (ids[0], ids[2])
