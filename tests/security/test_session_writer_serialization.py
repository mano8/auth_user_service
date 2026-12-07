"""S1F — a password login is serialized with every other session writer (N98).

Security invariant: *every session writer is serialized per account.* Before
S1F the login route verified the password against a hash it read without a
lock, and then wrote the one session row with no owner lock either. So a
password change could commit in between, and the login still committed a
session for a password that was no longer the account's.

Now the constant-work hash check still runs before any lock (login timing is
unchanged), and under the owner's row lock the login proceeds only if the
account is still active, still PASSWORD, and still holds the verified hash at
the same ``auth_generation``. Otherwise the answer is exactly the wrong-password
one, and the email limiter is not reset. The real-dialect overlap proofs live
in ``tests/integration/database/test_session_writer_race.py``; these run the
route's own code on the unit database.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException, Response
from fastapi.security import OAuth2PasswordRequestForm
from sqlmodel import Session, col, select

from auth_sdk_m8.schemas.base import AuthProviderType

from auth_user_service.core.config import settings
from auth_user_service.core.security import SecurityHelper
from auth_user_service.db_models.sessions import ClientSession
from auth_user_service.db_models.users import User
from auth_user_service.routes.login import login_access_token
from auth_user_service.services.auth import AuthController, VerifiedPassword
from tests.conftest import TEST_PASSWORD

pytestmark = pytest.mark.security

_ROUTE = "auth_user_service.routes.login"
_REFUSAL = (400, "Invalid credentials or inactive user")


@pytest.fixture
def limiter() -> Iterator[MagicMock]:
    """The login limiters: always allowed; the email limiter's reset recorded."""
    with (
        patch(f"{_ROUTE}._enforce_login_rate_limit"),
        patch(f"{_ROUTE}.LoginRateLimiter") as email_limiter,
        patch(f"{_ROUTE}.RedisRefreshStore"),
    ):
        yield email_limiter.return_value


@pytest.fixture
def metrics() -> Iterator[MagicMock]:
    m = MagicMock()
    with patch(f"{_ROUTE}._get_metrics", return_value=m):
        yield m


def _login(session: Session, email: str, password: str = TEST_PASSWORD):
    response = Response()
    token = login_access_token(
        request=MagicMock(),
        response=response,
        session=session,
        redis=MagicMock(),
        form_data=OAuth2PasswordRequestForm(username=email, password=password),
    )
    return token, response


def _refusal_of(call: Callable[[], object]) -> tuple[int, object]:
    with pytest.raises(HTTPException) as exc:
        call()
    return exc.value.status_code, exc.value.detail


def _rows(session: Session, user_id) -> list[ClientSession]:
    return list(
        session.exec(select(ClientSession).where(col(ClientSession.user_id) == user_id))
    )


def _result_label(metrics: MagicMock) -> str:
    return metrics.login_attempts_total.labels.call_args.kwargs["result"]


# ── the account changes between the hash check and the lock ──────────────────


def _change_password(row: User) -> None:
    row.hashed_password = SecurityHelper.get_password_hash("Changed!Passw0rd")


def _bump_generation(row: User) -> None:
    row.auth_generation += 1


def _deactivate(row: User) -> None:
    row.is_active = False


def _make_google(row: User) -> None:
    row.provider = AuthProviderType.GOOGLE


_CHANGES = [
    pytest.param(_change_password, "wrong_credentials", id="password-changed"),
    pytest.param(_bump_generation, "wrong_credentials", id="generation-bumped"),
    pytest.param(_deactivate, "wrong_credentials", id="deactivated"),
    pytest.param(_make_google, "wrong_credentials", id="provider-changed"),
]


@pytest.mark.parametrize("change,label", _CHANGES)
def test_a_change_committed_after_the_hash_check_refuses_the_login(
    db_session, sample_user, limiter, metrics, change, label
) -> None:
    """The login resumes under the lock and answers like a wrong password."""
    real_lock = AuthController.lock_verified_login

    def change_then_lock(session: Session, verified: VerifiedPassword):
        row = session.get(User, verified.user_id)
        change(row)
        session.add(row)
        session.commit()
        return real_lock(session, verified)

    with patch(
        f"{_ROUTE}.AuthController.lock_verified_login", side_effect=change_then_lock
    ):
        refused = _refusal_of(lambda: _login(db_session, sample_user.email))

    wrong_password = _refusal_of(
        lambda: _login(db_session, "nobody@example.com", "wrong")
    )
    assert refused == wrong_password == _REFUSAL
    assert _result_label(metrics) == label
    limiter.reset.assert_not_called()
    assert _rows(db_session, sample_user.id) == []


def test_an_unchanged_account_logs_in_under_the_lock(
    db_session, sample_user, limiter, metrics
) -> None:
    token, response = _login(db_session, sample_user.email)

    assert token.access_token
    assert "refresh_token=" in response.headers["set-cookie"]
    [row] = _rows(db_session, sample_user.id)
    db_session.refresh(sample_user)
    assert row.auth_generation == sample_user.auth_generation
    limiter.reset.assert_called_once_with(sample_user.email)
    assert _result_label(metrics) == "success"


def test_stateless_writes_no_row_and_releases_the_lock(
    db_session, sample_user, limiter, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "TOKEN_MODE", "stateless")

    token, _ = _login(db_session, sample_user.email)

    assert token.access_token
    assert not db_session.in_transaction()
    assert _rows(db_session, sample_user.id) == []


def test_an_inactive_account_is_refused_before_the_lock(
    db_session, inactive_user, limiter, metrics
) -> None:
    with patch(f"{_ROUTE}.AuthController.lock_verified_login") as lock:
        refused = _refusal_of(lambda: _login(db_session, inactive_user.email))

    assert refused == _REFUSAL
    assert _result_label(metrics) == "inactive_user"
    lock.assert_not_called()


# ── the service decision ─────────────────────────────────────────────────────


def test_lock_verified_login_holds_the_lock_for_the_session_write(
    db_session, sample_user
) -> None:
    owner = AuthController.lock_verified_login(
        db_session, VerifiedPassword.of(sample_user)
    )

    assert owner is not None
    assert owner.user.id == sample_user.id
    assert owner.transaction is db_session.get_transaction()


def test_lock_verified_login_refuses_a_deleted_account(db_session, sample_user) -> None:
    verified = VerifiedPassword.of(sample_user)
    db_session.delete(sample_user)
    db_session.commit()

    assert AuthController.lock_verified_login(db_session, verified) is None


def test_a_refusal_releases_the_lock(db_session, sample_user) -> None:
    verified = VerifiedPassword.of(sample_user)
    sample_user.auth_generation += 1
    db_session.add(sample_user)
    db_session.commit()

    assert AuthController.lock_verified_login(db_session, verified) is None
    assert not db_session.in_transaction()
