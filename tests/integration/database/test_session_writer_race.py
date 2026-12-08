"""S1F on real dialects: every session writer is serialized per account (N98).

One session row per account, rewritten by each login and each rotation. Before
S1F, password login and the Google callback wrote it with no owner lock while
refresh held one. So a refresh could validate session A, a newer login commit
B, and the refresh then overwrite B with A's rotation. A password login also
verified against a hash it read before any lock, so it could commit a session
after a concurrent password change.

Now every writer takes the owner's row lock before it reads or writes the row,
and only two orders exist. Each pair is proved in both, with the first writer
held at a barrier while it holds the lock (or, for the password check, before
it):

* login B against a held refresh of session A: the live row is always B's, and
  A's rotation never overwrites it;
* the Google callback against a held refresh, in the same two orders;
* login against logout of the earlier session's family: B stays live;
* a password login held after its hash check, then an admin password set
  commits: the login is refused with the wrong-password answer and writes
  nothing. In the other order the set waits, and revokes the session.

The real routes run (password login, refresh) or the callback's own locked
section (``_open_oauth_session``); only Redis and the limiters are stubbed.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import ExitStack
from dataclasses import dataclass, field
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
import sqlalchemy as sa
from fastapi import HTTPException, Response
from fastapi.security import OAuth2PasswordRequestForm
from sqlmodel import Session, col, select

from auth_sdk_m8.schemas.base import AuthProviderType

from auth_user_service.core.security import SecurityHelper
from auth_user_service.db_models.sessions import ClientSession
from auth_user_service.db_models.users import User, UserUpdate
from auth_user_service.routes import oauth as google_auth
from auth_user_service.routes.login import (
    _presented_access,
    login_access_token,
    login_refresh_token,
)
from auth_user_service.schemas.google import OAuthGoogleToken
from auth_user_service.services.oauth_providers import ProviderLogin
from auth_user_service.services.oauth_providers.google import (
    google_identity,
    google_tokens,
)
from auth_user_service.services import logout as logout_service
from auth_user_service.services.auth import AuthController
from auth_user_service.services.freshness import TokenEvidence
from auth_user_service.services.generation import GenerationController
from auth_user_service.services.logout import LogoutController
from auth_user_service.services.role_admin import change_user_authorization
from tests.integration.database._factories import (
    login_actor,
    make_superuser,
    make_user,
)
from tests.integration.database._races import is_serialization_failure

pytestmark = pytest.mark.database_integration

_JOIN_TIMEOUT = 90.0
#: How long a writer must stay blocked behind one that holds the lock.
_BLOCKED_FOR = 1.5
_REPEATS = 2
_PASSWORD = "Layer!B-Passw0rd1"
_NEW_PASSWORD = "Rotated!Passw0rd2"
_WRONG_PASSWORD_ANSWER = (400, "Invalid credentials or inactive user")


# ── holding one named thread at a point ───────────────────────────────────────


class Hold:
    """Hold the thread named *name* at a wrapped call until released."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.reached = threading.Event()
        self.release = threading.Event()

    def wrap(self, real: Callable[..., Any]) -> Callable[..., Any]:
        def held(*args: Any, **kwargs: Any) -> Any:
            if threading.current_thread().name == self.name:
                self.reached.set()
                if not self.release.wait(_JOIN_TIMEOUT):
                    raise TimeoutError(f"{self.name} was never released")
            return real(*args, **kwargs)

        return held


@dataclass
class Run:
    """Writers on real threads; each one's outcome by name."""

    outcomes: dict[str, str] = field(default_factory=dict)
    errors: list[BaseException] = field(default_factory=list)
    threads: list[threading.Thread] = field(default_factory=list)

    def start(self, name: str, task: Callable[[], str]) -> threading.Thread:
        def runner() -> None:
            try:
                self.outcomes[name] = task()
            except BaseException as exc:  # noqa: BLE001 — surfaced by join()
                if is_serialization_failure(exc):
                    self.outcomes[name] = "aborted"
                else:
                    self.errors.append(exc)

        thread = threading.Thread(target=runner, name=name, daemon=True)
        self.threads.append(thread)
        thread.start()
        return thread

    def join(self) -> None:
        for thread in self.threads:
            thread.join(timeout=_JOIN_TIMEOUT)
            assert not thread.is_alive(), f"{thread.name} never finished"
        if self.errors:
            raise self.errors[0]


def _hold_first(run: Run, hold: Hold, first: Callable[[], str]) -> None:
    run.start(hold.name, first)
    assert hold.reached.wait(_JOIN_TIMEOUT), f"{hold.name} never reached its hold"


def _assert_blocked_then_release(run: Run, hold: Hold, waiting: str) -> None:
    """*waiting* must stay blocked behind *hold*'s lock until it is released."""
    time.sleep(_BLOCKED_FOR)
    assert waiting not in run.outcomes, f"{waiting} did not wait for the lock"
    hold.release.set()


# ── the writers, as their routes run them ─────────────────────────────────────


@dataclass
class Written:
    """The JTI each thread's session write carried."""

    jtis: dict[str, str] = field(default_factory=dict)

    def wrap(self, real: Callable[..., Any]) -> Callable[..., Any]:
        def recorded(*args: Any, **kwargs: Any) -> Any:
            self.jtis[threading.current_thread().name] = kwargs["jti"]
            return real(*args, **kwargs)

        return recorded


@pytest.fixture
def redis_stubbed() -> Iterator[MagicMock]:
    """Redis and the limiters out of the way: allow-list valid, rotation wins."""
    store = MagicMock()
    store.is_valid.return_value = True
    store.rotate.return_value = True
    with (
        patch("auth_user_service.routes.login._enforce_login_rate_limit"),
        patch("auth_user_service.routes.login._enforce_refresh_rate_limit"),
        patch("auth_user_service.routes.login.LoginRateLimiter"),
        patch("auth_user_service.routes.login.RedisRefreshStore", return_value=store),
    ):
        yield store


def _password_login(engine: sa.Engine, email: str) -> str:
    """The password login route; return its access token."""
    with Session(engine) as session:
        token = login_access_token(
            request=MagicMock(),
            response=Response(),
            session=session,
            redis=MagicMock(),
            form_data=OAuth2PasswordRequestForm(username=email, password=_PASSWORD),
        )
    return token.access_token


def _password_login_keeping_cookie(engine: sa.Engine, email: str) -> tuple[str, str]:
    """The password login route; return its access token and refresh cookie."""
    response = Response()
    with Session(engine) as session:
        token = login_access_token(
            request=MagicMock(),
            response=response,
            session=session,
            redis=MagicMock(),
            form_data=OAuth2PasswordRequestForm(username=email, password=_PASSWORD),
        )
    cookie = response.headers["set-cookie"].split(";", 1)[0]
    return token.access_token, cookie.split("=", 1)[1]


def _refresh(engine: sa.Engine, refresh_token: str) -> str:
    """The refresh route; ``rotated`` or ``refused``."""
    with Session(engine) as session:
        try:
            login_refresh_token(
                request=MagicMock(),
                response=Response(),
                session=session,
                redis=MagicMock(),
                refresh_token=refresh_token,
            )
        except HTTPException as exc:
            assert exc.status_code == 401, exc.detail
            return "refused"
    return "rotated"


def _google_token(user: User) -> OAuthGoogleToken:
    return OAuthGoogleToken(
        access_token="goog-access",
        expires_in=3600,
        refresh_token="goog-refresh",
        user_id=user.oauth_user_id or "",
        email=user.email,
        email_verified=True,
        name="Layer B Google",
        picture="https://example.com/p.png",
    )


def _google_callback(engine: sa.Engine, token: OAuthGoogleToken) -> str:
    """The callback's locked section; return the refresh token it minted."""
    with Session(engine) as session:
        login = ProviderLogin(
            identity=google_identity(token), tokens=google_tokens(token)
        )
        return google_auth._open_oauth_session(session, login).refresh_token


def _password_user(engine: sa.Engine) -> tuple[uuid.UUID, str]:
    with Session(engine) as setup:
        user = make_user(setup)
        user.hashed_password = SecurityHelper.get_password_hash(_PASSWORD)
        setup.add(user)
        setup.commit()
        return user.id, user.email


def _google_user(engine: sa.Engine) -> tuple[uuid.UUID, OAuthGoogleToken]:
    with Session(engine) as setup:
        user = make_user(setup)
        user.provider = AuthProviderType.GOOGLE
        user.oauth_user_id = f"google-{uuid.uuid4().hex}"
        user.hashed_password = None
        setup.add(user)
        setup.commit()
        setup.refresh(user)
        return user.id, _google_token(user)


def _live_rows(engine: sa.Engine, user_id: uuid.UUID) -> list[ClientSession]:
    with Session(engine) as check:
        return list(
            check.exec(
                select(ClientSession).where(col(ClientSession.user_id) == user_id)
            ).all()
        )


def _active(engine: sa.Engine, user_id: uuid.UUID, jti: str) -> bool:
    with Session(engine) as check:
        return GenerationController.decide_jti_status(check, jti, user_id).active


# ── login B against a held refresh of A ───────────────────────────────────────


class TestLoginAgainstRefresh:
    def test_a_held_refresh_never_overwrites_the_later_login(
        self, clean_database: sa.Engine, second_engine: sa.Engine, redis_stubbed
    ) -> None:
        """The refresh holds the lock first; login B waits, then wins the row."""
        for attempt in range(_REPEATS):
            user_id, email = _password_user(clean_database)
            _, refresh_a = _password_login_keeping_cookie(clean_database, email)
            hold, written, run = Hold("refresh"), Written(), Run()
            real = AuthController.create_auth_session
            with patch.object(
                AuthController,
                "create_auth_session",
                side_effect=written.wrap(hold.wrap(real)),
            ):
                _hold_first(run, hold, lambda: _refresh(second_engine, refresh_a))
                run.start(
                    "login", lambda: _password_login(clean_database, email) and "ok"
                )
                _assert_blocked_then_release(run, hold, "login")
                run.join()

            assert run.outcomes == {"refresh": "rotated", "login": "ok"}, (
                f"attempt {attempt}: {run.outcomes}"
            )
            [row] = _live_rows(clean_database, user_id)
            assert row.jwt_jti == written.jtis["login"], f"attempt {attempt}"
            assert not _active(clean_database, user_id, written.jtis["refresh"])

    def test_a_held_login_makes_the_later_refresh_of_a_fail(
        self, clean_database: sa.Engine, second_engine: sa.Engine, redis_stubbed
    ) -> None:
        """Login B holds the lock first; A's refresh waits, then is refused."""
        for attempt in range(_REPEATS):
            user_id, email = _password_user(clean_database)
            _, refresh_a = _password_login_keeping_cookie(clean_database, email)
            hold, written, run = Hold("login"), Written(), Run()
            real = AuthController.create_auth_session
            with patch.object(
                AuthController,
                "create_auth_session",
                side_effect=written.wrap(hold.wrap(real)),
            ):
                _hold_first(
                    run, hold, lambda: _password_login(clean_database, email) and "ok"
                )
                run.start("refresh", lambda: _refresh(second_engine, refresh_a))
                _assert_blocked_then_release(run, hold, "refresh")
                run.join()

            assert run.outcomes["refresh"] in {"refused", "aborted"}, (
                f"attempt {attempt}: {run.outcomes}"
            )
            [row] = _live_rows(clean_database, user_id)
            assert row.jwt_jti == written.jtis["login"], f"attempt {attempt}"
            assert _active(clean_database, user_id, written.jtis["login"])


# ── the Google callback against a held refresh ────────────────────────────────


class TestGoogleCallbackAgainstRefresh:
    def test_a_held_refresh_never_overwrites_the_later_callback(
        self, clean_database: sa.Engine, second_engine: sa.Engine, redis_stubbed
    ) -> None:
        for attempt in range(_REPEATS):
            user_id, token = _google_user(clean_database)
            refresh_a = _google_callback(clean_database, token)
            hold, written, run = Hold("refresh"), Written(), Run()
            real = AuthController.create_auth_session
            with patch.object(
                AuthController,
                "create_auth_session",
                side_effect=written.wrap(hold.wrap(real)),
            ):
                _hold_first(run, hold, lambda: _refresh(second_engine, refresh_a))
                run.start(
                    "google", lambda: _google_callback(clean_database, token) and "ok"
                )
                _assert_blocked_then_release(run, hold, "google")
                run.join()

            assert run.outcomes["google"] == "ok", f"attempt {attempt}: {run.outcomes}"
            [row] = _live_rows(clean_database, user_id)
            assert row.jwt_jti == written.jtis["google"], f"attempt {attempt}"
            assert row.provider == AuthProviderType.GOOGLE

    def test_a_held_callback_makes_the_later_refresh_of_a_fail(
        self, clean_database: sa.Engine, second_engine: sa.Engine, redis_stubbed
    ) -> None:
        for attempt in range(_REPEATS):
            user_id, token = _google_user(clean_database)
            refresh_a = _google_callback(clean_database, token)
            hold, written, run = Hold("google"), Written(), Run()
            real = AuthController.create_auth_session
            with patch.object(
                AuthController,
                "create_auth_session",
                side_effect=written.wrap(hold.wrap(real)),
            ):
                _hold_first(
                    run, hold, lambda: _google_callback(clean_database, token) and "ok"
                )
                run.start("refresh", lambda: _refresh(second_engine, refresh_a))
                _assert_blocked_then_release(run, hold, "refresh")
                run.join()

            assert run.outcomes["refresh"] in {"refused", "aborted"}, (
                f"attempt {attempt}: {run.outcomes}"
            )
            [row] = _live_rows(clean_database, user_id)
            assert row.jwt_jti == written.jtis["google"], f"attempt {attempt}"


# ── login against logout of the earlier family ────────────────────────────────


def _logout(engine: sa.Engine, access_token: str) -> str:
    credential = _presented_access(access_token)
    assert credential is not None
    with Session(engine) as session:
        LogoutController.end_family(session, credential)
    return "ok"


class TestLoginAgainstLogout:
    def test_a_held_logout_then_the_login_leaves_the_login_live(
        self, clean_database: sa.Engine, second_engine: sa.Engine, redis_stubbed
    ) -> None:
        for attempt in range(_REPEATS):
            user_id, email = _password_user(clean_database)
            access_a = _password_login(clean_database, email)
            hold, written, run = Hold("logout"), Written(), Run()
            real_create = AuthController.create_auth_session
            with ExitStack() as stack:
                stack.enter_context(
                    patch.object(
                        logout_service,
                        "_session_row",
                        side_effect=hold.wrap(logout_service._session_row),
                    )
                )
                stack.enter_context(
                    patch.object(
                        AuthController,
                        "create_auth_session",
                        side_effect=written.wrap(real_create),
                    )
                )
                _hold_first(run, hold, lambda: _logout(second_engine, access_a))
                run.start(
                    "login", lambda: _password_login(clean_database, email) and "ok"
                )
                _assert_blocked_then_release(run, hold, "login")
                run.join()

            [row] = _live_rows(clean_database, user_id)
            assert row.jwt_jti == written.jtis["login"], f"attempt {attempt}"
            assert _active(clean_database, user_id, written.jtis["login"])

    def test_a_held_login_then_the_earlier_logout_leaves_the_login_live(
        self, clean_database: sa.Engine, second_engine: sa.Engine, redis_stubbed
    ) -> None:
        for attempt in range(_REPEATS):
            user_id, email = _password_user(clean_database)
            access_a = _password_login(clean_database, email)
            hold, written, run = Hold("login"), Written(), Run()
            real = AuthController.create_auth_session
            with patch.object(
                AuthController,
                "create_auth_session",
                side_effect=written.wrap(hold.wrap(real)),
            ):
                _hold_first(
                    run, hold, lambda: _password_login(clean_database, email) and "ok"
                )
                run.start("logout", lambda: _logout(second_engine, access_a))
                _assert_blocked_then_release(run, hold, "logout")
                run.join()

            assert run.outcomes["logout"] == "ok", f"attempt {attempt}"
            [row] = _live_rows(clean_database, user_id)
            assert row.jwt_jti == written.jtis["login"], f"attempt {attempt}"
            assert _active(clean_database, user_id, written.jtis["login"])


# ── a password login against a password set ───────────────────────────────────


def _admin_sets_password(
    engine: sa.Engine, actor: TokenEvidence, target_id: uuid.UUID
) -> str:
    """The admin update route's service: set the target's password."""
    with Session(engine) as session:
        target = session.get(User, target_id)
        assert target is not None
        change_user_authorization(
            session=session,
            actor=actor,
            db_user=target,
            user_in=UserUpdate(password=_NEW_PASSWORD),
        )
    return "committed"


def _login_answer(engine: sa.Engine, email: str) -> str:
    try:
        _password_login(engine, email)
    except HTTPException as exc:
        assert (exc.status_code, exc.detail) == _WRONG_PASSWORD_ANSWER
        return "refused"
    return "ok"


class TestPasswordLoginAgainstPasswordChange:
    def test_a_login_held_after_its_hash_check_is_refused(
        self, clean_database: sa.Engine, second_engine: sa.Engine, redis_stubbed
    ) -> None:
        """Verified, then the password changes, then the login resumes."""
        for attempt in range(_REPEATS):
            user_id, email = _password_user(clean_database)
            with Session(clean_database) as setup:
                admin = login_actor(setup, make_superuser(setup))
            hold, run = Hold("login"), Run()
            real = AuthController.lock_verified_login
            with patch.object(
                AuthController, "lock_verified_login", side_effect=hold.wrap(real)
            ):
                _hold_first(run, hold, lambda: _login_answer(clean_database, email))
                run.start(
                    "change",
                    lambda: _admin_sets_password(second_engine, admin, user_id),
                )
                # The change needs no lock the held login has: it commits.
                for thread in run.threads[1:]:
                    thread.join(timeout=_JOIN_TIMEOUT)
                assert run.outcomes.get("change") == "committed", run.outcomes
                hold.release.set()
                run.join()

            assert run.outcomes["login"] == "refused", f"attempt {attempt}"
            assert _live_rows(clean_database, user_id) == [], f"attempt {attempt}"

    def test_a_login_that_holds_the_lock_is_revoked_by_the_waiting_change(
        self, clean_database: sa.Engine, second_engine: sa.Engine, redis_stubbed
    ) -> None:
        for attempt in range(_REPEATS):
            user_id, email = _password_user(clean_database)
            with Session(clean_database) as setup:
                admin = login_actor(setup, make_superuser(setup))
            hold, written, run = Hold("login"), Written(), Run()
            real = AuthController.create_auth_session
            with patch.object(
                AuthController,
                "create_auth_session",
                side_effect=written.wrap(hold.wrap(real)),
            ):
                _hold_first(run, hold, lambda: _login_answer(clean_database, email))
                run.start(
                    "change",
                    lambda: _admin_sets_password(second_engine, admin, user_id),
                )
                _assert_blocked_then_release(run, hold, "change")
                run.join()

            assert run.outcomes["login"] == "ok", f"attempt {attempt}"
            assert run.outcomes["change"] in {"committed", "aborted"}
            if run.outcomes["change"] == "committed":
                assert _live_rows(clean_database, user_id) == [], f"attempt {attempt}"
                assert not _active(clean_database, user_id, written.jtis["login"])
