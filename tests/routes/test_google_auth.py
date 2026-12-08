"""Tests for routes/google_auth.py — all runtime branches covered."""

import json
import threading
import uuid
from datetime import timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException
from httpx import HTTPError as HTTPXError

from auth_user_service.routes.oauth import (
    _REFUSAL_DETAIL,
    OAuthLogin,
    _build_auth_code_payload,
    _get_oauth_session,
    _inc_oauth_metric,
    _lock_owner,
    _perform_oauth_exchange,
    _resolve_user,
    _success_redirect,
)
from auth_user_service.routes.google_auth import google_auth_callback
from tests.utils.oauth import empty_registry, google_adapter, google_registry

from auth_user_service.routes.oauth import _CallbackContext
from auth_user_service.schemas.google import OAuthGoogleToken
from auth_user_service.services.oauth_providers import ProviderLogin
from auth_user_service.services.oauth_providers.google import (
    google_identity,
    google_tokens,
)
from auth_user_service.services.google_identity import (
    GoogleLoginRefusal,
    GoogleLoginRefused,
)


@pytest.fixture
def anyio_backend():
    return "asyncio"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _mock_oauth_session_data() -> dict:
    return {
        "pkce_verifier": "verifier123",
        "redirect_target": "chrome-extension://abcdef/callback.html",
        "code_challenge": "challenge123",
    }


def _mock_oauth_token() -> OAuthGoogleToken:
    return OAuthGoogleToken(
        expires_in=3600,
        access_token="google_access_token",
        refresh_token="google_refresh_token",
        email="test@example.com",
        email_verified=True,
        user_id="google-uid-123",
        name="Test User",
    )


def _mock_provider_login() -> ProviderLogin:
    """What the Google adapter makes of :func:`_mock_oauth_token` (C4)."""
    token = _mock_oauth_token()
    return ProviderLogin(identity=google_identity(token), tokens=google_tokens(token))


# ---------------------------------------------------------------------------
# _get_oauth_session
# ---------------------------------------------------------------------------


class TestGetOauthSession:
    def test_missing_state_raises_400(self) -> None:
        redis = MagicMock()
        with patch("auth_user_service.routes.oauth.OAuthSessionStore") as mock_store:
            mock_store.return_value.get.return_value = None
            with pytest.raises(HTTPException) as exc:
                _get_oauth_session(redis, "bad-state")
        assert exc.value.status_code == 400

    def test_valid_state_returns_parsed_dict(self) -> None:
        redis = MagicMock()
        payload = _mock_oauth_session_data()
        with patch("auth_user_service.routes.oauth.OAuthSessionStore") as mock_store:
            mock_store.return_value.get.return_value = json.dumps(payload)
            result = _get_oauth_session(redis, "valid-state")
        assert result["pkce_verifier"] == "verifier123"
        assert result["redirect_target"] == "chrome-extension://abcdef/callback.html"


# ---------------------------------------------------------------------------
# _resolve_user (wiring; identity-binding rules are proven against a
# real database in tests/security/test_google_identity_binding.py)
# ---------------------------------------------------------------------------


class TestResolveGoogleUser:
    def test_resolved_user_is_returned(self) -> None:
        user = MagicMock()
        with patch(
            "auth_user_service.routes.oauth.OAuthIdentityController.resolve",
            return_value=user,
        ):
            assert _resolve_user(MagicMock(), _mock_provider_login()) is user

    def test_refusal_becomes_generic_400_with_metric(self) -> None:
        user_id = uuid.uuid4()
        with (
            patch(
                "auth_user_service.routes.oauth.OAuthIdentityController.resolve",
                side_effect=GoogleLoginRefused(GoogleLoginRefusal.INACTIVE, user_id),
            ),
            patch("auth_user_service.routes.oauth._inc_oauth_metric") as metric,
        ):
            with pytest.raises(HTTPException) as exc:
                _resolve_user(MagicMock(), _mock_provider_login())
        assert exc.value.status_code == 400
        assert exc.value.detail == _REFUSAL_DETAIL
        metric.assert_called_once_with("refused_inactive", "google")


# ---------------------------------------------------------------------------
# _lock_owner — the binding re-checked under the row lock (S1F)
# ---------------------------------------------------------------------------


class TestLockGoogleOwner:
    def test_locked_and_still_bound_returns_the_owner(self) -> None:
        owner = MagicMock()
        with (
            patch(
                "auth_user_service.routes.oauth.lock_session_owner",
                return_value=owner,
            ) as lock,
            patch(
                "auth_user_service.routes.oauth.OAuthIdentityController.confirm_locked"
            ) as confirm,
        ):
            session = MagicMock()
            user_id = uuid.uuid4()
            assert _lock_owner(session, user_id, "google", "sub-1") is owner
        lock.assert_called_once_with(session, user_id, from_new_snapshot=True)
        confirm.assert_called_once_with(session, owner.user, "google", "sub-1")

    def test_a_vanished_row_is_the_generic_refusal(self) -> None:
        session = MagicMock()
        with (
            patch(
                "auth_user_service.routes.oauth.lock_session_owner",
                return_value=None,
            ),
            patch("auth_user_service.routes.oauth._inc_oauth_metric") as metric,
        ):
            with pytest.raises(HTTPException) as exc:
                _lock_owner(session, uuid.uuid4(), "google", "sub-1")
        assert exc.value.status_code == 400
        assert exc.value.detail == _REFUSAL_DETAIL
        metric.assert_called_once_with("refused_account_changed", "google")
        session.rollback.assert_called_once()

    def test_a_refused_recheck_rolls_back_and_answers_generically(self) -> None:
        session = MagicMock()
        with (
            patch(
                "auth_user_service.routes.oauth.lock_session_owner",
                return_value=MagicMock(),
            ),
            patch(
                "auth_user_service.routes.oauth.OAuthIdentityController.confirm_locked",
                side_effect=GoogleLoginRefused(GoogleLoginRefusal.BLOCKED),
            ),
            patch("auth_user_service.routes.oauth._inc_oauth_metric") as metric,
        ):
            with pytest.raises(HTTPException) as exc:
                _lock_owner(session, uuid.uuid4(), "google", "sub-1")
        assert exc.value.detail == _REFUSAL_DETAIL
        metric.assert_called_once_with("refused_blocked", "google")
        session.rollback.assert_called_once()


# ---------------------------------------------------------------------------
# _success_redirect — the callback sets no cookie (S1F, N97)
# ---------------------------------------------------------------------------


class TestSuccessRedirect:
    def test_returns_redirect_with_auth_code_fragment_and_no_cookie(self) -> None:
        resp = _success_redirect("chrome-extension://abc/cb.html", "code-uuid")
        assert resp.status_code == 307
        assert resp.headers["location"] == (
            "chrome-extension://abc/cb.html#auth_code=code-uuid"
        )
        assert "set-cookie" not in resp.headers


# ---------------------------------------------------------------------------
# _inc_oauth_metric
# ---------------------------------------------------------------------------


class TestIncOauthMetric:
    def test_no_metrics_object_is_noop(self) -> None:
        with patch("auth_user_service.routes.oauth._get_metrics", return_value=None):
            _inc_oauth_metric("success")  # must not raise

    def test_increments_counter(self) -> None:
        mock_m = MagicMock()
        with patch("auth_user_service.routes.oauth._get_metrics", return_value=mock_m):
            _inc_oauth_metric("failed")
        mock_m.oauth_attempts_total.labels.assert_called_once_with(
            provider="google", result="failed"
        )


# ---------------------------------------------------------------------------
# _build_auth_code_payload (S1FA: every user field is accepted, or null)
# ---------------------------------------------------------------------------


def _login(
    full_name: str | None = "Test User",
    avatar: str | None = None,
    email: str | None = "test@example.com",
) -> OAuthLogin:
    return OAuthLogin(
        access_token="tok",
        refresh_token="refresh-tok",
        jti="jti-1",
        full_name=full_name,
        email=email,
        avatar=avatar,
    )


def _payload_user(login: OAuthLogin) -> dict:
    _, payload_json = _build_auth_code_payload(
        login, access_delta=timedelta(hours=1), code_challenge="challenge"
    )
    return json.loads(payload_json)["user"]


class TestBuildAuthCodePayload:
    def test_all_fields_present(self) -> None:
        auth_code, payload_json = _build_auth_code_payload(
            _login(full_name="Alice", avatar="https://example.com/avatar.png"),
            access_delta=timedelta(hours=1),
            code_challenge="challenge",
        )
        assert len(auth_code) == 36  # UUID format
        payload = json.loads(payload_json)
        assert payload["auth_provider"] == "google"
        assert payload["user"]["name"] == "Alice"
        assert payload["access_token"] == "tok"

    def test_carries_the_refresh_token_for_the_exchange(self) -> None:
        """S1F: the exchange sets the refresh cookie, so the code carries it."""
        _, payload_json = _build_auth_code_payload(
            _login(), access_delta=timedelta(hours=1), code_challenge="challenge"
        )
        assert json.loads(payload_json)["refresh_token"] == "refresh-tok"

    def test_missing_avatar_and_name_are_null(self) -> None:
        """N131: a Google-created account has no avatar; never send ``""``."""
        user = _payload_user(_login(full_name=None, avatar=None))
        assert user == {"name": None, "email": "test@example.com", "avatar": None}

    def test_empty_avatar_and_name_are_null(self) -> None:
        user = _payload_user(_login(full_name="   ", avatar=""))
        assert user["name"] is None
        assert user["avatar"] is None

    def test_values_are_kept_bounded(self) -> None:
        avatar = "https://lh3.googleusercontent.com/a/abc=s96-c"
        user = _payload_user(_login(full_name=" Alice ", avatar=avatar))
        assert user == {"name": "Alice", "email": "test@example.com", "avatar": avatar}

    def test_long_name_is_cut_at_the_column(self) -> None:
        assert _payload_user(_login(full_name="a" * 300))["name"] == "a" * 100

    @pytest.mark.parametrize(
        "avatar",
        [
            "not-a-url",
            "/relative.png",
            "data:image/png;base64,AAAA",
            "javascript:alert(1)",
            "https://example.com/" + "a" * 300,
        ],
    )
    def test_unacceptable_avatar_is_null_never_truncated(self, avatar: str) -> None:
        assert _payload_user(_login(avatar=avatar))["avatar"] is None

    def test_http_avatar_only_on_a_local_issuer(self) -> None:
        url = "http://localhost:8000/a.png"
        with patch("auth_user_service.routes.oauth._ALLOW_HTTP_AVATAR", False):
            assert _payload_user(_login(avatar=url))["avatar"] is None
        with patch("auth_user_service.routes.oauth._ALLOW_HTTP_AVATAR", True):
            assert _payload_user(_login(avatar=url))["avatar"] == url

    def test_email_is_normalized(self) -> None:
        assert _payload_user(_login(email=" Test@Example.COM "))["email"] == (
            "test@example.com"
        )

    @pytest.mark.parametrize("email", [None, ""])
    def test_missing_email_fails_before_a_code_is_built(
        self, email: str | None
    ) -> None:
        with pytest.raises(ValueError, match="email"):
            _payload_user(_login(email=email))


# ---------------------------------------------------------------------------
# _perform_oauth_exchange
# ---------------------------------------------------------------------------


async def _run_exchange(*, is_stateless: bool, opened: object = None):
    """Run the exchange with the locked section replaced by *opened*."""
    login = _login()
    with (
        patch(
            "auth_user_service.services.oauth.OAuthController.get_google_access_token",
            new_callable=AsyncMock,
            return_value=_mock_oauth_token(),
        ),
        patch(
            "auth_user_service.routes.oauth._open_oauth_session",
            side_effect=opened or (lambda session, token: login),
        ) as open_session,
        patch("auth_user_service.routes.oauth.AuthCodeStore") as code_store,
        patch("auth_user_service.routes.oauth.OAuthSessionStore") as oauth_store,
        patch("auth_user_service.routes.oauth.RedisRefreshStore") as refresh,
        patch("auth_user_service.routes.oauth.settings") as mock_cfg,
    ):
        mock_cfg.is_stateless = is_stateless
        mock_cfg.ACCESS_TOKEN_EXPIRE_MINUTES = 60
        response = await _perform_oauth_exchange(
            MagicMock(),
            MagicMock(),
            google_adapter("https://example.com/cb"),
            "code",
            _CallbackContext(
                code_verifier="verifier",
                redirect_target="chrome-extension://abc/cb.html",
                code_challenge="challenge",
            ),
            "state-1",
        )
    return response, open_session, code_store, oauth_store, refresh


class TestPerformOauthExchange:
    @pytest.mark.anyio
    async def test_stateless_skips_refresh_store(self) -> None:
        """is_stateless=True → RedisRefreshStore.register never called."""
        *_, refresh = await _run_exchange(is_stateless=True)
        refresh.return_value.register.assert_not_called()

    @pytest.mark.anyio
    async def test_stateful_registers_refresh_store(self) -> None:
        """is_stateless=False → RedisRefreshStore.register called once."""
        *_, refresh = await _run_exchange(is_stateless=False)
        refresh.return_value.register.assert_called_once()
        assert refresh.return_value.register.call_args.args[0] == "jti-1"

    @pytest.mark.anyio
    async def test_redirect_sets_no_cookie_and_the_code_carries_both_tokens(
        self,
    ) -> None:
        """S1F (N97): the callback's redirect sets no cookie; the exchange will."""
        response, _, code_store, oauth_store, _ = await _run_exchange(
            is_stateless=False
        )
        assert "set-cookie" not in response.headers
        assert "#auth_code=" in response.headers["location"]
        auth_code, raw = code_store.return_value.store.call_args.args
        assert auth_code in response.headers["location"]
        payload = json.loads(raw)
        assert payload["access_token"] == "tok"
        assert payload["refresh_token"] == "refresh-tok"
        oauth_store.return_value.delete.assert_called_once_with("state-1")

    @pytest.mark.anyio
    async def test_the_locked_section_runs_off_the_event_loop(self) -> None:
        """S1F: a row-lock wait must never block the event loop."""
        loop_thread = threading.current_thread()
        seen: list[threading.Thread] = []

        def opened(session, token):
            seen.append(threading.current_thread())
            return _login()

        await _run_exchange(is_stateless=False, opened=opened)
        assert seen and seen[0] is not loop_thread


# ---------------------------------------------------------------------------
# google_auth_callback
# ---------------------------------------------------------------------------


class TestGoogleAuthCallback:
    @pytest.mark.anyio
    async def test_redis_unavailable_raises_503(self) -> None:
        with patch(
            "auth_user_service.routes.oauth.get_redis_client", return_value=None
        ):
            with pytest.raises(HTTPException) as exc:
                await google_auth_callback(
                    registry=google_registry(),
                    session=MagicMock(),
                    code="code",
                    state="state",
                )
        assert exc.value.status_code == 503

    @pytest.mark.anyio
    async def test_invalid_state_http_exception_reraised(self) -> None:
        """HTTPException from _get_oauth_session → re-raised as-is."""
        with (
            patch(
                "auth_user_service.routes.oauth.get_redis_client",
                return_value=MagicMock(),
            ),
            patch(
                "auth_user_service.routes.oauth._get_oauth_session",
                side_effect=HTTPException(400, "Invalid or expired state parameter"),
            ),
        ):
            with pytest.raises(HTTPException) as exc:
                await google_auth_callback(
                    registry=google_registry(),
                    session=MagicMock(),
                    code="code",
                    state="bad-state",
                )
        assert exc.value.status_code == 400

    @pytest.mark.anyio
    async def test_session_lookup_generic_exception_raises_400(self) -> None:
        """Non-HTTP exception in session lookup → wrapped as 400."""
        with (
            patch(
                "auth_user_service.routes.oauth.get_redis_client",
                return_value=MagicMock(),
            ),
            patch(
                "auth_user_service.routes.oauth._get_oauth_session",
                side_effect=ValueError("corrupt json"),
            ),
        ):
            with pytest.raises(HTTPException) as exc:
                await google_auth_callback(
                    registry=google_registry(),
                    session=MagicMock(),
                    code="code",
                    state="state",
                )
        assert exc.value.status_code == 400

    @staticmethod
    async def _callback_failing_with(
        failure: BaseException, redirect_target: str
    ) -> object:
        """Run the callback with an exchange that fails with *failure*."""
        session_data = {
            **_mock_oauth_session_data(),
            "redirect_target": redirect_target,
        }
        with (
            patch(
                "auth_user_service.routes.oauth.get_redis_client",
                return_value=MagicMock(),
            ),
            patch(
                "auth_user_service.routes.oauth._get_oauth_session",
                return_value=session_data,
            ),
            patch(
                "auth_user_service.routes.oauth._perform_oauth_exchange",
                new_callable=AsyncMock,
                side_effect=failure,
            ),
            patch("auth_user_service.routes.oauth._inc_oauth_metric"),
            patch("auth_user_service.routes.oauth.settings") as mock_cfg,
        ):
            mock_cfg.GOOGLE_OAUTH_REDIRECT_URI = "https://example.com/callback"
            return await google_auth_callback(
                registry=google_registry(),
                session=MagicMock(),
                code="code",
                state="state",
            )

    _FAILURES = [
        pytest.param(HTTPXError("network error"), 400, id="httpx-error"),
        pytest.param(HTTPException(503, "DB down"), 503, id="http-exception"),
        pytest.param(RuntimeError("unexpected"), 500, id="unexpected"),
    ]

    @pytest.mark.anyio
    @pytest.mark.parametrize("failure,status", _FAILURES)
    async def test_exchange_failure_redirects_to_trusted_target(
        self, failure: BaseException, status: int
    ) -> None:
        """S1A (N21): a failure after the session was found goes back to the
        stored target with one generic code, never a JSON page."""
        del status
        target = _mock_oauth_session_data()["redirect_target"]
        response = await self._callback_failing_with(failure, target)

        assert response.status_code == 303
        assert response.headers["location"] == (
            f"{target}#auth_error=google_signin_failed"
        )
        assert "set-cookie" not in response.headers

    @pytest.mark.anyio
    @pytest.mark.parametrize("failure,status", _FAILURES)
    async def test_exchange_failure_without_target_stays_generic(
        self, failure: BaseException, status: int
    ) -> None:
        """No trusted target → the generic HTTP error, mapped by kind."""
        with pytest.raises(HTTPException) as exc:
            await self._callback_failing_with(failure, "")
        assert exc.value.status_code == status
        assert "network error" not in str(exc.value.detail)
        assert "unexpected" not in str(exc.value.detail)

    @pytest.mark.anyio
    async def test_success_uses_configured_redirect_uri(self) -> None:
        """Happy path: GOOGLE_OAUTH_REDIRECT_URI is set — used directly."""
        mock_response = MagicMock()
        with (
            patch(
                "auth_user_service.routes.oauth.get_redis_client",
                return_value=MagicMock(),
            ),
            patch(
                "auth_user_service.routes.oauth._get_oauth_session",
                return_value=_mock_oauth_session_data(),
            ),
            patch(
                "auth_user_service.routes.oauth._perform_oauth_exchange",
                new_callable=AsyncMock,
                return_value=mock_response,
            ),
            patch("auth_user_service.routes.oauth._inc_oauth_metric") as mock_metric,
            patch("auth_user_service.routes.oauth.settings") as mock_cfg,
        ):
            mock_cfg.GOOGLE_OAUTH_REDIRECT_URI = "https://example.com/callback"
            result = await google_auth_callback(
                registry=google_registry(),
                session=MagicMock(),
                code="code",
                state="state",
            )
        assert result is mock_response
        mock_metric.assert_called_once_with("success", "google")

    @pytest.mark.anyio
    async def test_empty_redirect_uri_fails_closed_before_any_work(self) -> None:
        """Empty GOOGLE_OAUTH_REDIRECT_URI → 503; the request Host is never used (S1)."""
        with (
            patch("auth_user_service.routes.oauth.get_redis_client") as redis,
            patch(
                "auth_user_service.routes.oauth._perform_oauth_exchange",
                new_callable=AsyncMock,
            ) as exchange,
            patch("auth_user_service.routes.oauth.settings") as mock_cfg,
        ):
            mock_cfg.GOOGLE_OAUTH_REDIRECT_URI = ""
            with pytest.raises(HTTPException) as exc:
                await google_auth_callback(
                    registry=empty_registry(),
                    session=MagicMock(),
                    code="code",
                    state="state",
                )
        assert exc.value.status_code == 503
        redis.assert_not_called()
        exchange.assert_not_called()
