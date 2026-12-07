"""C4 — a test-only second provider goes the whole way, through the real app.

``testprov`` is a fake adapter that lives only in this file: adding it touches
no Google code, no enum, no migration — only a registry entry. It goes login
URL → callback (``GET`` and form ``POST``) → one-time code exchange, and the
exchange body carries only values the client schema accepts.

Binding: the same subject under two providers makes two accounts; the same
verified email under a second provider does **not** enter the first
provider's account; an unverified or missing email is refused with its reason.
"""

import base64
import hashlib
import uuid
from collections.abc import Iterator
from typing import Optional
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from auth_user_service.core.config import settings
from auth_user_service.db_models.sessions import ClientSession
from auth_user_service.db_models.users import User
from auth_user_service.routes.oauth import (
    _CallbackContext,
    _refusal_detail,
    complete_callback,
)
from auth_user_service.services.oauth_identity import (
    OAuthIdentityController,
    OAuthLoginRefusal,
    OAuthLoginRefused,
)
from auth_user_service.services.oauth_providers import (
    ExternalIdentity,
    ProviderLogin,
    ProviderRegistry,
    get_provider_registry,
)
from tests.utils.oauth import google_adapter

_PREFIX = settings.API_PREFIX
_TARGET = "chrome-extension://abcdefghijklmnopqrstuvwxyzabcdef/cb.html"
_CALLBACK = "https://auth.example.com/user/oauth/testprov/callback/"


class FakeAdapter:
    """A test-only provider: integer subjects, Apple-style ``"true"``."""

    provider_id = "testprov"
    redirect_uri = _CALLBACK

    def __init__(self) -> None:
        self.subject: object = 12345
        self.email: Optional[str] = "fake.user@example.com"
        self.email_verified: object = "true"
        self.avatar: Optional[str] = ""
        self.exchanged: list[tuple[str, str]] = []

    def login_url(self, *, state: str, code_challenge: str) -> str:
        return (
            f"https://idp.test/authorize?state={state}&code_challenge={code_challenge}"
        )

    async def exchange(self, *, code: str, code_verifier: str) -> ProviderLogin:
        self.exchanged.append((code, code_verifier))
        return ProviderLogin(
            identity=ExternalIdentity.build(
                provider=self.provider_id,
                subject=self.subject,
                email=self.email,
                email_verified=self.email_verified,
                name="  Fake User  ",
                avatar=self.avatar,
            )
        )


class MemoryRedis:
    """The four Redis calls the OAuth stores make, in memory."""

    def __init__(self) -> None:
        self.data: dict[str, str] = {}

    def setex(self, key: str, ttl: object, value: str) -> None:
        del ttl
        self.data[key] = value

    def get(self, key: str) -> Optional[str]:
        return self.data.get(key)

    def getdel(self, key: str) -> Optional[str]:
        return self.data.pop(key, None)

    def delete(self, key: str) -> None:
        self.data.pop(key, None)

    def exists(self, key: str) -> bool:
        return key in self.data


def _challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


_VERIFIER = "v" * 43


@pytest.fixture
def fake() -> FakeAdapter:
    return FakeAdapter()


@pytest.fixture
def redis() -> MemoryRedis:
    return MemoryRedis()


@pytest.fixture
def client(db_session, fake, redis) -> Iterator[TestClient]:
    from auth_user_service.core.engine_sync import get_db
    from auth_user_service.main import app

    registry = ProviderRegistry({"testprov": fake, "google": google_adapter()})  # type: ignore[dict-item]
    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides[get_provider_registry] = lambda: registry
    try:
        with (
            patch(
                "auth_user_service.routes.oauth.get_redis_client", return_value=redis
            ),
            patch(
                "auth_user_service.routes.oauth.ExchangeRateLimiter.is_allowed",
                return_value=True,
            ),
        ):
            yield TestClient(app, raise_server_exceptions=False)
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_provider_registry, None)


def _login_url(client: TestClient, provider: str = "testprov") -> str:
    response = client.get(
        f"{_PREFIX}/oauth/{provider}/login-url/",
        params={"redirect_target": _TARGET, "code_challenge": _challenge(_VERIFIER)},
    )
    assert response.status_code == 200, response.text
    return response.json()["url"]


def _state_of(url: str) -> str:
    return parse_qs(urlsplit(url).query)["state"][0]


def _code_of(location: str) -> str:
    assert location.startswith(f"{_TARGET}#auth_code=")
    return location.split("#auth_code=", 1)[1]


def _exchange(client: TestClient, code: str):
    return client.post(
        f"{_PREFIX}/oauth/exchange/",
        json={"code": code, "code_verifier": _VERIFIER},
    )


# ── the whole way ────────────────────────────────────────────────────────────


def _assert_exchange_body(body: dict) -> None:
    """Every user field is a value the client schema accepts, or ``None``."""
    assert body["auth_provider"] == "testprov"
    assert "refresh_token" not in body and "code_challenge" not in body
    user = body["user"]
    assert set(user) == {"name", "email", "avatar"}
    for value in user.values():
        assert value is None or (isinstance(value, str) and value)
    assert user["name"] == "Fake User"
    assert user["email"] == "fake.user@example.com"
    assert user["avatar"] is None  # the adapter's "" never reaches the client


def test_a_test_provider_signs_in_through_a_get_callback(
    client, fake, redis, db_session
) -> None:
    url = _login_url(client)
    assert url.startswith("https://idp.test/authorize?")
    state = _state_of(url)

    callback = client.get(
        f"{_PREFIX}/oauth/testprov/callback/",
        params={"code": "idp-code", "state": state},
        follow_redirects=False,
    )
    assert callback.status_code == 307
    assert "set-cookie" not in callback.headers
    code = _code_of(callback.headers["location"])
    assert fake.exchanged and fake.exchanged[0][0] == "idp-code"

    exchanged = _exchange(client, code)
    assert exchanged.status_code == 200, exchanged.text
    _assert_exchange_body(exchanged.json())
    assert "refresh_token=" in exchanged.headers["set-cookie"]

    user = db_session.exec(
        select(User).where(User.email == "fake.user@example.com")
    ).one()
    assert user.provider == "testprov"
    assert user.oauth_user_id == "12345"  # an integer subject, as a string
    assert user.hashed_password is None
    session_row = db_session.exec(
        select(ClientSession).where(ClientSession.user_id == user.id)
    ).one()
    assert session_row.provider == "testprov"
    assert session_row.external_access_token is None


def test_a_test_provider_signs_in_through_a_form_post_callback(client) -> None:
    """Apple's ``form_post``: a cross-site POST with no cookie of ours."""
    state = _state_of(_login_url(client))
    callback = client.post(
        f"{_PREFIX}/oauth/testprov/callback/",
        data={"code": "idp-code", "state": state, "user": '{"name": {}}'},
        follow_redirects=False,
    )
    assert callback.status_code == 303
    code = _code_of(callback.headers["location"])
    exchanged = _exchange(client, code)
    assert exchanged.status_code == 200
    _assert_exchange_body(exchanged.json())


def test_the_state_is_single_use(client) -> None:
    state = _state_of(_login_url(client))
    params = {"code": "idp-code", "state": state}
    first = client.get(
        f"{_PREFIX}/oauth/testprov/callback/", params=params, follow_redirects=False
    )
    assert first.status_code == 307
    again = client.get(
        f"{_PREFIX}/oauth/testprov/callback/", params=params, follow_redirects=False
    )
    assert again.status_code == 400


def test_a_state_never_crosses_providers(client, fake) -> None:
    state = _state_of(_login_url(client, "google"))
    response = client.get(
        f"{_PREFIX}/oauth/testprov/callback/",
        params={"code": "idp-code", "state": state},
        follow_redirects=False,
    )
    assert response.status_code == 400
    assert fake.exchanged == []


@pytest.mark.parametrize(
    "method,path",
    [
        ("GET", "/oauth/github/login-url/"),
        ("GET", "/oauth/github/callback/"),
        ("POST", "/oauth/github/callback/"),
        ("GET", "/oauth/GitHub/login-url/"),
    ],
)
def test_an_unconfigured_provider_is_404(client, method: str, path: str) -> None:
    response = client.request(
        method,
        f"{_PREFIX}{path}",
        params={
            "redirect_target": _TARGET,
            "code_challenge": _challenge(_VERIFIER),
            "code": "c",
            "state": "s",
        },
        data={"code": "c", "state": "s"} if method == "POST" else None,
    )
    assert response.status_code == 404
    assert response.json() == {"detail": "Unknown OAuth provider."}


def test_the_callback_bounds_its_inputs(client) -> None:
    response = client.get(
        f"{_PREFIX}/oauth/testprov/callback/",
        params={"code": "c" * 5000, "state": "s"},
    )
    assert response.status_code == 422


def test_the_generic_login_url_validates_its_request(client) -> None:
    bad = client.get(
        f"{_PREFIX}/oauth/testprov/login-url/",
        params={"redirect_target": _TARGET},
    )
    assert bad.status_code == 400
    assert "code_challenge" in bad.json()["detail"]
    worse = client.get(
        f"{_PREFIX}/oauth/testprov/login-url/",
        params={"redirect_target": _TARGET, "code_challenge": "!!"},
    )
    assert worse.status_code == 400


def test_a_refused_sign_in_returns_the_neutral_code(client, fake, sample_user) -> None:
    """An email another account holds: refused, back to the target, no reason."""
    fake.subject = f"sub-{uuid.uuid4().hex}"
    fake.email = sample_user.email
    state = _state_of(_login_url(client))
    response = client.get(
        f"{_PREFIX}/oauth/testprov/callback/",
        params={"code": "idp-code", "state": state},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == f"{_TARGET}#auth_error=oauth_signin_failed"


@pytest.mark.anyio
async def test_an_adapter_without_its_callback_uri_fails_closed() -> None:
    adapter = FakeAdapter()
    adapter.redirect_uri = ""
    with patch("auth_user_service.routes.oauth.get_redis_client") as redis:
        with pytest.raises(HTTPException) as exc:
            await complete_callback(MagicMock(), adapter, "c", "s")  # type: ignore[arg-type]
    assert exc.value.status_code == 503
    redis.assert_not_called()


def test_the_refusal_detail_names_only_the_provider() -> None:
    assert _refusal_detail("google") == (
        "Google sign-in could not be completed for this account."
    )
    assert _refusal_detail("testprov") == (
        "Testprov sign-in could not be completed for this account."
    )


def test_callback_context_is_a_plain_record() -> None:
    context = _CallbackContext(
        code_verifier="v", redirect_target="t", code_challenge="c"
    )
    assert context.redirect_target == "t"


# ── binding per provider (S1's rules, every provider) ───────────────────────


def _resolve(session: Session, **overrides: object) -> User:
    values: dict[str, object] = {
        "provider": "testprov",
        "subject": f"sub-{uuid.uuid4().hex}",
        "email": f"p_{uuid.uuid4().hex[:10]}@example.com",
        "email_verified": True,
        "name": "Person",
        "avatar": None,
    }
    values.update(overrides)
    return OAuthIdentityController.resolve(
        session,
        ExternalIdentity.build(**values),  # type: ignore[arg-type]
    )


def _refusal(session: Session, **overrides: object) -> OAuthLoginRefused:
    with pytest.raises(OAuthLoginRefused) as exc:
        _resolve(session, **overrides)
    return exc.value


def test_the_same_subject_under_two_providers_is_two_accounts(
    db_session, google_user
) -> None:
    other = _resolve(db_session, subject=google_user.oauth_user_id)
    assert other.id != google_user.id
    assert other.provider == "testprov"
    assert other.oauth_user_id == google_user.oauth_user_id


def test_a_second_provider_never_enters_the_first_ones_account(
    db_session, google_user
) -> None:
    refusal = _refusal(db_session, email=google_user.email)
    assert refusal.reason is OAuthLoginRefusal.EMAIL_IN_USE
    assert refusal.user_id == google_user.id
    db_session.refresh(google_user)
    assert google_user.provider == "google"


def test_another_subject_of_the_same_provider_is_a_mismatch(db_session) -> None:
    first = _resolve(db_session)
    refusal = _refusal(db_session, email=first.email)
    assert refusal.reason is OAuthLoginRefusal.SUBJECT_MISMATCH


def test_an_existing_identity_keeps_signing_in_by_subject(db_session) -> None:
    first = _resolve(db_session, subject=777)
    again = _resolve(db_session, subject="777", email="changed@example.com")
    assert again.id == first.id


@pytest.mark.parametrize(
    "overrides,reason",
    [
        ({"email": None}, OAuthLoginRefusal.EMAIL_MISSING),
        ({"email": ""}, OAuthLoginRefusal.EMAIL_MISSING),
        ({"email_verified": "false"}, OAuthLoginRefusal.EMAIL_UNVERIFIED),
        ({"email_verified": None}, OAuthLoginRefusal.EMAIL_UNVERIFIED),
        ({"subject": None}, OAuthLoginRefusal.SUBJECT_MISSING),
        ({"subject": ""}, OAuthLoginRefusal.SUBJECT_MISSING),
    ],
)
def test_an_unverified_or_missing_email_or_subject_is_refused_with_its_reason(
    db_session, overrides: dict[str, object], reason: OAuthLoginRefusal
) -> None:
    before = db_session.exec(select(User)).all()
    assert _refusal(db_session, **overrides).reason is reason
    assert db_session.exec(select(User)).all() == before
