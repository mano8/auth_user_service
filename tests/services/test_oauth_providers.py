"""C4 — the provider-neutral identity model, the provider column, the registry.

Normalization tables: ``email_verified`` (``True``, ``"true"``, ``"false"``,
missing), integer subjects, names over 100, avatars that are relative,
``data:``, ``javascript:``, over 255, or valid.
"""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import sqlalchemy as sa
from alembic.autogenerate import produce_migrations, render_python_code
from alembic.runtime.migration import MigrationContext
from fastapi import FastAPI
from sqlmodel import SQLModel
from fastapi.testclient import TestClient

from auth_sdk_m8.controllers.meta import mount_service_meta
from auth_sdk_m8.schemas.base import AuthProviderType

from auth_user_service.core.config import check_oauth_provider_settings
from auth_user_service.core.service_meta import build_service_meta
from auth_user_service.db_models.provider import (
    ProviderIdType,
    is_provider_id,
    provider_value,
    render_alembic_item,
)
from auth_user_service.schemas.google import OAuthGoogleToken
from auth_user_service.services.identity_blocks import identity_digest
from auth_user_service.services.oauth_providers import (
    MAX_SUBJECT_LENGTH,
    ExternalIdentity,
    ProviderRegistry,
    build_registry,
    get_provider_registry,
    normalize_email_verified,
    normalize_subject,
)
from auth_user_service.services.oauth_providers.google import (
    GoogleOAuthAdapter,
    build_google_login_url,
    google_identity,
    google_tokens,
)
from tests.utils.oauth import google_adapter

_HTTPS = "https://cdn.example.com/a.png"


def _identity(**overrides: object) -> ExternalIdentity:
    values: dict[str, object] = {
        "provider": "testprov",
        "subject": "sub-1",
        "email": "a@example.com",
        "email_verified": True,
        "name": "Ada",
        "avatar": _HTTPS,
    }
    values.update(overrides)
    return ExternalIdentity.build(**values)  # type: ignore[arg-type]


# ── email_verified ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "value,expected",
    [
        (True, True),
        ("true", True),
        ("false", False),
        (False, False),
        (None, False),
        ("True", False),
        (1, False),
    ],
)
def test_email_verified_is_true_only_for_true_or_the_string_true(
    value: object, expected: bool
) -> None:
    assert normalize_email_verified(value) is expected
    assert _identity(email_verified=value).email_verified is expected


# ── subject ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "value,expected",
    [
        ("sub-1", "sub-1"),
        (12345, "12345"),
        ("0042", "0042"),
        ("s" * MAX_SUBJECT_LENGTH, "s" * MAX_SUBJECT_LENGTH),
        ("s" * (MAX_SUBJECT_LENGTH + 1), None),
        ("", None),
        (None, None),
        (True, None),
        (1.5, None),
    ],
)
def test_subject_is_a_bounded_non_empty_string(value: object, expected: object) -> None:
    assert normalize_subject(value) == expected


# ── profile fields (the SDK's rules) ─────────────────────────────────────────


@pytest.mark.parametrize(
    "avatar,expected",
    [
        (_HTTPS, _HTTPS),
        ("/relative/a.png", None),
        ("data:image/png;base64,AAAA", None),
        ("javascript:alert(1)", None),
        ("https://cdn.example.com/" + "a" * 232, None),  # 256 characters
        ("", None),
        (None, None),
        ("http://cdn.example.com/a.png", None),
    ],
)
def test_avatar_is_an_https_url_or_none(avatar: object, expected: object) -> None:
    assert _identity(avatar=avatar).avatar == expected


def test_http_avatar_only_when_allowed() -> None:
    url = "http://localhost/a.png"
    identity = ExternalIdentity.build(
        provider="testprov",
        subject="s",
        email="a@example.com",
        email_verified=True,
        name=None,
        avatar=url,
        allow_http_avatar=True,
    )
    assert identity.avatar == url


@pytest.mark.parametrize(
    "name,expected",
    [
        ("  Ada  ", "Ada"),
        ("", None),
        (None, None),
        ("n" * 150, "n" * 100),
    ],
)
def test_name_is_stripped_and_cut_at_100(name: object, expected: object) -> None:
    assert _identity(name=name).name == expected


@pytest.mark.parametrize(
    "email,expected",
    [(" A@Example.COM ", "a@example.com"), ("", None), (None, None), (42, None)],
)
def test_email_is_normalized_or_none(email: object, expected: object) -> None:
    assert _identity(email=email).email == expected


# ── Google onto the identity model ──────────────────────────────────────────


def test_google_token_without_name_or_picture_maps_to_none() -> None:
    token = OAuthGoogleToken(
        access_token="a",
        expires_in=3600,
        refresh_token="r",
        user_id="g-1",
        email="g@example.com",
        email_verified=True,
    )
    identity = google_identity(token)
    assert identity.provider == "google"
    assert identity.subject == "g-1"
    assert identity.name is None
    assert identity.avatar is None


def test_google_tokens_need_a_refresh_token() -> None:
    token = OAuthGoogleToken(access_token="a", expires_in=3600)
    assert google_tokens(token) is None
    full = OAuthGoogleToken(access_token="a", expires_in=60, refresh_token="r")
    tokens = google_tokens(full)
    assert tokens is not None and tokens.expires == 60


@pytest.mark.anyio
async def test_google_adapter_exchanges_with_its_fixed_callback() -> None:
    token = OAuthGoogleToken(
        access_token="a",
        expires_in=3600,
        refresh_token="r",
        user_id="g-1",
        email="g@example.com",
        email_verified=True,
    )
    adapter = google_adapter("https://auth.example.com/cb")
    with patch(
        "auth_user_service.services.oauth.OAuthController.get_google_access_token",
        new_callable=AsyncMock,
        return_value=token,
    ) as exchange:
        login = await adapter.exchange(code="c", code_verifier="v")
    exchange.assert_awaited_once_with(
        code="c", code_verifier="v", redirect_uri="https://auth.example.com/cb"
    )
    assert login.identity.subject == "g-1"
    assert login.tokens is not None


def test_google_login_url_is_unchanged() -> None:
    url = GoogleOAuthAdapter(
        client_id="cid", redirect_uri="https://a.example/cb"
    ).login_url(state="st", code_challenge="ch")
    assert url == build_google_login_url(
        client_id="cid",
        redirect_uri="https://a.example/cb",
        state="st",
        code_challenge="ch",
    )
    assert url.startswith("https://accounts.google.com/o/oauth2/v2/auth?")
    for part in (
        "response_type=code",
        "client_id=cid",
        "redirect_uri=https%3A%2F%2Fa.example%2Fcb",
        "scope=openid+email+profile",
        "state=st",
        "access_type=offline",
        "prompt=consent",
        "code_challenge=ch",
        "code_challenge_method=S256",
    ):
        assert part in url


# ── the provider column ──────────────────────────────────────────────────────


def test_provider_column_stores_upper_case_and_reads_lower_case() -> None:
    column = ProviderIdType()
    dialect = MagicMock()
    assert column.process_bind_param("github", dialect) == "GITHUB"
    assert column.process_bind_param(AuthProviderType.GOOGLE, dialect) == "GOOGLE"
    assert column.process_bind_param(None, dialect) is None
    assert column.process_result_value("GOOGLE", dialect) == "google"
    assert column.process_result_value(None, dialect) is None


@pytest.mark.parametrize("value", ["GitHub", "", "a", "a" * 33, "git hub"])
def test_provider_column_refuses_a_malformed_id(value: str) -> None:
    with pytest.raises(ValueError, match="invalid provider id"):
        ProviderIdType().process_bind_param(value, MagicMock())


def test_provider_value_of_the_constants_is_their_id() -> None:
    assert provider_value(AuthProviderType.GOOGLE) == "google"
    assert provider_value("github") == "github"
    assert is_provider_id("github") is True
    assert is_provider_id(42) is False


def test_alembic_renders_the_provider_column_as_a_plain_varchar() -> None:
    assert render_alembic_item("type", ProviderIdType(), None) == "sa.String(length=32)"
    assert render_alembic_item("type", sa.String(10), None) is False
    assert render_alembic_item("server_default", ProviderIdType(), None) is False


def _autogenerate_from_empty_database(**opts: object) -> str:
    """Render the revision autogenerate writes for the full model on an empty DB."""
    import auth_user_service.db_models  # noqa: F401  (registers every table)

    engine = sa.create_engine("sqlite://")
    with engine.connect() as connection:
        context = MigrationContext.configure(
            connection,
            opts={"target_metadata": SQLModel.metadata, **opts},
        )
        return render_python_code(
            produce_migrations(context, SQLModel.metadata).upgrade_ops,
            render_item=opts.get("render_item"),  # type: ignore[arg-type]
        )


def test_an_autogenerated_revision_never_imports_application_code() -> None:
    """A fresh stack autogenerates its first revision at boot (hardened_m8).

    Without the hook the revision names ``auth_user_service...ProviderIdType``
    and fails with ``NameError``; with it, both provider columns are plain
    ``VARCHAR(32)``.
    """
    default = _autogenerate_from_empty_database()
    assert "auth_user_service.db_models.provider.ProviderIdType" in default

    code = _autogenerate_from_empty_database(render_item=render_alembic_item)
    assert "auth_user_service" not in code
    assert code.count("sa.Column('provider', sa.String(length=32)") == 2


def test_identity_digest_of_a_google_block_is_unchanged() -> None:
    """A block written before C4 (enum ``.value``) still matches."""
    assert identity_digest(AuthProviderType.GOOGLE, "s") == identity_digest(
        "google", "s"
    )


# ── registry ─────────────────────────────────────────────────────────────────


class _Fake:
    provider_id = "testprov"
    redirect_uri = "https://auth.example.com/oauth/testprov/callback/"


def test_registry_lists_enabled_ids_sorted_and_resolves_them() -> None:
    fake = _Fake()
    registry = ProviderRegistry({"testprov": fake, "google": google_adapter()})  # type: ignore[dict-item]
    assert registry.enabled_ids() == ["google", "testprov"]
    assert registry.get("testprov") is fake
    assert registry.get("github") is None


def test_registry_refuses_an_adapter_under_another_id() -> None:
    with pytest.raises(ValueError, match="another id"):
        ProviderRegistry({"other": _Fake()})  # type: ignore[dict-item]


def test_build_registry_enables_google_only_when_configured() -> None:
    config = MagicMock()
    config.GOOGLE_CLIENT_ID = None
    config.GOOGLE_OAUTH_REDIRECT_URI = ""
    assert build_registry(config).enabled_ids() == []
    config.GOOGLE_CLIENT_ID = MagicMock()
    config.GOOGLE_CLIENT_ID.get_secret_value.return_value = "cid"
    config.GOOGLE_OAUTH_REDIRECT_URI = "https://a.example/cb"
    config.ENVIRONMENT = "production"
    assert build_registry(config).enabled_ids() == ["google"]


def test_the_process_registry_is_built_once_from_settings() -> None:
    assert get_provider_registry() is get_provider_registry()
    assert get_provider_registry().enabled_ids() == ["google"]


# ── /meta lists enabled provider ids ─────────────────────────────────────────


def test_meta_lists_the_enabled_provider_ids() -> None:
    assert build_service_meta().oauth_providers == ["google"]
    assert build_service_meta(["github", "google"]).oauth_providers == [
        "github",
        "google",
    ]
    app = FastAPI()
    mount_service_meta(app, build_service_meta(["google"]), prefix="/user")
    body = TestClient(app).get("/user/meta").json()
    assert body["oauth_providers"] == ["google"]
    assert set(body) == {
        "service",
        "version",
        "api_version",
        "contract",
        "oauth_providers",
    }


# ── per-provider settings rule ───────────────────────────────────────────────


def _check(**overrides: object) -> bool:
    values: dict[str, object] = {
        "prefix": "TESTPROV",
        "label": "Testprov",
        "client_id": "id",
        "client_secret": "secret",
        "redirect_uri": "https://auth.example.com/oauth/testprov/callback/",
        "environment": "production",
        "callback_example": "https://auth.example.com/oauth/testprov/callback/",
    }
    values.update(overrides)
    return check_oauth_provider_settings(**values)  # type: ignore[arg-type]


def test_a_provider_is_enabled_only_when_fully_set() -> None:
    assert _check() is True
    assert _check(client_id=None, client_secret=None) is False


@pytest.mark.parametrize(
    "overrides,message",
    [
        ({"client_secret": None}, "TESTPROV_CLIENT_ID and TESTPROV_CLIENT_SECRET"),
        ({"redirect_uri": ""}, "TESTPROV_OAUTH_REDIRECT_URI is required"),
        ({"redirect_uri": "/cb"}, "absolute http"),
        ({"redirect_uri": "https://a.example/cb#x"}, "fragment"),
        ({"redirect_uri": "http://a.example/cb"}, "https unless"),
    ],
)
def test_a_half_set_provider_fails_startup(
    overrides: dict[str, object], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        _check(**overrides)
