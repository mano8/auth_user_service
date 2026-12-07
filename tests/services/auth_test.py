"""Unit tests for services.auth.AuthController."""

import base64
import hashlib
import uuid
from datetime import timedelta
from unittest.mock import MagicMock, patch

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import HTTPException
from pydantic import SecretStr

from auth_sdk_m8.schemas.base import RoleType

import auth_user_service.services.auth as _auth_module
from auth_user_service.core.key_ids import derive_kid
from auth_user_service.db_models.sessions import ClientSession
from auth_user_service.services.auth import AuthController, _resolve_kid
from tests.utils.fresh import lock_owner

# A real 2048-bit public key: since W1.1 the fallback digests the SPKI **DER**
# bytes, so the placeholder PEM these tests used to carry no longer parses.
_TEST_PUBLIC_PEM = (
    rsa.generate_private_key(public_exponent=65537, key_size=2048)
    .public_key()
    .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    .decode()
)


class TestResolveKid:
    def test_symmetric_algo_returns_none(self):
        with patch("auth_user_service.services.auth.settings") as mock_cfg:
            mock_cfg.ACCESS_TOKEN_ALGORITHM = "HS256"
            assert _resolve_kid("HS256") is None

    def test_asymmetric_explicit_key_id_returned(self):
        with patch("auth_user_service.services.auth.settings") as mock_cfg:
            mock_cfg.ACCESS_KEY_ID = "my-key-id"
            mock_cfg.ACCESS_PUBLIC_KEY = _TEST_PUBLIC_PEM
            result = _resolve_kid("RS256")
        assert result == "my-key-id"

    def test_asymmetric_falls_back_to_pubkey_fingerprint(self):
        expected = derive_kid(_TEST_PUBLIC_PEM)

        with patch("auth_user_service.services.auth.settings") as mock_cfg:
            mock_cfg.ACCESS_KEY_ID = None
            mock_cfg.ACCESS_PUBLIC_KEY = _TEST_PUBLIC_PEM
            result = _resolve_kid("RS256")

        assert result == expected
        # W1.1 / J2: no longer the digest of the PEM text.
        assert (
            result != hashlib.sha256(_TEST_PUBLIC_PEM.strip().encode()).hexdigest()[:16]
        )

    def test_asymmetric_empty_key_id_falls_back(self):
        with patch("auth_user_service.services.auth.settings") as mock_cfg:
            mock_cfg.ACCESS_KEY_ID = ""
            mock_cfg.ACCESS_PUBLIC_KEY = _TEST_PUBLIC_PEM
            result = _resolve_kid("ES256")

        assert result is not None
        assert len(result) == 16


class TestGenerateCodeVerifier:
    def test_returns_string(self):
        verifier = AuthController.generate_code_verifier()
        assert isinstance(verifier, str)

    def test_is_url_safe_base64_without_padding(self):
        verifier = AuthController.generate_code_verifier()
        assert "=" not in verifier
        assert "+" not in verifier
        assert "/" not in verifier

    def test_length_is_43_chars(self):
        # 32 bytes → 43 chars of base64url without padding
        verifier = AuthController.generate_code_verifier()
        assert len(verifier) == 43

    def test_each_call_produces_unique_value(self):
        v1 = AuthController.generate_code_verifier()
        v2 = AuthController.generate_code_verifier()
        assert v1 != v2


class TestGenerateCodeChallenge:
    def test_is_sha256_of_verifier_base64url(self):
        verifier = "testverifier123"
        expected_digest = hashlib.sha256(verifier.encode()).digest()
        expected = base64.urlsafe_b64encode(expected_digest).decode().rstrip("=")

        result = AuthController.generate_code_challenge(verifier)

        assert result == expected

    def test_no_padding(self):
        verifier = AuthController.generate_code_verifier()
        challenge = AuthController.generate_code_challenge(verifier)
        assert "=" not in challenge

    def test_challenge_differs_from_verifier(self):
        verifier = AuthController.generate_code_verifier()
        challenge = AuthController.generate_code_challenge(verifier)
        assert challenge != verifier

    def test_deterministic_for_same_input(self):
        verifier = "fixed_test_verifier"
        c1 = AuthController.generate_code_challenge(verifier)
        c2 = AuthController.generate_code_challenge(verifier)
        assert c1 == c2


class TestCreateState:
    def test_returns_string(self):
        state = AuthController.create_state()
        assert isinstance(state, str)

    def test_sufficient_length(self):
        state = AuthController.create_state()
        assert len(state) >= 16

    def test_each_call_is_unique(self):
        s1 = AuthController.create_state()
        s2 = AuthController.create_state()
        assert s1 != s2


class TestGetGoogleLoginUrl:
    """AuthController.get_google_login_url returns (url, state, pkce_verifier).

    Redis storage is the caller's responsibility (routes/oauth_login.py).
    """

    def test_returns_google_oauth_url(self):
        with patch("auth_user_service.services.auth.settings") as mock_cfg:
            mock_cfg.GOOGLE_CLIENT_ID = MagicMock()
            mock_cfg.GOOGLE_CLIENT_ID.get_secret_value.return_value = "test-client-id"
            url, state, verifier = AuthController.get_google_login_url(
                "http://localhost/callback"
            )
        assert url.startswith("https://accounts.google.com/o/oauth2/v2/auth?")
        assert "response_type=code" in url
        assert "code_challenge_method=S256" in url
        assert "access_type=offline" in url
        assert "prompt=consent" in url

    def test_returns_state_and_pkce_verifier(self):
        """Caller receives state and verifier to store in OAuthSessionStore."""
        with patch("auth_user_service.services.auth.settings") as mock_cfg:
            mock_cfg.GOOGLE_CLIENT_ID = MagicMock()
            mock_cfg.GOOGLE_CLIENT_ID.get_secret_value.return_value = "test-id"
            url, state, verifier = AuthController.get_google_login_url(
                "http://localhost/callback"
            )
        assert isinstance(state, str) and state
        assert isinstance(verifier, str) and len(verifier) == 43

    def test_url_without_redirect_uri(self):
        with patch("auth_user_service.services.auth.settings") as mock_cfg:
            mock_cfg.GOOGLE_CLIENT_ID = MagicMock()
            mock_cfg.GOOGLE_CLIENT_ID.get_secret_value.return_value = "test-id"
            url, state, verifier = AuthController.get_google_login_url()
        assert "https://accounts.google.com/o/oauth2/v2/auth?" in url


class TestAuthenticate:
    def test_valid_credentials_returns_user(self, db_session, sample_user):
        from tests.conftest import TEST_PASSWORD

        result = AuthController.authenticate(
            session=db_session,
            email=sample_user.email,
            password=TEST_PASSWORD,
        )

        assert result is not None
        assert str(result.id) == str(sample_user.id)

    def test_wrong_password_returns_none(self, db_session, sample_user):
        result = AuthController.authenticate(
            session=db_session,
            email=sample_user.email,
            password="wrongpassword",
        )

        assert result is None

    def test_unknown_email_returns_none(self, db_session):
        result = AuthController.authenticate(
            session=db_session,
            email="nobody@example.com",
            password="anypassword",
        )

        assert result is None


class TestGetTokensExpire:
    def test_returns_two_timedeltas(self):
        access_delta, refresh_delta = AuthController.get_tokens_expire()

        assert isinstance(access_delta, timedelta)
        assert isinstance(refresh_delta, timedelta)

    def test_access_token_expires_before_refresh(self):
        access_delta, refresh_delta = AuthController.get_tokens_expire()
        assert access_delta < refresh_delta


class TestCreateAuthTokens:
    def test_returns_three_strings(self):
        user = MagicMock()
        user.id = str(uuid.uuid4())
        user.full_name = "Test User"
        user.email = "test@example.com"
        user.avatar = None
        user.is_active = True
        user.email_verified = True
        user.is_superuser = False
        user.role = "user"
        user.auth_generation = 1

        access_token, refresh_token, jti = AuthController.create_auth_tokens(user=user)

        assert isinstance(access_token, str)
        assert isinstance(refresh_token, str)
        assert isinstance(jti, str)
        assert uuid.UUID(jti)

    def test_inconsistent_privilege_claims_fail_closed(self, caplog):
        # A persisted inconsistent pair (is_superuser=True with a non-SUPERADMIN
        # role) must never be signed: the single signing chokepoint fails closed
        # with a 500 and emits a bounded security event carrying only the reason
        # code — never the raw claim values.
        import logging

        user = MagicMock()
        user.id = str(uuid.uuid4())
        user.full_name = "Bad Pair"
        user.email = "bad@example.com"
        user.avatar = None
        user.is_active = True
        user.email_verified = True
        user.is_superuser = True
        user.role = RoleType.USER

        with caplog.at_level(logging.CRITICAL):
            with pytest.raises(HTTPException) as exc_info:
                AuthController.create_auth_tokens(user=user)

        assert exc_info.value.status_code == 500
        assert "token.sign.blocked" in caplog.text
        assert "inconsistent_privilege_claims" in caplog.text
        # The bounded event never leaks the raw role/flag claim values.
        assert "SUPERADMIN" not in caplog.text

    def test_jti_is_valid_uuid(self):
        user = MagicMock()
        user.id = str(uuid.uuid4())
        user.full_name = "User"
        user.email = "u@example.com"
        user.avatar = None
        user.is_active = True
        user.email_verified = True
        user.is_superuser = False
        user.role = "user"
        user.auth_generation = 1

        _, _, jti = AuthController.create_auth_tokens(user=user)

        uuid.UUID(jti)  # raises ValueError if not a valid UUID

    def test_tenant_id_claim_present_when_user_has_tenant(self):
        user = MagicMock()
        user.id = str(uuid.uuid4())
        user.full_name = "User"
        user.email = "u@example.com"
        user.avatar = None
        user.is_active = True
        user.email_verified = True
        user.is_superuser = False
        user.role = "user"
        tenant = uuid.uuid4()
        user.tenant_id = tenant

        captured = {}

        def _capture(*, data, **_kwargs):
            captured["data"] = data
            return ("acc_tok", str(uuid.uuid4()))

        with (
            patch.object(
                _auth_module.SecurityHelper,
                "create_access_token",
                side_effect=_capture,
            ),
            patch.object(
                _auth_module.SecurityHelper,
                "create_refresh_token",
                return_value=("ref_tok", str(uuid.uuid4())),
            ),
        ):
            AuthController.create_auth_tokens(user=user)

        # The string claim flows into TokenAccessData (model_dump encodes it verbatim).
        assert captured["data"].tenant_id == str(tenant)

    def test_tenant_id_claim_none_when_user_has_no_tenant(self):
        user = MagicMock()
        user.id = str(uuid.uuid4())
        user.full_name = "User"
        user.email = "u@example.com"
        user.avatar = None
        user.is_active = True
        user.email_verified = True
        user.is_superuser = False
        user.role = "user"
        user.tenant_id = None

        captured = {}

        def _capture(*, data, **_kwargs):
            captured["data"] = data
            return ("acc_tok", str(uuid.uuid4()))

        with (
            patch.object(
                _auth_module.SecurityHelper,
                "create_access_token",
                side_effect=_capture,
            ),
            patch.object(
                _auth_module.SecurityHelper,
                "create_refresh_token",
                return_value=("ref_tok", str(uuid.uuid4())),
            ),
        ):
            AuthController.create_auth_tokens(user=user)

        assert captured["data"].tenant_id is None

    def test_rs256_missing_private_key_raises(self):
        user = MagicMock()
        user.id = str(uuid.uuid4())
        user.full_name = "User"
        user.email = "u@example.com"
        user.avatar = None
        user.is_active = True
        user.email_verified = True
        user.is_superuser = False
        user.role = "user"

        with patch("auth_user_service.services.auth.settings") as mock_cfg:
            mock_cfg.ACCESS_TOKEN_ALGORITHM = "RS256"
            mock_cfg.ACCESS_PRIVATE_KEY = None
            mock_cfg.ACCESS_TOKEN_EXPIRE_MINUTES = 30
            mock_cfg.REFRESH_TOKEN_EXPIRE_MINUTES = 120
            with pytest.raises(ValueError, match="ACCESS_PRIVATE_KEY"):
                AuthController.create_auth_tokens(user=user)

    def test_rs256_with_private_key_creates_tokens(self):
        user = MagicMock()
        user.id = str(uuid.uuid4())
        user.full_name = "User"
        user.email = "u@example.com"
        user.avatar = None
        user.is_active = True
        user.email_verified = True
        user.is_superuser = False
        user.role = "user"

        fake_jti = str(uuid.uuid4())
        fake_priv = SecretStr(
            "-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----"
        )
        fake_refresh = SecretStr("Zz1_fake-refresh-secret-long-enough-12345678")

        with (
            patch("auth_user_service.services.auth.settings") as mock_cfg,
            patch.object(
                _auth_module.SecurityHelper,
                "create_access_token",
                return_value=("acc_tok", fake_jti),
            ),
            patch.object(
                _auth_module.SecurityHelper,
                "create_refresh_token",
                return_value=("ref_tok", fake_jti),
            ),
        ):
            mock_cfg.ACCESS_TOKEN_ALGORITHM = "RS256"
            mock_cfg.ACCESS_PRIVATE_KEY = fake_priv
            mock_cfg.ACCESS_TOKEN_EXPIRE_MINUTES = 30
            mock_cfg.REFRESH_TOKEN_EXPIRE_MINUTES = 120
            mock_cfg.REFRESH_SECRET_KEY = fake_refresh
            mock_cfg.REFRESH_TOKEN_ALGORITHM = "HS256"
            access, refresh, jti = AuthController.create_auth_tokens(user=user)

        assert access == "acc_tok"
        assert refresh == "ref_tok"
        assert jti == fake_jti


class TestCreateAuthSession:
    def test_creates_new_session(self, db_session, sample_user):
        _, refresh_token, jti = AuthController.create_auth_tokens(user=sample_user)

        session_item = AuthController.create_auth_session(
            session=db_session,
            owner=lock_owner(db_session, sample_user),
            jti=jti,
            refresh_token=refresh_token,
        )

        assert session_item is not None
        assert session_item.jwt_jti == jti

    def test_creates_session_with_external_tokens(self, db_session, sample_user):
        from pydantic import SecretStr
        from auth_sdk_m8.schemas.auth import ExternalTokensData

        _, refresh_token, jti = AuthController.create_auth_tokens(user=sample_user)

        ext = ExternalTokensData(
            access=SecretStr("ext_access_token"),
            refresh=SecretStr("ext_refresh_token"),
            expires=3600,
        )

        session_item = AuthController.create_auth_session(
            session=db_session,
            owner=lock_owner(db_session, sample_user),
            jti=jti + "_ext",
            refresh_token=refresh_token,
            external_token=ext,
        )

        assert session_item.external_access_token is not None
        assert session_item.external_refresh_token is not None
        assert session_item.external_token_expires_at is not None


class TestLockOwnerForSigning:
    """Fresh, row-locked re-read of the persisted owner before signing (3.4, S1F)."""

    def test_returns_current_persisted_row(self, db_session, sample_user):
        # A concurrent write commits a role change; the fresh re-read must see it
        # even though an identity-map object was populated earlier in the request.
        cached = AuthController.lock_owner_for_signing(
            session=db_session, user_id=sample_user.id
        )
        assert cached is not None
        sample_user.role = RoleType.WRITER
        db_session.add(sample_user)
        db_session.commit()

        reloaded = AuthController.lock_owner_for_signing(
            session=db_session, user_id=sample_user.id
        )
        assert reloaded is not None
        assert reloaded.user.role == RoleType.WRITER
        # The lock is the one session writers demand: held in this transaction.
        assert reloaded.transaction is db_session.get_transaction()

    def test_missing_user_returns_none(self, db_session):
        assert (
            AuthController.lock_owner_for_signing(
                session=db_session, user_id=uuid.uuid4()
            )
            is None
        )


class TestRefreshLineageIsCurrent:
    """Generation revalidation of the refreshed session lineage (3.4, 3.5.1)."""

    def _make_session(self, db_session, user, jti, generation):
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc)
        client_session = ClientSession(
            id=str(uuid.uuid4()),
            user_id=user.id,
            provider=user.provider,
            jwt_jti=jti,
            refresh_token_hash="c" * 64,
            jwt_expires_at=now + timedelta(hours=1),
            refresh_expires_at=now + timedelta(days=7),
            revoked=False,
            auth_generation=generation,
        )
        db_session.add(client_session)
        db_session.commit()
        return client_session

    def test_current_generation_is_current(self, db_session, sample_user):
        jti = str(uuid.uuid4())
        self._make_session(db_session, sample_user, jti, sample_user.auth_generation)
        assert (
            AuthController.refresh_lineage_is_current(
                session=db_session, user=sample_user, session_jti=jti
            )
            is True
        )

    def test_stale_generation_is_not_current(self, db_session, sample_user):
        jti = str(uuid.uuid4())
        self._make_session(
            db_session, sample_user, jti, sample_user.auth_generation - 1
        )
        assert (
            AuthController.refresh_lineage_is_current(
                session=db_session, user=sample_user, session_jti=jti
            )
            is False
        )

    def test_legacy_null_generation_is_not_current(self, db_session, sample_user):
        jti = str(uuid.uuid4())
        self._make_session(db_session, sample_user, jti, None)
        assert (
            AuthController.refresh_lineage_is_current(
                session=db_session, user=sample_user, session_jti=jti
            )
            is False
        )

    def test_missing_session_is_not_current(self, db_session, sample_user):
        assert (
            AuthController.refresh_lineage_is_current(
                session=db_session, user=sample_user, session_jti=str(uuid.uuid4())
            )
            is False
        )
