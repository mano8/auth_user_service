"""S1D: the ``gen`` and ``sid`` claims, and consumers ignoring them.

Access and refresh tokens carry the owner's ``auth_generation`` (``gen``) and
the session family (``sid``). Token creation is issuer code; the published SDK
payload models set no ``extra`` policy, so a consumer built on the SDK parses
such a token unchanged.
"""

from __future__ import annotations

import base64
import json
import uuid
from datetime import timedelta
from unittest.mock import MagicMock

import pytest

from auth_sdk_m8.schemas.auth import TokenAccessData, TokenSecret, TokenUserData
from auth_sdk_m8.security import build_access_validator

from auth_user_service.core.config import settings
from auth_user_service.core.security import SecurityHelper
from auth_user_service.core.session_claims import (
    GEN_CLAIM,
    SID_CLAIM,
    SessionClaims,
    new_session_family,
    read_session_claims,
)
from auth_user_service.services.auth import AuthController


def _segment(payload: object) -> str:
    raw = json.dumps(payload).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _token(payload: object) -> str:
    """A compact JWS shape around *payload*; the signature is irrelevant here."""
    return f"e30.{_segment(payload)}.sig"


def _user(generation: int = 7) -> MagicMock:
    user = MagicMock()
    user.id = uuid.uuid4()
    user.full_name = "Claims User"
    user.email = "claims@example.com"
    user.avatar = None
    user.is_active = True
    user.email_verified = True
    user.is_superuser = False
    user.role = "user"
    user.tenant_id = None
    user.auth_generation = generation
    return user


class TestReadSessionClaims:
    def test_reads_all_three(self) -> None:
        family = new_session_family()
        claims = read_session_claims(
            _token({"jti": "j-1", GEN_CLAIM: 3, SID_CLAIM: family})
        )
        assert claims == SessionClaims(jti="j-1", gen=3, sid=family)

    @pytest.mark.parametrize(
        "token",
        [
            "not-a-jwt",
            "a.b",
            "e30.!!!.sig",
            "e30.bm90IGpzb24.sig",  # "not json"
            f"e30.{_segment([1, 2])}.sig",  # JSON, but not an object
        ],
    )
    def test_malformed_token_reads_as_absent(self, token: str) -> None:
        assert read_session_claims(token) == SessionClaims()

    @pytest.mark.parametrize("gen", [True, 0, -1, "3", 2.5, None])
    def test_malformed_generation_reads_as_absent(self, gen: object) -> None:
        assert read_session_claims(_token({"jti": "j", GEN_CLAIM: gen})).gen is None

    @pytest.mark.parametrize("sid", ["short", "x" * 65, "has space in it!!", 12, None])
    def test_malformed_family_reads_as_absent(self, sid: object) -> None:
        assert read_session_claims(_token({"jti": "j", SID_CLAIM: sid})).sid is None

    @pytest.mark.parametrize("jti", ["", 5, None])
    def test_malformed_jti_reads_as_absent(self, jti: object) -> None:
        assert read_session_claims(_token({"jti": jti})).jti is None

    def test_new_families_are_distinct_and_well_formed(self) -> None:
        first, second = new_session_family(), new_session_family()
        assert first != second
        assert read_session_claims(_token({SID_CLAIM: first})).sid == first


class TestTokensCarryTheClaims:
    def test_access_and_refresh_carry_gen_and_sid(self) -> None:
        family = new_session_family()
        access, refresh, jti = AuthController.create_auth_tokens(
            user=_user(generation=7), session_family=family
        )
        for token in (access, refresh):
            assert read_session_claims(token) == SessionClaims(
                jti=jti, gen=7, sid=family
            )

    def test_without_a_family_only_gen_is_added(self) -> None:
        """stateless issues no family."""
        access, refresh, _ = AuthController.create_auth_tokens(user=_user(4))
        for token in (access, refresh):
            claims = read_session_claims(token)
            assert claims.gen == 4
            assert claims.sid is None

    def test_no_session_claims_adds_nothing(self) -> None:
        token, _ = SecurityHelper.create_access_token(
            data=TokenAccessData(sub=str(uuid.uuid4()), email="plain@example.com"),
            expires_delta=timedelta(minutes=5),
            secrets=TokenSecret(
                secret_key=settings.ACCESS_SECRET_KEY,
                algorithm=settings.ACCESS_TOKEN_ALGORITHM,
            ),
        )
        assert read_session_claims(token).gen is None


class TestConsumersIgnoreTheClaims:
    def test_published_sdk_validator_parses_a_token_with_gen_and_sid(self) -> None:
        """A consumer validator built by the published SDK accepts the token."""
        access, _, jti = AuthController.create_auth_tokens(
            user=_user(9), session_family=new_session_family()
        )
        payload = build_access_validator(settings).validate_access_token(access)
        assert isinstance(payload, TokenUserData)
        assert payload.jti == jti
        assert not hasattr(payload, GEN_CLAIM)
        assert not hasattr(payload, SID_CLAIM)


def test_a_family_alone_embeds_only_sid() -> None:
    family = new_session_family()
    assert SessionClaims(sid=family).as_token_claims() == {SID_CLAIM: family}
