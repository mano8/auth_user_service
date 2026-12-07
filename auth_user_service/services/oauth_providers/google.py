"""Google, the first :class:`OAuthProviderAdapter` (C4).

Behaviour is Google sign-in as it was before ``C4``: the same authorization
URL (``openid email profile``, offline access, consent, S256 PKCE), the same
token exchange and ``id_token`` verification
(:meth:`~auth_user_service.services.oauth.OAuthController.get_google_access_token`),
the same settings (``GOOGLE_CLIENT_ID``, ``GOOGLE_CLIENT_SECRET``,
``GOOGLE_OAUTH_REDIRECT_URI``). Only the result changed shape: Google's claims
become an :class:`ExternalIdentity`, so a missing ``name`` or ``picture`` is
``None`` rather than a validation failure.
"""

from typing import Optional
from urllib.parse import quote_plus

from pydantic import SecretStr

from auth_sdk_m8.schemas.auth import ExternalTokensData
from auth_sdk_m8.schemas.base import AuthProviderType

from auth_user_service.schemas.google import OAuthGoogleToken
from auth_user_service.services.oauth import OAuthController
from auth_user_service.services.oauth_providers.base import (
    ExternalIdentity,
    ProviderLogin,
)

GOOGLE_PROVIDER_ID = AuthProviderType.GOOGLE.value
_AUTHORIZATION_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"


def build_google_login_url(
    *, client_id: str, redirect_uri: str, state: str, code_challenge: str
) -> str:
    """Return Google's authorization URL for one sign-in attempt."""
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": "openid email profile",
        "state": state,
        "access_type": "offline",
        "prompt": "consent",
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    query = "&".join(f"{k}={quote_plus(v)}" for k, v in params.items())
    return f"{_AUTHORIZATION_ENDPOINT}?{query}"


def google_identity(
    token: OAuthGoogleToken, *, allow_http_avatar: bool = False
) -> ExternalIdentity:
    """Map Google's verified ``id_token`` claims onto an :class:`ExternalIdentity`."""
    return ExternalIdentity.build(
        provider=GOOGLE_PROVIDER_ID,
        subject=token.user_id,
        email=token.email,
        email_verified=token.email_verified,
        name=token.name,
        avatar=token.picture,
        allow_http_avatar=allow_http_avatar,
    )


def google_tokens(token: OAuthGoogleToken) -> Optional[ExternalTokensData]:
    """Return Google's tokens for the session, or ``None`` without a refresh token."""
    if not token.access_token or not token.refresh_token or token.expires_in is None:
        return None
    return ExternalTokensData(
        expires=token.expires_in,
        access=SecretStr(token.access_token),
        refresh=SecretStr(token.refresh_token),
    )


class GoogleOAuthAdapter:
    """Google sign-in (OpenID Connect, authorization code with PKCE)."""

    provider_id = GOOGLE_PROVIDER_ID

    def __init__(
        self, *, client_id: str, redirect_uri: str, allow_http_avatar: bool = False
    ) -> None:
        self._client_id = client_id
        self.redirect_uri = redirect_uri
        self._allow_http_avatar = allow_http_avatar

    def login_url(self, *, state: str, code_challenge: str) -> str:
        """Return Google's authorization URL for this *state* and challenge."""
        return build_google_login_url(
            client_id=self._client_id,
            redirect_uri=self.redirect_uri,
            state=state,
            code_challenge=code_challenge,
        )

    async def exchange(self, *, code: str, code_verifier: str) -> ProviderLogin:
        """Exchange the code with Google and verify its ``id_token``."""
        token = await OAuthController.get_google_access_token(
            code=code, code_verifier=code_verifier, redirect_uri=self.redirect_uri
        )
        return ProviderLogin(
            identity=google_identity(token, allow_http_avatar=self._allow_http_avatar),
            tokens=google_tokens(token),
        )
