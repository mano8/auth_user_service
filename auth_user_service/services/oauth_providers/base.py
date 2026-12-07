"""The provider-neutral identity model and the adapter contract (C4).

Every OAuth provider reports who signed in in its own shape: Google's ``sub``
and boolean ``email_verified``, GitHub's integer ``id`` and an email from a
second call, Apple's ``email_verified`` as the **string** ``"true"``, Microsoft
with no verified email and no picture URL. An adapter turns that into one
:class:`ExternalIdentity`, built only through :meth:`ExternalIdentity.build`,
which applies the SDK's profile rules (:mod:`auth_sdk_m8.utils.profile`) and
this module's subject and verification rules. Nothing after the adapter knows
which provider it was.

Issuer-only: no consumer ever sees an external identity, a callback, or a
client secret, so none of this lives in ``auth-sdk-m8``.
"""

from dataclasses import dataclass
from typing import Optional, Protocol

from auth_sdk_m8.schemas.auth import ExternalTokensData
from auth_sdk_m8.utils.email import normalize_email
from auth_sdk_m8.utils.profile import normalize_avatar_url, normalize_profile_name

#: Longest provider subject kept; a longer one is not a subject (``None``).
MAX_SUBJECT_LENGTH = 255


def normalize_subject(subject: object) -> Optional[str]:
    """Return the provider's stable subject as a non-empty string, or ``None``.

    A string is kept as given (never stripped or case-folded: it is an opaque
    identifier); an integer (GitHub's ``id``) becomes its decimal string. A
    ``bool``, an empty string, or one longer than :data:`MAX_SUBJECT_LENGTH`
    is not a subject.
    """
    if isinstance(subject, bool):
        return None
    if isinstance(subject, int):
        subject = str(subject)
    if not isinstance(subject, str) or not subject:
        return None
    if len(subject) > MAX_SUBJECT_LENGTH:
        return None
    return subject


def normalize_email_verified(value: object) -> bool:
    """Whether the provider asserted the email verified.

    ``True`` only for the boolean ``True`` or the exact string ``"true"``
    (Apple's form). ``"false"``, ``"True"``, ``1``, a missing claim and anything
    else are not an assertion.
    """
    return value is True or value == "true"


def normalize_identity_email(email: object) -> Optional[str]:
    """Return the normalized email, or ``None`` when there is none."""
    if not isinstance(email, str):
        return None
    normalized = normalize_email(email)
    return normalized or None


@dataclass(frozen=True)
class ExternalIdentity:
    """Who signed in with an OAuth provider, in one shape for every provider.

    ``subject`` is ``None`` when the provider gave no usable one, ``email``
    when it gave none: the identity rules refuse both with their own reason
    instead of failing here. ``name`` and ``avatar`` are each a value the
    client schemas accept, or ``None``.
    """

    provider: str
    subject: Optional[str]
    email: Optional[str]
    email_verified: bool
    name: Optional[str]
    avatar: Optional[str]

    @classmethod
    def build(
        cls,
        *,
        provider: str,
        subject: object,
        email: object,
        email_verified: object,
        name: object,
        avatar: object,
        allow_http_avatar: bool = False,
    ) -> "ExternalIdentity":
        """Build an identity from a provider's raw claims, normalizing each.

        Args:
            provider: The adapter's provider id.
            subject: The provider's stable user id (string or integer).
            email: The asserted email address, if any.
            email_verified: The provider's verification assertion, if any.
            name: The display name, if any.
            avatar: The picture URL, if any.
            allow_http_avatar: Keep an ``http`` avatar; local issuer only.

        Returns:
            The normalized :class:`ExternalIdentity`.
        """
        return cls(
            provider=provider,
            subject=normalize_subject(subject),
            email=normalize_identity_email(email),
            email_verified=normalize_email_verified(email_verified),
            name=normalize_profile_name(name),
            avatar=normalize_avatar_url(avatar, allow_http=allow_http_avatar),
        )


@dataclass(frozen=True)
class ProviderLogin:
    """What an adapter's code exchange returns.

    ``tokens`` are the provider's own tokens, stored encrypted on the session
    when the provider issues a refresh token; ``None`` otherwise.
    """

    identity: ExternalIdentity
    tokens: Optional[ExternalTokensData] = None


class OAuthProviderAdapter(Protocol):
    """One configured OAuth provider.

    The adapter owns the provider's URLs, scopes, claims and client secret; the
    routes own the state, the PKCE verifier, the redirect target and the
    account rules, identically for every provider.
    """

    #: The provider id (``ProviderId``), e.g. ``"google"``.
    provider_id: str
    #: The fixed callback URI registered with the provider (never derived
    #: from the request host).
    redirect_uri: str

    def login_url(self, *, state: str, code_challenge: str) -> str:
        """Return the provider's authorization URL for this *state* and PKCE challenge."""

    async def exchange(self, *, code: str, code_verifier: str) -> ProviderLogin:
        """Exchange the authorization *code* and return the verified identity.

        Raises:
            fastapi.HTTPException: A generic ``4xx``/``5xx`` when the provider
                refuses the code or its answer cannot be verified. The detail
                names no credential and no upstream text.
        """
