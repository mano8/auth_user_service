"""Provider-neutral OAuth: one identity model, one adapter contract (C4)."""

from auth_user_service.services.oauth_providers.base import (
    MAX_SUBJECT_LENGTH,
    ExternalIdentity,
    OAuthProviderAdapter,
    ProviderLogin,
    normalize_email_verified,
    normalize_subject,
)
from auth_user_service.services.oauth_providers.registry import (
    ADAPTER_FACTORIES,
    ProviderRegistry,
    build_registry,
    get_provider_registry,
)

__all__ = [
    "ADAPTER_FACTORIES",
    "MAX_SUBJECT_LENGTH",
    "ExternalIdentity",
    "OAuthProviderAdapter",
    "ProviderLogin",
    "ProviderRegistry",
    "build_registry",
    "get_provider_registry",
    "normalize_email_verified",
    "normalize_subject",
]
