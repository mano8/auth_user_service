"""The provider registry: which OAuth providers this issuer has configured (C4).

Every OAuth route resolves its ``{provider}`` path segment here, and only here:
an id the registry does not hold is ``404``, whatever its spelling. So the
``provider`` column and the ``auth_oauth_attempts_total`` label only ever see
registry ids, and the metric's label set stays bounded.

Adding a provider is one adapter, its settings, its entry in
:data:`ADAPTER_FACTORIES`, and its tests — no SDK, ``fastapi-m8``, schema-enum,
plugin or host release.
"""

from collections.abc import Callable, Mapping
from functools import lru_cache
from typing import Optional

from auth_user_service.core.config import Settings, settings
from auth_user_service.services.oauth_providers.base import OAuthProviderAdapter
from auth_user_service.services.oauth_providers.google import (
    GOOGLE_PROVIDER_ID,
    GoogleOAuthAdapter,
)

AdapterFactory = Callable[[Settings], Optional[OAuthProviderAdapter]]


def _google_from_settings(config: Settings) -> Optional[OAuthProviderAdapter]:
    """Return the Google adapter when Google is configured, else ``None``.

    Startup already refuses a half-set Google configuration
    (``Settings._require_google_redirect_uri``), so "configured" here is
    "the client id and the callback URI are set".
    """
    if config.GOOGLE_CLIENT_ID is None or not config.GOOGLE_OAUTH_REDIRECT_URI:
        return None
    return GoogleOAuthAdapter(
        client_id=config.GOOGLE_CLIENT_ID.get_secret_value(),
        redirect_uri=config.GOOGLE_OAUTH_REDIRECT_URI,
        # A plain-http avatar URL is kept only on a local development issuer,
        # as a plain-http callback URI is (S1FA).
        allow_http_avatar=config.ENVIRONMENT == "local",
    )


#: Every provider this issuer can run, by id. A provider is **enabled** when
#: its factory returns an adapter, i.e. when all its required settings are set.
ADAPTER_FACTORIES: Mapping[str, AdapterFactory] = {
    GOOGLE_PROVIDER_ID: _google_from_settings,
}


class ProviderRegistry:
    """The enabled OAuth providers, by id."""

    def __init__(self, adapters: Mapping[str, OAuthProviderAdapter]) -> None:
        for provider_id, adapter in adapters.items():
            if adapter.provider_id != provider_id:
                raise ValueError("an adapter is registered under another id")
        self._adapters = dict(adapters)

    def get(self, provider_id: str) -> Optional[OAuthProviderAdapter]:
        """Return the enabled adapter for *provider_id*, or ``None``."""
        return self._adapters.get(provider_id)

    def enabled_ids(self) -> list[str]:
        """Return the enabled provider ids, sorted (public: listed by ``/meta``)."""
        return sorted(self._adapters)


def build_registry(config: Settings) -> ProviderRegistry:
    """Build the registry of every provider *config* enables."""
    adapters: dict[str, OAuthProviderAdapter] = {}
    for provider_id, factory in ADAPTER_FACTORIES.items():
        adapter = factory(config)
        if adapter is not None:
            adapters[provider_id] = adapter
    return ProviderRegistry(adapters)


@lru_cache(maxsize=1)
def get_provider_registry() -> ProviderRegistry:
    """Return the process's registry (a FastAPI dependency; overridable in tests)."""
    return build_registry(settings)
