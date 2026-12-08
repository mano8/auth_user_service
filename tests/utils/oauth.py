"""Provider registries for OAuth route tests (C4)."""

from auth_user_service.services.oauth_providers import ProviderRegistry
from auth_user_service.services.oauth_providers.google import GoogleOAuthAdapter

GOOGLE_TEST_CALLBACK = "https://example.com/callback"


def google_adapter(
    redirect_uri: str = GOOGLE_TEST_CALLBACK, client_id: str = "test-client-id"
) -> GoogleOAuthAdapter:
    """A Google adapter with throwaway settings."""
    return GoogleOAuthAdapter(client_id=client_id, redirect_uri=redirect_uri)


def google_registry(redirect_uri: str = GOOGLE_TEST_CALLBACK) -> ProviderRegistry:
    """A registry with Google enabled."""
    return ProviderRegistry({"google": google_adapter(redirect_uri)})


def empty_registry() -> ProviderRegistry:
    """A registry with no provider enabled (Google not configured)."""
    return ProviderRegistry({})
