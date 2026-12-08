"""Google identity binding — the names before ``C4`` made it provider-neutral.

The rules now live in :mod:`auth_user_service.services.oauth_identity` and apply
to every provider. These aliases keep existing imports working.
"""

from auth_user_service.services.oauth_identity import (
    OAuthIdentityController as GoogleIdentityController,
    OAuthLoginRefusal as GoogleLoginRefusal,
    OAuthLoginRefused as GoogleLoginRefused,
)

__all__ = ["GoogleIdentityController", "GoogleLoginRefusal", "GoogleLoginRefused"]
