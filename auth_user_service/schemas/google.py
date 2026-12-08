"""Google OAuth token schemas"""

from typing import Optional

from pydantic import BaseModel


class OAuthGoogleToken(BaseModel):
    """
    Schema for Google OAuth token response data.

    Only what Google always returns is required. ``name`` and ``picture`` are
    optional claims, and the refresh token comes only with offline consent, so
    their absence is ``None`` and never a server error; the Google adapter
    normalizes them into an ``ExternalIdentity`` (C4).
    """

    access_token: str
    expires_in: Optional[int] = None
    refresh_token: Optional[str] = None
    user_id: Optional[str] = None
    email: Optional[str] = None
    # Absent when Google did not assert the claim. Login refuses anything but an
    # explicit ``True`` (S1), so a missing claim must reach that refusal as
    # ``None`` rather than fail schema validation as a 500.
    email_verified: Optional[bool] = None
    name: Optional[str] = None
    picture: Optional[str] = None
