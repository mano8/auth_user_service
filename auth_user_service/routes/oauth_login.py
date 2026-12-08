"""Deprecated Google native-app aliases (C4).

- ``GET  /google-api/login-url/`` — alias of ``GET /oauth/google/login-url/``;
- ``POST /google-api/exchange/``  — alias of ``POST /oauth/exchange/``.

Identical behaviour to the provider-neutral routes in
:mod:`auth_user_service.routes.oauth`, kept for published clients. Deprecated,
not removed.
"""

from fastapi import APIRouter, HTTPException

from auth_user_service.routes.oauth import (
    RegistryDep,
    _CHALLENGE_RE,
    _validate_redirect_target,
    exchange_auth_code,
    require_google,
    start_login,
)

router = APIRouter(prefix="/google-api", tags=["google-api"])


@router.get("/login-url/", deprecated=True)
async def get_google_login_url(
    registry: RegistryDep,
    redirect_target: str = "",
    code_challenge: str = "",
) -> dict[str, str]:
    """Return Google's authorization URL; alias of ``/oauth/google/login-url/``.

    The request is validated before Google's configuration is looked up, the
    order this route always had.
    """
    _validate_redirect_target(redirect_target)
    if not code_challenge:
        raise HTTPException(status_code=400, detail="code_challenge is required.")
    if not _CHALLENGE_RE.fullmatch(code_challenge):
        raise HTTPException(status_code=400, detail="code_challenge format invalid.")
    return start_login(require_google(registry), redirect_target, code_challenge)


router.add_api_route(
    "/exchange/", exchange_auth_code, methods=["POST"], deprecated=True
)
