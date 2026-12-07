"""Static service/contract metadata for the fa-auth-m8 issuer ``/meta`` route.

fa-auth-m8 is the **issuer**: it builds its own FastAPI app rather than going
through ``fastapi_m8.create_app``, so it mounts the shared ``/meta`` + ``/ping``
routes itself by calling ``auth_sdk_m8.controllers.meta.mount_service_meta`` with
the metadata built here. These values are properties of the API contract this
service implements (mirrored by ``@fa-m8/astro-auth-m8``'s ``compatibility``
module), so they live in code, not env.
"""

from typing import Optional

from pydantic import Field

from auth_sdk_m8.schemas.meta import ServiceContract, ServiceMeta

from auth_user_service import __version__

#: Service identity (also the contract id).
SERVICE_NAME = "fa-auth-m8"
#: Public API version label.
API_VERSION = "v1"
#: Contract version the plugin pins (astro-auth-m8 FA_AUTH_M8_CONTRACT_VERSION).
CONTRACT_VERSION = "2.0"
#: Compatible service-version range. Lower bound raised to 2.0.0 — major release
#: implementing the canonical role/flag invariant, generation-backed revocation,
#: durable outbox, API-key access-mode and audience bindings, and the v2 private
#: API contract. Consumers on 4.x fastapi-m8 must upgrade to 2.0.0.
CONTRACT_RANGE = ">=2.0.0 <3.0.0"


class IssuerServiceMeta(ServiceMeta):
    """The issuer's ``/meta``: the shared fields plus its enabled OAuth providers.

    ``oauth_providers`` lists provider **ids** only (C4), so a host shows a
    sign-in button for what this issuer can do; no client id, callback URI or
    other configuration is published.
    """

    oauth_providers: list[str] = Field(
        default_factory=list,
        description="Enabled OAuth provider ids, sorted (e.g. ['google']).",
    )


def build_service_meta(
    oauth_providers: Optional[list[str]] = None,
) -> IssuerServiceMeta:
    """Build the issuer's public ``ServiceMeta`` served at ``{API_PREFIX}/meta``.

    Public + minimal: service/version/contract and the enabled OAuth provider
    ids — no build or internal data. The service version tracks the package
    ``__version__``.

    Args:
        oauth_providers: The enabled provider ids; the configured registry's
            when omitted.
    """
    if oauth_providers is None:
        # Imported here: the registry reads the settings, which this module
        # must not need at import time.
        from auth_user_service.services.oauth_providers import (
            get_provider_registry,
        )

        oauth_providers = get_provider_registry().enabled_ids()
    return IssuerServiceMeta(
        oauth_providers=oauth_providers,
        service=SERVICE_NAME,
        version=__version__,
        api_version=API_VERSION,
        contract=ServiceContract(
            name=SERVICE_NAME,
            version=CONTRACT_VERSION,
            range=CONTRACT_RANGE,
        ),
    )
