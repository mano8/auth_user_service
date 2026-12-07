"""The one client-IP source (S1B, N54, N120).

Every rate limiter, log line, and audit record reads the client address from
here. One ASGI middleware, :class:`TrustedProxyMiddleware`, resolves it once per
request and writes it to the ASGI scope; :func:`resolve_client_ip` reads it.
Uvicorn runs with ``--no-proxy-headers`` (``scripts/docker_start.sh``), so it
no longer rewrites the address with a rule of its own.

The **raw TCP peer decides trust**:

- the forwarded headers are read only when the connecting peer is inside
  ``TRUSTED_PROXY_IPS`` and ``TRUSTED_PROXY_COUNT > 0``. The client is then the
  ``TRUSTED_PROXY_COUNT``-th ``X-Forwarded-For`` entry from the right (each
  trusted proxy appends the peer it received the connection from; everything
  further left is client-supplied), and ``X-Forwarded-Proto`` sets the scheme;
- any other peer is the client itself, whatever headers it sends, so it can no
  longer rotate ``X-Forwarded-For`` for a fresh per-IP budget. That holds for a
  container on the API's network only when ``TRUSTED_PROXY_IPS`` is narrowed to
  the proxy's own address: the default, ``172.16.0.0/12``, covers every Docker
  bridge network. The maintained compose stacks pin Traefik to ``172.16.0.2``
  and trust only that address;
- a chain shorter than ``TRUSTED_PROXY_COUNT``, or an entry that is not an IP
  address, also falls back to the peer.

Uvicorn's own rule (the rightmost address outside the trusted range) is
deliberately not used: a client whose own address is inside the trusted range,
common on LANs, would be skipped as a proxy and a forged entry used instead.
"""

from functools import lru_cache
from ipaddress import IPv6Address, ip_address
from typing import Final, Optional

from starlette.requests import Request
from starlette.types import ASGIApp, Receive, Scope, Send

from auth_user_service.core.config import settings
from auth_user_service.core.trusted_proxies import (
    IPNetwork,
    parse_trusted_proxy_networks,
)

UNKNOWN_CLIENT: Final[str] = "unknown"
_SCHEMES: Final[dict[str, dict[str, str]]] = {
    "http": {"http": "http", "https": "https"},
    "websocket": {"http": "ws", "https": "wss"},
}


def strip_port(raw: str) -> str:
    """Strip a port suffix from an IP string.

    Handles bracketed IPv6 with a port (``[2001:db8::1]:8080`` → ``2001:db8::1``)
    and plain IPv4 with a port (``192.0.2.1:45231`` → ``192.0.2.1``). A bare IPv6
    address has several colons and no port to strip, so it is left unchanged.
    """
    raw = raw.strip()
    if raw.startswith("[") and "]" in raw:
        return raw[1 : raw.index("]")]
    if raw.count(":") == 1:
        return raw.split(":")[0]
    return raw


@lru_cache(maxsize=8)
def _networks(raw: str) -> tuple[IPNetwork, ...]:
    return parse_trusted_proxy_networks(raw)


def is_trusted_peer(peer: Optional[str], networks: tuple[IPNetwork, ...]) -> bool:
    """Whether the raw TCP *peer* is one of the trusted proxies."""
    if not peer:
        return False
    try:
        address = ip_address(peer)
    except ValueError:
        return False
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return any(address in network for network in networks)


def _header_values(scope: Scope, name: bytes) -> list[str]:
    """Every comma-separated entry of header *name*, across repeated lines."""
    entries: list[str] = []
    for key, value in scope.get("headers", ()):
        if key.lower() == name:
            entries += [
                part.strip()
                for part in value.decode("latin-1").split(",")
                if part.strip()
            ]
    return entries


def forwarded_client(entries: list[str], proxy_count: int) -> Optional[str]:
    """The ``proxy_count``-th ``X-Forwarded-For`` entry from the right, if valid."""
    if proxy_count <= 0 or len(entries) < proxy_count:
        return None
    candidate = strip_port(entries[-proxy_count])
    try:
        ip_address(candidate)
    except ValueError:
        return None
    return candidate


class TrustedProxyMiddleware:
    """Resolve the client address and scheme once, from a trusted peer only.

    Installed as the outermost middleware, so every later layer — logs,
    metrics, rate limiters — sees the same address.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in _SCHEMES:
            scope = self.resolve_scope(scope)
        await self.app(scope, receive, send)

    @staticmethod
    def resolve_scope(scope: Scope) -> Scope:
        """Return *scope* with ``client`` and ``scheme`` resolved (a copy)."""
        proxy_count = settings.TRUSTED_PROXY_COUNT
        client = scope.get("client")
        peer = client[0] if client else None
        if proxy_count <= 0 or not is_trusted_peer(
            peer, _networks(settings.TRUSTED_PROXY_IPS)
        ):
            return scope
        resolved = dict(scope)
        forwarded = forwarded_client(
            _header_values(scope, b"x-forwarded-for"), proxy_count
        )
        if forwarded is not None:
            resolved["client"] = (forwarded, 0)
        protos = _header_values(scope, b"x-forwarded-proto")
        if protos:
            scheme = _SCHEMES[scope["type"]].get(protos[-1].lower())
            if scheme is not None:
                resolved["scheme"] = scheme
        return resolved


def resolve_client_ip(request: Request) -> str:
    """The client address :class:`TrustedProxyMiddleware` resolved for *request*.

    The only accessor of the client address for rate limiting and logging; a
    test forbids reading ``request.client.host`` anywhere else.
    """
    return request.client.host if request.client else UNKNOWN_CLIENT
