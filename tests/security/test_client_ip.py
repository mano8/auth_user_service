"""Security regression: one client-IP source that trusts only real proxies.

``core.client_ip.TrustedProxyMiddleware`` resolves the client address once per
request (S1B, N54, N120). The **raw TCP peer decides trust**: forwarded headers
are read only when the peer is inside ``TRUSTED_PROXY_IPS``; then the real
client is the ``TRUSTED_PROXY_COUNT``-th ``X-Forwarded-For`` entry from the
right (each proxy appends the peer it saw; everything further left is
client-supplied, the F3 spoofing regression). Any other peer is the client.

Verifies:
- direct connections, one and two trusted proxies, IPv4 and IPv6 (bracketed
  with a port, and bare), port stripping, whitespace, repeated header lines;
- a forged ``X-Forwarded-For`` from an untrusted peer is ignored, and a direct
  peer outside the trusted range that rotates the header keeps its own address;
- a client inside the trusted range that forges a left entry through the proxy
  gets the proxy's appended entry (uvicorn's rule would pick the forgery);
- ``TRUSTED_PROXY_COUNT=0`` ignores the header; short chains and garbage fall
  back to the peer; ``X-Forwarded-Proto`` is honoured from a trusted peer only;
- ``TRUSTED_PROXY_IPS`` validation; the middleware is the app's outermost
  layer; uvicorn starts with ``--no-proxy-headers``; the login and Google
  exchange limiters are keyed by the same resolver; no other code reads
  ``request.client.host``.
"""

import ast
from pathlib import Path
from typing import Optional
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from auth_user_service.core import client_ip as client_ip_mod
from auth_user_service.core.client_ip import (
    TrustedProxyMiddleware,
    is_trusted_peer,
    resolve_client_ip,
    strip_port,
)
from auth_user_service.core.trusted_proxies import (
    DEFAULT_TRUSTED_PROXY_IPS,
    parse_trusted_proxy_networks,
)

PROXY = "172.18.0.2"  # inside the default 172.16.0.0/12
OUTSIDE = "198.51.100.7"  # a public peer, never trusted by default
SERVICE_ROOT = Path(__file__).resolve().parents[2] / "auth_user_service"


def _scope(
    peer: Optional[str],
    *,
    xff: Optional[list[str]] = None,
    proto: Optional[str] = None,
    scope_type: str = "http",
) -> dict:
    headers: list[tuple[bytes, bytes]] = []
    for line in xff or []:
        headers.append((b"x-forwarded-for", line.encode("latin-1")))
    if proto is not None:
        headers.append((b"x-forwarded-proto", proto.encode("latin-1")))
    return {
        "type": scope_type,
        "scheme": "http" if scope_type == "http" else "ws",
        "client": (peer, 40000) if peer is not None else None,
        "headers": headers,
    }


def _resolve(
    peer: Optional[str],
    *,
    xff: Optional[list[str]] = None,
    proto: Optional[str] = None,
    count: int = 1,
    trusted: str = DEFAULT_TRUSTED_PROXY_IPS,
    scope_type: str = "http",
) -> dict:
    with (
        patch.object(client_ip_mod.settings, "TRUSTED_PROXY_COUNT", count),
        patch.object(client_ip_mod.settings, "TRUSTED_PROXY_IPS", trusted),
    ):
        return TrustedProxyMiddleware.resolve_scope(
            _scope(peer, xff=xff, proto=proto, scope_type=scope_type)
        )


def _host(scope: dict) -> Optional[str]:
    return scope["client"][0] if scope["client"] else None


# ── Trusted proxy: the hop rule ───────────────────────────────────────────────


def test_xff_single_ip_from_trusted_proxy():
    assert _host(_resolve(PROXY, xff=["203.0.113.5"])) == "203.0.113.5"


def test_xff_chain_returns_rightmost_entry_for_one_proxy():
    """With one trusted proxy, the real client is the entry the proxy appended."""
    scope = _resolve(PROXY, xff=["203.0.113.5, 10.0.0.1, 192.0.2.44"])
    assert _host(scope) == "192.0.2.44"


def test_forged_leftmost_entry_ignored_through_proxy():
    assert _host(_resolve(PROXY, xff=["1.2.3.4, 203.0.113.5"])) == "203.0.113.5"


def test_two_trusted_proxies_count_from_the_right():
    scope = _resolve(PROXY, xff=["9.9.9.9, 203.0.113.5, 172.17.0.2"], count=2)
    assert _host(scope) == "203.0.113.5"


def test_chain_shorter_than_count_falls_back_to_peer():
    assert _host(_resolve(PROXY, xff=["203.0.113.5"], count=2)) == PROXY


def test_whitespace_is_stripped():
    assert _host(_resolve(PROXY, xff=["203.0.113.5,  203.0.113.99  "])) == (
        "203.0.113.99"
    )


def test_repeated_header_lines_are_one_chain():
    scope = _resolve(PROXY, xff=["6.6.6.6", "203.0.113.5"])
    assert _host(scope) == "203.0.113.5"


def test_no_header_keeps_the_proxy_peer():
    assert _host(_resolve(PROXY)) == PROXY


def test_empty_header_keeps_the_proxy_peer():
    assert _host(_resolve(PROXY, xff=[""])) == PROXY


def test_garbage_entry_falls_back_to_peer():
    assert _host(_resolve(PROXY, xff=["not-an-ip"])) == PROXY


def test_ipv4_with_port_is_stripped():
    assert _host(_resolve(PROXY, xff=["192.0.2.1:45231"])) == "192.0.2.1"


def test_ipv6_bracketed_with_port_is_stripped():
    assert _host(_resolve(PROXY, xff=["[2001:db8::1]:8080"])) == "2001:db8::1"


def test_ipv6_bare_entry_is_kept():
    assert _host(_resolve(PROXY, xff=["2001:db8::1"])) == "2001:db8::1"


def test_ipv6_proxy_peer_inside_trusted_network():
    scope = _resolve("fd00::5", xff=["203.0.113.5"], trusted="fd00::/8")
    assert _host(scope) == "203.0.113.5"


def test_ipv4_mapped_ipv6_peer_is_matched_as_ipv4():
    scope = _resolve("::ffff:172.18.0.2", xff=["203.0.113.5"])
    assert _host(scope) == "203.0.113.5"


# ── Untrusted peers: the header is ignored (N120) ─────────────────────────────


def test_forged_xff_from_untrusted_peer_is_ignored():
    assert _host(_resolve(OUTSIDE, xff=["203.0.113.5"])) == OUTSIDE


@pytest.mark.parametrize("forged", ["1.1.1.1", "2.2.2.2", "3.3.3.3, 4.4.4.4"])
def test_direct_peer_rotating_header_keeps_its_own_address(forged):
    """A peer outside the trusted range cannot buy a fresh per-IP budget."""
    assert _host(_resolve(OUTSIDE, xff=[forged])) == OUTSIDE


def test_client_inside_trusted_range_cannot_forge_through_the_proxy():
    """The proxy's appended entry wins, even when the client is in 172.16/12.

    Uvicorn's rule skips every address inside the trusted range, so it would
    return the forged ``6.6.6.6``; the hop rule returns the real client.
    """
    lan_client = "172.20.0.9"
    scope = _resolve(PROXY, xff=[f"6.6.6.6, {lan_client}"])
    assert _host(scope) == lan_client


def test_narrowed_trusted_list_ignores_other_bridge_peers():
    scope = _resolve("172.18.0.3", xff=["203.0.113.5"], trusted="172.18.0.2/32")
    assert _host(scope) == "172.18.0.3"


def test_proxy_count_zero_ignores_the_header():
    scope = _resolve(PROXY, xff=["1.2.3.4"], proto="https", count=0)
    assert _host(scope) == PROXY
    assert scope["scheme"] == "http"


def test_unparseable_peer_is_never_trusted():
    assert _host(_resolve("testclient", xff=["203.0.113.5"])) == "testclient"


def test_missing_peer_is_left_alone():
    assert _resolve(None, xff=["203.0.113.5"])["client"] is None


# ── X-Forwarded-Proto ─────────────────────────────────────────────────────────


def test_proto_from_trusted_proxy_sets_scheme():
    assert _resolve(PROXY, proto="https")["scheme"] == "https"


def test_proto_rightmost_entry_wins():
    assert _resolve(PROXY, proto="http, HTTPS")["scheme"] == "https"


def test_unknown_proto_is_ignored():
    assert _resolve(PROXY, proto="gopher")["scheme"] == "http"


def test_proto_from_untrusted_peer_is_ignored():
    assert _resolve(OUTSIDE, proto="https")["scheme"] == "http"


def test_websocket_scheme_maps_to_wss():
    scope = _resolve(PROXY, proto="https", scope_type="websocket")
    assert scope["scheme"] == "wss"


# ── Middleware plumbing ───────────────────────────────────────────────────────


def test_middleware_passes_non_http_scopes_through_unchanged():
    received: list[dict] = []

    async def app(scope, receive, send):
        received.append(scope)

    import anyio

    lifespan = {"type": "lifespan"}
    anyio.run(TrustedProxyMiddleware(app), lifespan, None, None)
    assert received == [lifespan]


def test_middleware_rewrites_the_scope_for_the_app():
    received: list[dict] = []

    async def app(scope, receive, send):
        received.append(scope)

    import anyio

    with (
        patch.object(client_ip_mod.settings, "TRUSTED_PROXY_COUNT", 1),
        patch.object(
            client_ip_mod.settings, "TRUSTED_PROXY_IPS", DEFAULT_TRUSTED_PROXY_IPS
        ),
    ):
        anyio.run(
            TrustedProxyMiddleware(app),
            _scope(PROXY, xff=["203.0.113.5"], proto="https"),
            None,
            None,
        )
    assert received[0]["client"] == ("203.0.113.5", 0)
    assert received[0]["scheme"] == "https"


def test_resolve_client_ip_reads_the_resolved_scope():
    request = MagicMock()
    request.client.host = "203.0.113.5"
    assert resolve_client_ip(request) == "203.0.113.5"


def test_resolve_client_ip_without_client_is_unknown():
    request = MagicMock()
    request.client = None
    assert resolve_client_ip(request) == "unknown"


def test_is_trusted_peer_rejects_empty_peer():
    assert is_trusted_peer("", parse_trusted_proxy_networks("")) is False


def test_trusted_proxy_middleware_is_the_outermost_layer():
    from auth_user_service.main import app

    assert app.user_middleware[0].cls is TrustedProxyMiddleware


def test_start_script_disables_uvicorn_proxy_headers():
    script = (SERVICE_ROOT / "scripts" / "docker_start.sh").read_text()
    commands = [
        line for line in script.splitlines() if not line.lstrip().startswith("#")
    ]
    body = "\n".join(commands)
    assert body.count("--no-proxy-headers") == 2
    assert "--forwarded-allow-ips" not in body
    assert "--proxy-headers" not in body.replace("--no-proxy-headers", "")


def test_no_other_code_reads_request_client_host():
    """Every limiter and log line goes through ``resolve_client_ip`` (N54)."""
    offenders: list[str] = []
    for path in SERVICE_ROOT.rglob("*.py"):
        if path.name == "client_ip.py" and path.parent.name == "core":
            continue
        for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
            if (
                isinstance(node, ast.Attribute)
                and node.attr == "host"
                and isinstance(node.value, ast.Attribute)
                and node.value.attr == "client"
            ):
                offenders.append(f"{path.relative_to(SERVICE_ROOT)}:{node.lineno}")
    assert offenders == []


# ── TRUSTED_PROXY_IPS validation ──────────────────────────────────────────────


def test_trusted_proxy_ips_default_is_the_start_script_default():
    from auth_user_service.core.config import Settings

    assert Settings.model_fields["TRUSTED_PROXY_IPS"].default == "172.16.0.0/12"


@pytest.mark.parametrize("raw", ["", "  ", ", ,"])
def test_empty_value_means_the_default(raw):
    assert parse_trusted_proxy_networks(raw) == parse_trusted_proxy_networks(
        DEFAULT_TRUSTED_PROXY_IPS
    )


def test_several_entries_and_single_addresses_parse():
    networks = parse_trusted_proxy_networks("10.0.0.0/8, 192.0.2.10 ,fd00::/8")
    assert [str(n) for n in networks] == ["10.0.0.0/8", "192.0.2.10/32", "fd00::/8"]


@pytest.mark.parametrize("raw", ["*", "10.0.0.0/8,*", "proxy.local", "300.1.1.1"])
def test_wildcard_and_garbage_are_refused(raw):
    with pytest.raises(ValueError, match="TRUSTED_PROXY_IPS"):
        parse_trusted_proxy_networks(raw)


def test_settings_validator_normalizes_and_refuses():
    from auth_user_service.core.config import Settings

    validate = Settings._validate_trusted_proxy_ips
    assert validate(" 10.0.0.1 , 172.16.0.0/12") == "10.0.0.1/32,172.16.0.0/12"
    assert validate(None) == DEFAULT_TRUSTED_PROXY_IPS
    with pytest.raises(ValueError):
        validate(["10.0.0.0/8"])
    with pytest.raises(ValueError):
        validate("*")


def test_settings_property_exposes_parsed_networks():
    from auth_user_service.core.config import settings

    assert settings.trusted_proxy_networks == parse_trusted_proxy_networks(
        settings.TRUSTED_PROXY_IPS
    )


# ── strip_port ────────────────────────────────────────────────────────────────


def test_strip_port_plain_ipv4():
    assert strip_port("192.0.2.1") == "192.0.2.1"


def test_strip_port_ipv4_with_port():
    assert strip_port("192.0.2.1:45231") == "192.0.2.1"


def test_strip_port_bracketed_ipv6():
    assert strip_port("[2001:db8::1]:8080") == "2001:db8::1"


def test_strip_port_pure_ipv6_unchanged():
    assert strip_port("2001:db8::1") == "2001:db8::1"


# ── The limiters see the resolved address, end to end ────────────────────────


@pytest.fixture
def app_client():
    from auth_user_service.main import app

    def make(peer: str) -> TestClient:
        return TestClient(app, client=(peer, 40000))

    return make


def _limiter_ips(app_client, peer: str, path: str, body, xff: str) -> list[str]:
    from auth_user_service.core.deps import get_redis_client
    from auth_user_service.main import app

    seen: list[str] = []

    def allowed(self, ip):
        seen.append(ip)
        return False  # stop right after the limiter: answer 429

    target = (
        "auth_user_service.routes.oauth_login.ExchangeRateLimiter.is_allowed"
        if "exchange" in path
        else "auth_user_service.routes.login.LoginIpRateLimiter.is_allowed"
    )
    with (
        patch.object(client_ip_mod.settings, "TRUSTED_PROXY_COUNT", 1),
        patch.object(
            client_ip_mod.settings, "TRUSTED_PROXY_IPS", DEFAULT_TRUSTED_PROXY_IPS
        ),
        patch(target, allowed),
        patch(
            "auth_user_service.routes.login.LoginRateLimiter.is_allowed",
            return_value=True,
        ),
        patch(
            "auth_user_service.routes.oauth_login.get_redis_client",
            return_value=MagicMock(),
        ),
    ):
        app.dependency_overrides[get_redis_client] = lambda: MagicMock()
        try:
            client = app_client(peer)
            if body is None:
                response = client.post(
                    path,
                    data={"username": "a@example.com", "password": "x" * 10},
                    headers={"X-Forwarded-For": xff},
                )
            else:
                response = client.post(
                    path, json=body, headers={"X-Forwarded-For": xff}
                )
        finally:
            app.dependency_overrides.pop(get_redis_client, None)
    assert response.status_code == 429
    return seen


def _prefixed(path: str) -> str:
    from auth_user_service.core.config import settings

    return f"{settings.API_PREFIX}{path}"


@pytest.mark.parametrize(
    "path,body",
    [
        ("/login/access-token", None),
        (
            "/google-api/exchange/",
            {"code": "00000000-0000-0000-0000-000000000000", "code_verifier": "v" * 43},
        ),
    ],
)
def test_limiters_are_keyed_by_the_resolver(app_client, path, body):
    """Login and the Google exchange key on the same resolved address."""
    full = _prefixed(path)
    via_proxy = _limiter_ips(app_client, PROXY, full, body, "6.6.6.6, 203.0.113.5")
    direct = _limiter_ips(app_client, OUTSIDE, full, body, "6.6.6.6, 203.0.113.5")
    assert via_proxy == ["203.0.113.5"]
    assert direct == [OUTSIDE]
