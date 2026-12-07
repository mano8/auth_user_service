"""Parsing of the ``TRUSTED_PROXY_IPS`` setting (S1B, N120).

Kept free of any settings import so ``core.config`` can validate the value with
the same function the client-IP resolver uses.
"""

from ipaddress import IPv4Network, IPv6Network, ip_network
from typing import Final, Union

IPNetwork = Union[IPv4Network, IPv6Network]

#: The start script's former uvicorn ``--forwarded-allow-ips`` default: every
#: Docker bridge network, where the maintained compose stacks run their proxy.
DEFAULT_TRUSTED_PROXY_IPS: Final[str] = "172.16.0.0/12"


def parse_trusted_proxy_networks(raw: str) -> tuple[IPNetwork, ...]:
    """Parse a comma-separated list of CIDRs or single addresses.

    An empty value means the default. ``*`` and any entry that is not an IP
    network are refused: trusting every peer would let a direct client choose
    its own rate-limit identity.
    """
    entries = [part.strip() for part in raw.split(",") if part.strip()]
    if not entries:
        entries = [DEFAULT_TRUSTED_PROXY_IPS]
    networks: list[IPNetwork] = []
    for entry in entries:
        if entry == "*":
            raise ValueError(
                "TRUSTED_PROXY_IPS must not be '*': list the proxy's networks"
            )
        try:
            networks.append(ip_network(entry, strict=False))
        except ValueError as ex:
            raise ValueError(
                f"TRUSTED_PROXY_IPS entry {entry!r} is not an IP address or CIDR"
            ) from ex
    return tuple(networks)
