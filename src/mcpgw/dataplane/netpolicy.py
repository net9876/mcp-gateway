"""Which network destinations the gateway may reach (SEC-003, REG-011).

Two classes of non-public destinations:

- **Always blocked**, whatever the manifest says: link-local (which includes the cloud
  instance metadata address 169.254.169.254), well-known cloud platform endpoints,
  unspecified, multicast and reserved ranges.
- **Private** (RFC 1918, loopback, unique-local, carrier-grade NAT): allowed only for a
  server whose manifest sets ``private_network: true`` (never for third-party servers).

Everything else must be a globally routable address.
"""

from __future__ import annotations

import ipaddress
from typing import Literal

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# Platform endpoints that are not link-local but must never be reachable from a proxy.
_PLATFORM_ENDPOINTS: frozenset[IPAddress] = frozenset(
    {
        ipaddress.ip_address("168.63.129.16"),  # Azure WireServer / platform DNS
        ipaddress.ip_address("100.100.100.200"),  # Alibaba Cloud metadata
        ipaddress.ip_address("fd00:ec2::254"),  # AWS IMDS over IPv6
    }
)
_BLOCKED_HOSTNAMES = frozenset({"metadata.google.internal", "metadata"})
_CGNAT = ipaddress.ip_network("100.64.0.0/10")

Verdict = Literal["public", "private", "blocked"]


def classify_address(ip: IPAddress) -> Verdict:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip in _PLATFORM_ENDPOINTS
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
        or ip.is_reserved
    ):
        return "blocked"
    if ip.is_loopback or ip.is_private or ip in _CGNAT:
        return "private"
    return "public" if ip.is_global else "blocked"


def parse_ip(host: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


def check_host(host: str, *, private_network: bool) -> str | None:
    """Static check of a host name or IP literal. Returns a refusal reason or None."""
    h = host.lower().rstrip(".")
    if h in _BLOCKED_HOSTNAMES:
        return f"host '{host}' is a cloud metadata endpoint"
    if h == "localhost" or h.endswith(".localhost"):
        return None if private_network else f"host '{host}' is loopback"
    ip = parse_ip(h)
    if ip is None:
        return None  # a name: checked again after DNS resolution at connect time
    return check_ip(ip, private_network=private_network)


def check_ip(ip: IPAddress, *, private_network: bool) -> str | None:
    verdict = classify_address(ip)
    if verdict == "blocked":
        return f"address {ip} is link-local, a metadata endpoint or reserved"
    if verdict == "private" and not private_network:
        return f"address {ip} is private or loopback and the server is not marked private_network"
    return None
