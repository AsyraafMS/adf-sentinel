"""Client attribution: trusted proxies, X-Forwarded-For, host -> asset, entity keys.

* ``client_ip``: if the TCP peer is a trusted proxy, walk X-Forwarded-For from the right and
  return the first hop that is not itself trusted (the rightmost untrusted hop — the leftmost
  values are attacker-controlled and are never believed). Otherwise the peer is the client.
* ``entity_key``: the unit detectors track. IPv4 -> the address; IPv6 -> its /64, because a
  single host can rotate freely inside its /64.
* :class:`AssetResolver`: ``hosts`` map with exact ``host:port``, exact host and ``*.domain``
  wildcard (longest suffix wins), falling back to the access log's default asset.
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from typing import Iterable


def strip_port(addr: str) -> str:
    """``1.2.3.4:5678`` -> ``1.2.3.4``; ``[::1]:80`` -> ``::1``; bare IPv6 unchanged."""
    addr = (addr or "").strip()
    if addr.startswith("["):
        end = addr.find("]")
        return addr[1:end] if end > 0 else addr.strip("[]")
    if addr.count(":") == 1:
        return addr.split(":", 1)[0]
    return addr


@lru_cache(maxsize=65536)
def _parse_ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def normalise_ip(text: str) -> str:
    """Canonical string form of an IP (IPv4-mapped IPv6 unwrapped); input echoed if invalid."""
    text = strip_port(text)
    ip = _parse_ip(text)
    return str(ip) if ip is not None else text


class TrustedProxies:
    """A set of CIDRs whose X-Forwarded-For claims we accept."""

    def __init__(self, cidrs: Iterable[str] = ()):
        self.networks = [ipaddress.ip_network(c, strict=False) for c in cidrs]

    def __bool__(self) -> bool:
        return bool(self.networks)

    def is_trusted(self, ip_text: str) -> bool:
        ip = _parse_ip(ip_text)
        if ip is None:
            return False
        return any(ip.version == n.version and ip in n for n in self.networks)

    def client_ip(self, peer: str, xff: str = "") -> str:
        """Resolve the real client for a request seen from *peer* with header *xff*."""
        peer_ip = normalise_ip(peer)
        if not self.networks or not xff or not self.is_trusted(peer_ip):
            return peer_ip
        hops = [normalise_ip(h) for h in str(xff).split(",") if h.strip()]
        for hop in reversed(hops):
            if _parse_ip(hop) is None:
                # Garbage in the header: stop here and attribute to the last good hop.
                break
            if not self.is_trusted(hop):
                return hop
            peer_ip = hop
        return peer_ip


def entity_key(ip_text: str) -> str:
    """Tracking key for a client: IPv4 address or IPv6 /64."""
    ip = _parse_ip(ip_text)
    if ip is None:
        return ip_text or "unknown"
    if ip.version == 6:
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return str(ip)


class AssetResolver:
    """Map a request's Host header to an asset name."""

    def __init__(self, hosts: dict[str, str] | None = None, default: str = ""):
        self.default = default
        self.exact: dict[str, str] = {}
        self.wild: list[tuple[str, str]] = []
        for pattern, asset in (hosts or {}).items():
            p = pattern.lower().strip()
            if p.startswith("*."):
                self.wild.append((p[1:], asset))  # ".example.org"
            else:
                self.exact[p] = asset
        self.wild.sort(key=lambda x: -len(x[0]))

    def resolve(self, host: str) -> str:
        h = (host or "").lower().strip().rstrip(".")
        if not h:
            return self.default or "unknown"
        if h in self.exact:
            return self.exact[h]
        bare = strip_port(h)
        if bare in self.exact:
            return self.exact[bare]
        for suffix, asset in self.wild:
            if bare.endswith(suffix) and len(bare) > len(suffix):
                return asset
        return self.default or "unknown"
