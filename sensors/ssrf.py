"""SSRF guard (spec section 10).

Resolve hostnames before every request and after every redirect; reject loopback, RFC1918
private ranges, link-local (incl. 169.254.169.254), CGNAT 100.64/10 and the IPv6 equivalents
(including IPv4 carried inside IPv6: ::ffff:a.b.c.d, 64:ff9b::/96 NAT64, 2002::/16 6to4).
Numeric host tricks (2130706433, 0x7f.1, 017700000001) are normalised before the check.
Pure stdlib, no network: the resolver is injected so tests never touch DNS.
"""
from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from urllib.parse import SplitResult, urlsplit

IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str], list[str]]

ALLOWED_SCHEMES = ("http", "https")
ALLOWED_PORTS = (80, 443, 8080, 8443, 3000)  # app ports a deployed web app plausibly uses

_BLOCKED_V4 = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
)]
_BLOCKED_V6 = [ipaddress.ip_network(n) for n in (
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32", "100::/64",
)]
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


class SSRFError(ValueError):
    """The URL or one of its resolved addresses is not allowed."""


def _embedded_v4(ip: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip in _NAT64:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    if ip.sixtofour is not None:
        return ip.sixtofour
    if ip.teredo is not None:
        return ip.teredo[1]
    return None


def blocked_reason(ip: IPAddr) -> str | None:
    """Why `ip` may not be contacted, or None if it is a public address."""
    if isinstance(ip, ipaddress.IPv6Address):
        inner = _embedded_v4(ip)
        if inner is not None:
            r = blocked_reason(inner)
            return f"{r} (embedded in IPv6)" if r else None
        for n6 in _BLOCKED_V6:
            if ip in n6:
                return f"non-public IPv6 range {n6}"
        return None
    for n4 in _BLOCKED_V4:
        if ip in n4:
            return f"non-public IPv4 range {n4}"
    return None


def parse_ip_literal(host: str) -> IPAddr | None:
    """Parse the host as an IP address, including the legacy numeric spellings that resolvers
    and browsers accept (decimal, hex, octal, short forms). None if it is a name."""
    h = host.strip("[]")
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    if h and all(c in "0123456789abcdefxABCDEFX." for c in h) and (
            h.replace(".", "").isdigit() or h.lower().startswith("0x") or ".0x" in h.lower()):
        try:
            return ipaddress.IPv4Address(socket.inet_aton(h))
        except OSError:
            raise SSRFError(f"unparseable numeric host {host!r}") from None
    return None


def system_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return sorted({str(i[4][0]).split("%")[0] for i in infos})


def split_url(url: str) -> SplitResult:
    try:
        p = urlsplit(url.strip())
        port = p.port
    except ValueError as e:
        raise SSRFError(f"malformed URL: {e}") from None
    if p.scheme.lower() not in ALLOWED_SCHEMES:
        raise SSRFError(f"scheme {p.scheme!r} not allowed")
    if not p.hostname:
        raise SSRFError("URL has no host")
    if p.username or p.password:
        raise SSRFError("credentials in URL not allowed")
    if port is not None and port not in ALLOWED_PORTS:
        raise SSRFError(f"port {port} not allowed")
    return p


def resolve_public(host: str, resolver: Resolver) -> list[IPAddr]:
    """All addresses `host` resolves to; raises unless EVERY one is public (a name with one
    private A record is rejected, closing the mixed-answer rebinding trick)."""
    lit = parse_ip_literal(host)
    if lit is not None:
        addrs: list[IPAddr] = [lit]
    else:
        if host.lower().rstrip(".") in ("localhost", "localhost.localdomain") or \
                host.lower().endswith((".localhost", ".local", ".internal")):
            raise SSRFError(f"host {host!r} is local")
        try:
            raw = resolver(host)
        except OSError as e:
            raise SSRFError(f"cannot resolve {host!r}: {e}") from None
        if not raw:
            raise SSRFError(f"{host!r} did not resolve")
        addrs = []
        for r in raw:
            parsed = parse_ip_literal(r)
            if parsed is None:
                raise SSRFError(f"resolver returned a non-IP answer for {host!r}")
            addrs.append(parsed)
    for a in addrs:
        why = blocked_reason(a)
        if why:
            raise SSRFError(f"{host!r} resolves to {a}: {why}")
    return addrs


def validate_url(url: str, resolver: Resolver = system_resolver) -> tuple[SplitResult, list[IPAddr]]:
    p = split_url(url)
    return p, resolve_public(p.hostname or "", resolver)
