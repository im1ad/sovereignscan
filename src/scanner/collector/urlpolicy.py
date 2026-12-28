"""URL policy for the download collector: scheme allowlist + SSRF guard.

Refuses non-HTTP schemes (file:// would read local files through a *download*
path) and non-public addresses (loopback, link-local metadata endpoints,
RFC1918, IPv6 ULA, multicast, unspecified).

Known residual: DNS rebinding. We validate every address the host resolves to,
but urllib resolves again when connecting. Redirects are refused, which removes
the redirect-based bypass; pinning the resolved IP would close the rebinding
window but breaks TLS name validation. Documented trade-off, not a silent gap.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

ALLOWED_SCHEMES = ("http", "https")


def validate_url(url, allow_private=False):
    p = urlparse(url)
    if p.scheme not in ALLOWED_SCHEMES:
        raise ValueError(f"refusing scheme {p.scheme!r}: only http/https allowed")
    host = p.hostname
    if not host:
        raise ValueError(f"refusing URL with no host: {url!r}")
    port = p.port or (443 if p.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise ValueError(f"cannot resolve host {host!r}: {e}") from e
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not allow_private and (ip.is_private or ip.is_loopback or ip.is_link_local
                                  or ip.is_reserved or ip.is_multicast
                                  or ip.is_unspecified):
            raise ValueError(f"refusing non-public address {ip} for host {host!r} "
                             "(use --allow-private to override)")
    return p
