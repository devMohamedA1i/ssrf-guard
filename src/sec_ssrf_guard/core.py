"""URL validation against SSRF destinations."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


class SsrfBlocked(ValueError):
    pass


def _blocked_ip(value):
    ip = ipaddress.ip_address(value)
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or getattr(ip, "is_site_local", False)
        or str(ip) == "169.254.169.254"
    )


def default_resolver(host):
    return [info[4][0] for info in socket.getaddrinfo(host, None)]


def validate_url(url, resolver=default_resolver, allowed_schemes=("https", "http")):
    parsed = urlparse(str(url))
    if parsed.scheme.lower() not in {s.lower() for s in allowed_schemes}:
        raise SsrfBlocked(f"scheme not allowed: {parsed.scheme}")
    if parsed.username or parsed.password:
        raise SsrfBlocked("embedded credentials are not allowed")
    host = parsed.hostname
    if not host:
        raise SsrfBlocked("URL must include a host")
    if host.lower() in {"localhost", "metadata.google.internal"}:
        raise SsrfBlocked("local or metadata host is not allowed")
    try:
        ips = [str(ipaddress.ip_address(host))]
    except ValueError:
        ips = list(resolver(host))
    if not ips:
        raise SsrfBlocked("host did not resolve")
    for ip in ips:
        if _blocked_ip(ip):
            raise SsrfBlocked(f"destination is blocked: {ip}")
    return {"url": parsed.geturl(), "host": host, "ips": ips, "scheme": parsed.scheme.lower()}


def is_safe_url(url, resolver=default_resolver, allowed_schemes=("https", "http")):
    try:
        validate_url(url, resolver=resolver, allowed_schemes=allowed_schemes)
        return True
    except SsrfBlocked:
        return False
