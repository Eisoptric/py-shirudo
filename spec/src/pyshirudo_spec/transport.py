"""Endpoint policy for the preview's authenticated HTTP clients (stdlib only)."""

import urllib.request
from urllib.parse import urlsplit


def endpoint(value):
    """Require TLS outside literal loopback. Never put secrets in a URL."""
    if not isinstance(value, str) or any(ord(c) < 33 or ord(c) >= 127 or c in "\\?#" for c in value):
        raise ValueError("expected an HTTP(S) base URL without credentials, query or fragment")
    parts = urlsplit(value)
    if (not parts.hostname or parts.username is not None or "%" in parts.netloc
            or parts.netloc.endswith(":") or parts.port == 0):
        raise ValueError("invalid endpoint authority")
    if parts.scheme != "https" and not (
        parts.scheme == "http" and parts.hostname in {"127.0.0.1", "localhost", "::1"}
    ):
        raise ValueError("remote endpoints require HTTPS")
    return value.rstrip("/")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def send(request, timeout, *, desktop_tls=None):
    """Never forward authorization or a request body to a redirect destination."""
    endpoint(request.full_url)
    handlers = [_NoRedirect()]
    parts = urlsplit(request.full_url)
    if desktop_tls is not None:
        if parts.scheme != "https" or parts.hostname != "host.docker.internal":
            raise ValueError("Docker Desktop TLS is restricted to its dedicated endpoint")
        handlers.extend((urllib.request.ProxyHandler({}),
                         urllib.request.HTTPSHandler(context=desktop_tls)))
    elif parts.hostname in {"127.0.0.1", "localhost", "::1"}:
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers).open(request, timeout=timeout)
