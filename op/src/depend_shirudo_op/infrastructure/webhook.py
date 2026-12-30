"""One POST to the URL a person entered for notices."""

import json
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from depend_shirudo_spec import transport


def check(url):
    """The URL, or a ValueError. Like every endpoint it needs TLS outside
    loopback. A query is allowed, because some services put their key there."""
    base, _, query = url.partition("?")
    if any(ord(c) < 33 or ord(c) >= 127 or c in "\\#" for c in query):
        raise ValueError("the webhook URL has characters a URL does not have")
    transport.endpoint(base)
    return url


def host(url):
    """What may be shown of it: the rest is as good as a password."""
    return urlsplit(url).hostname or ""


def post(url, document, timeout=10):
    """Send it. None if the other side took it, else what went wrong, without
    the URL. Redirects are not followed."""
    request = urllib.request.Request(url, data=json.dumps(document).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
    handlers = [transport.NoRedirect()]
    if host(url) in ("127.0.0.1", "localhost", "::1"):
        handlers.append(urllib.request.ProxyHandler({}))
    try:
        with urllib.request.build_opener(*handlers).open(request, timeout=timeout) as response:
            response.read(1024)
        return None
    except urllib.error.HTTPError as error:
        return f"HTTP {error.code}"
    except Exception as error:
        return type(getattr(error, "reason", error)).__name__
