"""Fetch a file the shop was given a link to (a supplier's product photo)."""

import requests
from fastapi import HTTPException

MAX_BYTES = 5 * 1024 * 1024
_http = requests.Session()


def fetch(url):
    """The body behind ``url``, up to 5 MB. Suppliers host their photos
    wherever they like, so redirects are followed."""
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="an http(s) link is needed")
    try:
        with _http.get(url, timeout=5, stream=True) as r:
            r.raise_for_status()
            data = b""
            for chunk in r.iter_content(64 * 1024):
                data += chunk
                if len(data) > MAX_BYTES:
                    raise HTTPException(status_code=413, detail="the file is too large")
            return data
    except requests.RequestException as e:
        raise HTTPException(status_code=502, detail=f"could not fetch the file: {e}") from None
