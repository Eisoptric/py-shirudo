"""The integration services listen only on loopback."""

import os
import sys

import pytest


@pytest.fixture(autouse=True)
def local_http_on_macos(monkeypatch):
    # urllib's macOS system proxy lookup starts native threads that can outlive
    # the HTTP tests and make a later fork unsafe. Use the environment-based
    # lookup for loopback fixtures. Preserve any existing exclusions.
    if sys.platform == "darwin":
        existing = os.environ.get("no_proxy", os.environ.get("NO_PROXY", ""))
        hosts = ["127.0.0.1", "localhost", "::1"]
        monkeypatch.setenv("no_proxy", ",".join(([existing] if existing else []) + hosts))
