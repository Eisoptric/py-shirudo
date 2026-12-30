"""What comes from upstream: the fix, as a diff, and the releases themselves.

Only github.com commit and pull-request URLs are fetched. A release is
installed with pip INSIDE a container: its install hooks run there, never
on this machine.
"""

import os
import re
import subprocess
import urllib.error
import urllib.request

from depend_shirudo_op.domain.advisory import VERSION
from depend_shirudo_op.errors import ForgeError

PACKAGE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
FIX_URL = re.compile(r"^https://github\.com/[\w.-]+/[\w.-]+/(commit/[0-9a-f]{7,40}|pull/\d+)$")
TEST_FILE = re.compile(r"(^|/)tests?(/|_)|/test_|_test\.py")
MAX_DIFF = 24_000     # characters of the upstream fix shown to a model


def fetch_text(url):
    with urllib.request.urlopen(url, timeout=30) as response:
        return response.read(2_000_000).decode("utf-8", "replace")


def fix_diff(advisory, fetch=None):
    """The non-test Python changes of the fix commits an advisory links to."""
    fetch = fetch or fetch_text
    kept = []
    for url in advisory.get("references", []):
        if not FIX_URL.match(url):
            continue
        try:
            patch = fetch(url + ".patch")
        except (urllib.error.URLError, OSError):
            continue
        for file_diff in re.split(r"(?m)^diff --git ", patch)[1:]:
            first_line = file_diff.split("\n", 1)[0]
            if first_line.endswith(".py") and not TEST_FILE.search(first_line):
                kept.append("diff --git " + file_diff)
    return "".join(kept)[:MAX_DIFF]


def docker_install(package, version, destination, image="python:3.12-slim"):
    """``pip install --target`` inside a container."""
    if not PACKAGE_NAME.match(package) or not VERSION.match(version):
        raise ForgeError(f"refusing to install '{package}=={version}'", "build_failed")
    os.makedirs(destination, exist_ok=True)
    done = subprocess.run(
        ["docker", "run", "--rm", "-v", f"{os.path.abspath(destination)}:/site", image,
         "pip", "install", "-q", "--no-compile", "--disable-pip-version-check",
         "--target", "/site", f"{package}=={version}"],
        capture_output=True, text=True, timeout=600)
    if done.returncode != 0:
        last_line = (done.stderr or done.stdout).strip().splitlines()[-1:]
        raise ForgeError(f"cannot install {package}=={version}: {last_line}", "build_failed")
