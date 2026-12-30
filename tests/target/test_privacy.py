"""Shipping policy for target reports and credential-bearing HTTP requests."""

import json
import sys
import urllib.request

import pytest

from depend_shirudo.infrastructure import report
from depend_shirudo.infrastructure.source import HttpSource
from depend_shirudo_spec import transport


def test_reports_omit_arguments_and_logs_omit_source(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["preview", "--password", "private-value"])
    assert "argv" not in report.document(None, 0)
    lines = []
    reporter = report.LogReporter(emit=lambda event, **fields: lines.append(fields))
    monkeypatch.setattr(reporter.source, "for_report", lambda: {"files": {"example": "private-value"}})
    reporter.write()
    text = "".join(line["data"] for line in lines)
    assert "private-value" not in text and "source" not in json.loads(text)


@pytest.mark.parametrize("url", [
    "http://host.docker.internal:8780", "http://remote.example", "http://127.0.0.1.example", "https://name@remote.example",
    "https://remote.example?secret=data", "http://localhost:99999", "https://remote.example#f",
    "http://localhost\\@remote.example", "http://localhost\n", "ftp://127.0.0.1",
])
def test_unsafe_destinations_are_rejected(url):
    with pytest.raises(ValueError):
        report.Reporter(url, token="test")
    with pytest.raises(ValueError):
        HttpSource(url, auth="test")


def test_only_local_http_and_https_are_allowed():
    for url in ("http://localhost:7000", "http://127.0.0.1", "http://[::1]:80", "https://reports.example/v1"):
        assert transport.endpoint(url + "/") == url
    request = urllib.request.Request("https://reports.example/v1", data=b"{}")
    assert transport.NoRedirect().redirect_request(
        request, None, 302, "", {}, "https://elsewhere.example") is None
