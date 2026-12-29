"""What is read off the source of a upatch, without running it."""

import base64
import hashlib
import json
import os

import pytest

from pyshirudo.domain.breaker import Breaker
from pyshirudo.infrastructure import swap
from pyshirudo_op.application import publish
from pyshirudo_op.domain import shape
from pyshirudo_spec.errors import GateError

PATCHES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "fixtures", "patches")


def patch(name):
    with open(os.path.join(PATCHES, name), encoding="utf-8") as file:
        return file.read()


# The upatch for GHSA-hxm8-2xgr-2p9m as the run of 2026-12-05 made it, and as
# it should have been. The first says instance= where Blocked takes instead=.
WRONG, RIGHT = patch("pyjwt-canonical-wrong-keyword.py"), patch("pyjwt-canonical.py")


class DecodeError(Exception):
    pass


def base64url_decode(data):
    return base64.urlsafe_b64decode(data + b"=" * (-len(data) % 4))


def make_target():
    """A stand-in for PyJWS._load, which has those names in its module."""
    names = {"json": json, "base64url_decode": base64url_decode, "DecodeError": DecodeError}
    exec("def _load(self, jwt):\n"
         "    signing_input, signature = jwt.rsplit(b'.', 1)\n"
         "    header, payload = signing_input.split(b'.', 1)\n"
         "    return json.loads(base64url_decode(header)), base64url_decode(signature)\n", names)
    return names["_load"]


def segment(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


GOOD = b".".join((segment(b'{"alg":"HS256"}'), segment(b'{"a":1}'), segment(b"\0" * 32)))
RESPELLED = GOOD[:-1] + b"B"      # decodes to the same signature: the attack


def load(source):
    target, seen = make_target(), []
    installed = swap.install(
        "pyjwt", hashlib.sha256(source.encode()).hexdigest(), source, target,
        breaker=Breaker(), on_block=lambda error: seen.append("refused"),
        on_fault=lambda error: seen.append("fault"), on_trip=lambda error: seen.append("tripped"))
    return target, seen, installed


def test_the_respelled_token_is_accepted_without_the_upatch():
    target = make_target()
    assert target(None, RESPELLED) == target(None, GOOD)


def test_a_refusal_with_a_wrong_keyword_is_a_fault_and_trips_the_breaker():
    target, seen, installed = load(WRONG)
    try:
        for _ in range(3):
            with pytest.raises(TypeError, match="instance"):
                target(None, RESPELLED)
    finally:
        installed.revert()
    assert "refused" not in seen
    assert seen.count("fault") >= 3 and "tripped" in seen


def test_the_corrected_upatch_refuses_as_the_fixed_release_does():
    target, seen, installed = load(RIGHT)
    try:
        for _ in range(5):
            with pytest.raises(DecodeError, match="Invalid crypto padding"):
                target(None, RESPELLED)
        assert target(None, GOOD) == make_target()(None, GOOD)
    finally:
        installed.revert()
    assert seen == ["refused"] * 5


def test_only_the_keyword_was_corrected():
    assert "".join(WRONG.replace("instance=", "instead=").split()) == "".join(RIGHT.split())


@pytest.mark.parametrize("refusal", [
    'Blocked("no", instance=ValueError())', 'Blocked("no", ValueError(), instead=ValueError())',
    'Blocked("no", None, 3)', 'Blocked(**x)', 'Blocked(*x)'])
def test_a_refusal_the_engine_cannot_carry_out_is_found(refusal):
    with pytest.raises(GateError, match="line 2"):
        shape.check_refusals(f"def f(x):\n    raise {refusal}\n")


@pytest.mark.parametrize("refusal", [
    'Blocked()', 'Blocked("no")', 'Blocked("no", ValueError())', 'Blocked(reason="no")',
    'Blocked("no", instead=ValueError())'])
def test_a_proper_refusal_passes(refusal):
    shape.check_refusals(f"def f(x):\n    raise {refusal}\n")


def test_such_a_upatch_is_not_added_to_a_tree(tmp_path):
    with pytest.raises(GateError, match="instance"):
        publish.add(str(tmp_path), "pyjwt", "jwt.api_jws:PyJWS._load", WRONG.encode())
    assert not os.path.exists(tmp_path / "tree.json")
