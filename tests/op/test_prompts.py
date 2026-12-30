"""Two versions of the prompts: the old one unchanged, the new one selectable."""

import hashlib
import types

import pytest

from depend_shirudo_op.application import builder, reach, triage
from depend_shirudo_op.errors import ForgeError
from depend_shirudo_op.infrastructure import models
from depend_shirudo_op.infrastructure.models import prompts
from depend_shirudo_op.infrastructure.models.base import Model, system_prompt

# The texts of automatic-gates 93309ae. The blue one lists the imports and names
# the gate allows: a change of the gate changes it, and this digest.
DIGESTS = {
    "BLUE_SYSTEM": "2f43c3d14037e17c",
    "RED_SYSTEM": "0100cac5ffb975ef",
    "SCOUT_SYSTEM": "5dfd7a51dca77f12",
    "EXAM_SYSTEM": "ac21f9e9dc316a10",
}


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def test_the_first_version_is_what_the_published_patches_were_made_with():
    assert {name: digest(getattr(prompts.v1, name)) for name in DIGESTS} == DIGESTS
    assert Model().prompts is prompts.v1
    for role, text in (("triage", triage.TRIAGE_SYSTEM), ("reach", reach.SYSTEM),
                       ("oracle", builder.AUTHOR_SYSTEM)):
        assert system_prompt(Model(), role, text) is text


def test_the_second_version_is_chosen_by_an_option(monkeypatch):
    # This tests prompt selection, without requiring a local CLI or model account.
    monkeypatch.setattr(models, "_new", lambda args: Model())
    options = types.SimpleNamespace(backend="claude-code", model="m", effort="low", prompts="v2")
    model = models.make(options)
    assert model.prompts is prompts.v2
    for role, text in (("triage", triage.TRIAGE_SYSTEM), ("reach", reach.SYSTEM),
                       ("oracle", builder.AUTHOR_SYSTEM)):
        assert len(system_prompt(model, role, text)) > len(text)
    options.prompts = "v9"
    with pytest.raises(ForgeError, match="v1, v2"):
        models.make(options)


def test_no_role_counts_on_a_reviewer_who_is_not_there():
    for name in ("BLUE_SYSTEM", "RED_SYSTEM", "SCOUT_SYSTEM"):
        assert "A person reviews" in getattr(prompts.v1, name)
        assert "A person reviews" not in getattr(prompts.v2, name)
    assert not hasattr(prompts.v2, "EXAM_SYSTEM")


def test_a_verdict_of_other_prompts_is_not_reused():
    old, new = Model(), Model()
    new.prompts = prompts.v2
    assert reach.cache_key("k", "t", "d", old) == "k|t|d"
    assert reach.cache_key("k", "t", "d", new) == "k|t|d|v2"
