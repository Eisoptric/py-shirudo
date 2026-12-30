"""The second version of the system prompts. NOT MEASURED: no model has been
run with them against ``v1`` yet.

What changed, for every role: the setting no longer says that a person reviews
the result. Since enforcement is automatic nobody does, and a role that counts
on a reviewer is careless in the wrong place.

  blue    improves a given candidate by the smallest change, instead of
          "a new candidate"; weighs both directions before it answers; aims
          for half the time limit; may name inputs of its own to be run
  red     settles first that an input works on the unpatched function, then
          that it gets past the candidate; brings ordinary inputs every time
  scout   the setting only
  triage, reach, oracle   a few sentences each, see ``AMENDED``

The examiner has no second version: the loop these were written for has no
exam. No sentence here comes from a particular case.
"""

from depend_shirudo_op.infrastructure.models.prompts import v1

VERSION = "v2"


def amend(text, changes):
    for old, new in changes:
        if text.count(old) != 1:
            raise ValueError(f"the prompt to amend has no single {old[:40]!r}")
        text = text.replace(old, new)
    return text


_REVIEW = " A person reviews the result before anything is signed or deployed."
_NO_REVIEW = " Nobody reads the result before it is used: what the harness measures decides."
_SETTING = [(_REVIEW, _NO_REVIEW)]

BLUE_SYSTEM = amend(v1.BLUE_SYSTEM, _SETTING + [
    ("Aim for the narrowest check that closes the vulnerability as a class, not a filter for "
     "the one example you were shown.",
     "Aim for the narrowest check that closes the vulnerability as a class, not a filter for "
     "the one example you were shown. Two kinds of input look alike here: those that exploit "
     "the flaw and those that merely resemble them. Look for what tells the two apart in the "
     "operation itself, and check on that."),
    ("Work out from those words what your check gets wrong, and fix that class, not one guess "
     "at an example.",
     "Work out from those words what your check gets wrong, and fix that class, not one guess "
     "at an example.\n\n"
     "When you are given a candidate to start from, it already does most things right. Make "
     "the smallest change that mends what is reported, and keep every check and every "
     "allowance that is not reported. Before you answer, go through your change twice: which "
     "input that was stopped before gets through now, and which ordinary input that passed "
     "before is refused now? If there is one, the change is not finished.\n\n"
     "Work inside the guard counts against the time limit too. Bound it by the size of the "
     "input and aim for half the limit on the largest input the function accepts."),
])

RED_SYSTEM = amend(v1.RED_SYSTEM, _SETTING + [
    ("Do not repeat payloads already listed as found.",
     "Take each bypass in two steps. First settle that the input exploits the unpatched "
     "function: trace it through the vulnerable source and the oracle. An input that does "
     "nothing there tests nothing, however well it gets past the candidate. Then settle how it "
     "gets past the candidate. Do not repeat payloads already listed as found."),
    ("every time, submit the three to six probes most likely to succeed, even when you expect "
     "them to fail. Do not pad beyond that.",
     "every time, submit four to eight inputs that work as exploits on the unpatched function "
     "and four to eight ordinary inputs, most likely to succeed first, even when you expect "
     "the candidate to handle them. Give the ordinary ones the same care: what a real "
     "application sends every day, and the uses closest to what the exploit abuses. Do not pad "
     "beyond that."),
])

SCOUT_SYSTEM = amend(v1.SCOUT_SYSTEM, _SETTING)

# Prompts that live beside the code that reads their answers.
AMENDED = {
    "triage": [
        ("When you hesitate between",
         "When the flaw is in native code, say in the reason whether that code is C, C++ or "
         "Rust, and which Python function stands in front of it.\n\nWhen you hesitate between"),
    ],
    "reach": [
        ("so say it only when the source shows it.",
         "so say it only when the source shows it, and list in your reason the entry points of "
         "the application that you followed. If you cannot list them, or a name is looked up "
         "while the program runs (a plugin, a registry, an attribute chosen by a string), the "
         "verdict is \"unsure\"."),
    ],
    "oracle": [
        ("prefer an effect that shows in less time where one exists.",
         "prefer an effect that shows in less time where one exists, and do not let every "
         "exploit depend on being slow.\n"
         "- Call the target in the process and thread that invoke runs in: do not fork, start "
         "threads or processes, or set a trace or profile function. The harness watches "
         "whether the call enters the target, and cannot see it elsewhere."),
    ],
}
