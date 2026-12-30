# Other languages

The [runtime adapter catalog and conformance checks](../adapters/README.md) cover the
separate in-process R1 guard slots. Those adapters do not imply forge support or
live deployment. The rest of this page describes the forge.

The forge does not know what language it works in. It handles cases,
candidates, payloads and outcomes, and leaves the rest to an adapter. An
adapter is fixed, tested code: no model decides how a upatch is applied.

Only Python currently has a forge adapter. `tests/op/test_languages.py` runs
a toy language through the whole forge, to show that the interface is not tied
to Python. That says nothing about how well upatches for a second language work.

## What an adapter does

`domain/language.py` holds the interface, `infrastructure/languages/python.py`
the adapter for Python, and `infrastructure/languages/__init__.py` the list.

| Method | What it answers |
| --- | --- |
| `runner(options)` | what runs a candidate on inputs, isolated, and says what each call did |
| `check(source)` | is this text allowed as a upatch; if not, why |
| `form(source)` | can it do more than refuse or hand back the original's answer |
| `refuse_everything`, `with_one_refusal` | optional: rewrites used to find the right exception |

Outcomes are the same for every language: `returned`, `raised`, `blocked`,
`timeout`, `crashed`, `oracle_error` (`domain/outcome.py`). The judging works on
those and is shared, and so are the feedback, the ledger, the tools, the
secrecy check and the loops.

## What is still Python only

- Finding vulnerable packages: the scan asks for PyPI packages.
- Building a case: triage, the test oracle and the two installed releases.
- `domain/case.py`, which reads an oracle written in Python.
- The rules for blue in the system prompt.
- Publishing, and the target side that loads, observes and withdraws a upatch.

A second language needs its own version of each. The signed tree is a format,
not Python code, but nothing has tried to put another language into it.

## Java

There is a separate prototype, java-shirudo. **This section was written from
its records, without its code at hand. Check every line before building on it.**

| Needed | Likely answer |
| --- | --- |
| `runner` | start a JVM in the container with the vulnerable release, load the candidate the way the prototype does, print outcomes as JSON |
| `check` | compile the candidate, then check the classes and methods it uses against a list |
| `form` | answer `compare` for every candidate until there is a reading of Java code as strict as `domain/shape.py` |
| case | a class with the attributes named in `domain/language.py`; the oracle in Java |

To settle first:

1. Does the prototype give a upatch the original method to call? The form
   "refuse, or return the original's answer" depends on it.
2. Can one call be isolated? The Python runner forks for each call. A JVM does
   not fork, so a call that hangs or exhausts memory needs a JVM of its own.
3. How is a refusal told apart from an exception of the library?

A first step that proves something: the commons-compress case of the prototype
through `forge.run` with scripted answers, compared with what the prototype
recorded.
