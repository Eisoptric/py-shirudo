"""The languages a upatch can be made for: one adapter each.

To add one, write a module with a subclass of ``domain.language.Language`` and
name it here. docs/languages.md says what it has to do.
"""

from depend_shirudo_op.errors import ForgeError
from depend_shirudo_op.infrastructure.languages.python import Python

DEFAULT = Python.name
KNOWN = {Python.name: Python}


def named(name):
    """The adapter for a language, by the name a case gives it."""
    try:
        return KNOWN[name]()
    except KeyError:
        raise ForgeError(f"no upatch can be made for '{name}'; there is an adapter for "
                         + ", ".join(sorted(KNOWN)), "language_unknown") from None


def of(case):
    return named(getattr(case, "language", DEFAULT))
