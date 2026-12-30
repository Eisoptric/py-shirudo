"""What must never reach the author of a upatch.

The rule is in ``feedback``: the blue side hears that something it was not
shown failed, never what. This is the check that the rule was kept, on every
text just before it is sent, whoever wrote it: feedback, a tool's answer, the
history of a run. Tools are shared between the roles; what they know is not.

A string of a withheld payload counts as given away if it is at least
``LONG_ENOUGH`` characters and the blue side could not have it from what it
was shown or from its own words. A shorter one ("..", "a=1") would be found in
any text. For those only the first rule holds.
"""

import json

from depend_shirudo_op.domain.feedback import strings_in
from depend_shirudo_op.errors import ForgeError

LONG_ENOUGH = 8


def _spellings(part):
    """A string as it is, as it stands in JSON, and as an error message has it."""
    return {part, json.dumps(part)[1:-1], json.dumps(part, ensure_ascii=False)[1:-1],
            repr(part)[1:-1]}


class Vault:
    """``withheld`` are payloads, ``public`` anything the blue side is shown:
    a text, or lists and dictionaries of texts."""

    def __init__(self, withheld=(), public=()):
        self._withheld = {}         # string -> its spellings
        self._public = ""
        self.add(withheld)
        self.shown(public)

    def add(self, payloads):
        for payload in payloads:
            for part in strings_in(payload):
                if len(part) >= LONG_ENOUGH:
                    self._withheld[part] = _spellings(part)

    def shown(self, what):
        """The blue side has seen or written this itself."""
        self._public += "\n" + "\n".join(strings_in(what))

    def gives_away(self, what):
        text = "\n".join(strings_in(what))
        return any(any(one in text for one in spellings)
                   and not any(one in self._public for one in spellings)
                   for spellings in self._withheld.values())

    def check(self, what):
        """Stops the run. A run that told its author the test is worth nothing,
        and the message does not repeat what was found."""
        if self.gives_away(what):
            raise ForgeError("a text for the blue side holds an input that is withheld from it",
                             "secret_leaked")
