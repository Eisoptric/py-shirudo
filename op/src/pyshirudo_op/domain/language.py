"""What the forge asks of a programming language.

The forge knows cases, candidates, payloads and outcomes. It does not know how
a candidate is written, checked or loaded: that is the business of one adapter
for each language, a subclass of ``Language``. An adapter is ordinary, tested
code. No model decides how a upatch is applied.

An adapter covers making and testing a upatch. Loading a published one into a
service, observing it and withdrawing it are done by the target side of each
language, which is a program of its own.

What passes between the two sides:

    case       an object with ``id``, ``target``, ``directory``, ``package``,
               ``version``, ``pythonpath`` (which release), ``advisory``,
               ``target_source``, ``fix_diff``, ``reached_by``, ``lists()``,
               ``blue_view()`` and ``reference()``;
               ``domain/case.py`` is the one for Python
    source     a candidate, as text. The forge never looks inside it.
    payload    any JSON value
    outcome    what one call did, as ``domain/outcome.py`` describes it
"""

# The two forms a candidate can have (``Language.form``).
REFUSE_OR_ORIGINAL = "refuse_or_original"   # it refuses, or returns the original's answer
COMPARE = "compare"                         # its answers have to be compared with the original's


class Rejected(Exception):
    """A candidate breaks a rule for what a upatch may contain. The text says
    which one, in words its author can act on."""


class Language:
    """One adapter. Every method that is not implemented here is required."""

    name = None                 # as ``case.json`` spells it, and as a code fence does

    # Exceptions that code of a package commonly catches and turns into
    # something else, by name; tried when a refusal does not arrive as it should.
    commonly_converted = ()

    def runner(self, options):
        """What runs candidates: an object with

            run(case, source, payloads, patch_target=None, compare=False,
                originals=None)

        ``payloads`` is ``{group: [payload]}``. The answer is ``{"install_error",
        "groups": {group: [row]}, "perf"}``, a row being ``{"payload",
        "original", "patched"}``. With ``source`` None every payload is run
        twice without a candidate. With ``compare`` the answer is
        ``{"comparison": ...}``. ``originals`` are outcomes without a candidate
        that are known already, ``{group: [outcome or None]}``; they are given
        only to a runner that says ``reuses_originals = True``.
        """
        raise NotImplementedError

    def check(self, source):
        """Raise ``Rejected`` if ``source`` may not be a upatch."""
        raise NotImplementedError

    def form(self, source):
        """``{"form", "why", "unread"}``: whether the candidate can do anything
        but refuse or hand back the original's answer, and why it might. When
        in doubt the form is ``COMPARE``."""
        raise NotImplementedError

    def refuse_everything(self, source, error):
        """A stand-in for ``source`` that refuses every call, and lets the
        caller see the exception named ``error``. None if there is none."""
        return None

    def with_one_refusal(self, source, error):
        """``source`` with every refusal that names an exception naming
        ``error``. None if that cannot be written."""
        return None
