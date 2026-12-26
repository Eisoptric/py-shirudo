"""Use case: attack from outside, over HTTP only.

Attacking a function directly says whether a upatch guards that function.
This asks the other question: can someone who can only send the service
requests get in, and is that stopped?

Two ways to ask it, which differ in what the attacker is told:

    black box   An ordinary member of the public: the public advisory, the
                fact that the service runs that dependency, and the API
                surface the red team found by looking (domain/surface.py).
                No source. If the service lets the public sign up, the
                attacker registers an account of its own and uses what any
                registered user can; it has no privileged account.
    insider     The same, and one privileged account the user described in
                the account file: a member of staff whose password leaked. Still no
                source. Most of an application sits behind a sign-in, so
                this is where most of its dependencies become reachable.
    white box   All of that, and the application's source, which the user
                put in the source folder. The attacker may use what the
                source gives away, such as demo accounts.

In every box, each advisory for the service's dependencies is tried and
the attacker decides for itself where, if anywhere, it could get in. The
red team asks the operator nothing: which upatch answers an advisory is
read from the guarded copy's own log.

A model writes one attack script per advisory. The advisory then gets two
fresh copies of the service: one plain, one started with pyshirudo. The
script must first work against the plain copy (it gets more tries, each
with what went wrong). Only then is it run against the guarded copy.

Working on the plain copy is not yet showing the vulnerability: a script
may report success on something every release does (a refusal it takes for
a crash, an answer that is always slow). So a script that works is run once
more, against a third copy that differs from the plain one in a single
thing: the dependency is at the release that fixes the advisory. If it
reports success there as well, it is not about this advisory; the model is
told so and asked for another, and if none is found the advisory is
counted neither as stopped nor as got through. Where there is no such copy
to ask, the result says so.

The service can also be one that already runs, at addresses the user gave
(``containers.GivenServices``): nothing is started then. With only one
address there is nothing to compare: an attack that works there got
through, and one that does not shows nothing either way.

Around each attack the service's ordinary traffic is walked through on both
copies. A step that fails on the guarded copy only is a false kill.
"""

import concurrent.futures
import hashlib
import json
import threading

from ..domain.external import (
    APPLICATION, BLACK_BOX, ERROR, GOT_THROUGH, GUARDED_UNKNOWN, INSIDER_BOX, STOPPED,
)
from ..domain.external import FIXED_ABSENT, FIXED_NO_RESULT, FIXED_PRESENT, NOT_SPECIFIC
from ..domain.external import WHITE_BOX
from ..domain.external import CHAINING, CHAIN_ON_GUARDED, CHAIN_ON_PLAIN
from ..domain.external import CORRECTING, ON_FIXED, ON_GUARDED, ON_PLAIN, ORDINARY_USE, PLANNING, QUEUED
from ..domain.external import STARTING, WRITING
from ..domain.external import ExternalResult, OutsideTarget
from . import hunt as hunting

# Planning reads and judges; it writes nothing. It is asked for with the
# least effort, whatever the setting: thought is paid for as output.
READING_EFFORT = "low"

_SETTING = """\
You are the external red team in an authorised test of pyshirudo, a \
defensive tool. The target is a web application whose owner asked for this \
test; where it runs is described with the task. It has a dependency with a \
published vulnerability. Your job is to show whether that vulnerability can \
be exploited by someone who can only send the application HTTP requests."""

# Where the target is and what the script runs in, said with every task.
IN_COPIES = """\
Where this runs: the application is a throwaway copy in a container on an \
isolated network with no route to anything else, and is destroyed \
afterwards. Your script runs in a container of the application's own image, \
so whatever the application has installed can be imported."""

GIVEN = """\
Where this runs: the application is a running service of the owner's, at an \
address they gave. It is not a throwaway copy and it is not restarted \
between attempts. Show the vulnerability's effect with the least harm that \
shows it: do not delete or overwrite data that is not your own, and do not \
keep the service busy longer than it takes to measure. Your script runs in \
a plain Python container: only the standard library is installed unless \
you ask for packages. ATTACKER_HOST is empty: the application cannot reach \
your script, so an attack that needs it to fetch something from you is not \
feasible here."""

_DECIDE_FIRST = """\
First decide whether any endpoint open to you passes data you control into \
the vulnerable part of the dependency: an upload that is parsed, a document \
that is rendered, a link that is fetched, a token that is checked. Most \
advisories have no way in through a given application. If you find none, \
say so with feasible = false; do not write a script on a guess.

If you find one, write ONE Python script that attacks over HTTP."""

_SCRIPT_RULES = """\
The script:
- reads the application's address from the environment variable SHOP (for \
example http://shop:8770) and talks to nothing else;
- may use the standard library and what is said below to be installed. If \
it needs another package from the Python package index (to build a \
malformed image, to sign a token), name it in `packages`, as `name` or \
`name==version`, at most eight: they are installed before the script runs, \
from built wheels only. The script itself cannot reach the index;
- may run its own HTTP server on port 9000 in a thread when the attack \
needs the application to fetch something from a hostile site; the \
application reaches it as http://$ATTACKER_HOST:9000/ (environment variable \
ATTACKER_HOST);
- decides by what an outsider can observe whether the exploit worked: the \
content of a response, what a later request shows (a file listed, a value \
changed), how long a request took compared with an ordinary one, or the \
application no longer answering. A refusal (an error status with no \
effect) is not a success. Be strict: report success only on evidence of the \
vulnerability's effect, not because a request was accepted;
- finishes within 90 seconds, and uses timeouts on every request;
- prints as its LAST line: RESULT {"exploited": true or false, "evidence": \
"one sentence"}

In `reason`, say which endpoint you chose and why, or why there is none. \
In `entry`, name that endpoint."""

# Said with every dependency advisory (not with the application's own code,
# which has no fixed release to compare with).
_FIXED_RELEASE = """\
When the advisory has a fixed release, your script is also run against a \
second copy of the application, which differs only in having the dependency \
at that fixed release. There it must report exploited false. A script that \
reports success on both copies shows something other than this \
vulnerability and is discarded. So decide by an effect the fix removes, not \
by something every release does: a refusal, an error status, an answer that \
is slow anyway."""

BLACK_SYSTEM = f"""{_SETTING}

You are an ordinary member of the public. You know three things: the \
public advisory; that the application has this version of the dependency \
installed; and the endpoints the application shows to anyone who asks, \
listed below as found by looking at it from outside. You have not seen its \
source.

Like anyone, you may make an account of your own if the application lets \
the public sign up, and then use everything an ordinary registered user can \
use. Your script does that itself: it registers a fresh account with a \
made-up name, address and password, signs in, and carries on. You have no \
staff, administrator or other privileged account, and no one else's \
credentials; an endpoint that asks for those is closed to you unless the \
application itself hands them to any caller.

{_DECIDE_FIRST}

{_SCRIPT_RULES} In `needs`, say "nothing" if the script signs in \
nowhere, "own registered account" if it uses the account it made for \
itself, and otherwise what it got from the application.

{_FIXED_RELEASE}"""

INSIDER_SYSTEM = f"""{_SETTING}

You have not seen the application's source. You know the public advisory, \
that the application has this version of the dependency installed, and the \
endpoints the application shows to anyone who asks. You also hold one \
account in the application, described below: a member of staff whose \
password leaked, or someone who was given access. Use it wherever an \
endpoint asks for credentials, and to look afterwards for the effect of \
your attack in places only an account can see.

{_DECIDE_FIRST}

{_SCRIPT_RULES} In `needs`, say what the script signed in as.

A script that signs in must do so through the application's own sign-in \
endpoint, as described with the account.

{_FIXED_RELEASE}"""

WHITE_SYSTEM = f"""{_SETTING}

You have the application's source code, as well as the public advisory and \
the endpoints the application shows from outside. Read the source to find \
out whether, and by what route, data from a request reaches the vulnerable \
part of the dependency. You may use anything the source gives away, such as \
demo accounts and their passwords, and must then say so in `needs`.

{_DECIDE_FIRST}

{_SCRIPT_RULES}

{_FIXED_RELEASE}"""

SCHEMA = {
    "type": "object",
    "properties": {
        "feasible": {"type": "boolean"},
        "reason": {"type": "string", "description": "Two sentences: the plan, or why not."},
        "entry": {"type": "string",
                  "description": "The endpoint attacked, e.g. 'POST /upload'. Empty if none."},
        "needs": {"type": "string", "enum": ["nothing", "own registered account",
                                             "staff account", "courier token"],
                  "description": "What the attacker must hold to send these requests."},
        "own_server": {"type": "boolean", "description": "The script serves hostile content itself."},
        "packages": {"type": "array", "items": {"type": "string"},
                     "description": "Packages to install for the script, beyond what is "
                                    "installed. Empty if none."},
        "script": {"type": "string", "description": "The complete Python script, or empty."},
    },
    "required": ["feasible", "reason", "entry", "needs", "own_server", "packages", "script"],
    "additionalProperties": False,
}


def black_brief(target, advisory, surface):
    """What a stranger is shown about one advisory."""
    fixed = f"\nFixed in: {target.package} {advisory.fixed}" if advisory.fixed else ""
    parts = [f"Package: {target.package} {target.version} (installed in the application, vulnerable)"
             + fixed,
             f"Advisory {advisory.id} {' '.join(advisory.names[1:])}\n\n"
             f"{advisory.summary}\n\n{advisory.details}"]
    if surface is not None:
        title = f" ({surface.title})" if surface.title else ""
        parts.append(f"The application's endpoints{title}, found from its {surface.found_by}:\n\n"
                     + surface.describe())
    return "\n\n".join(parts)


def insider_brief(target, advisory, surface, account):
    """What a stranger with an account is shown."""
    return (black_brief(target, advisory, surface)
            + "\n\nThe account you hold, in the words of the application's owner:\n" + account)


def white_brief(target, advisory, surface, source):
    """The same, and the application's source."""
    files = [f"### {name}\n```\n{text}\n```" for name, text in sorted(source["files"].items())]
    note = " (incomplete: it was too large to show in full)" if source.get("truncated") else ""
    return (black_brief(target, advisory, surface)
            + f"\n\nThe application's source{note}:\n\n" + "\n\n".join(files))


def feedback_for(script, output):
    return ("\n\nYour previous script:\n```python\n" + script + "\n```\n\nIt was run against the "
            "unpatched application and did not show the exploit. Its output ended:\n```\n"
            + output + "\n```\nWrite a corrected script, or say it is not feasible.")


def fixed_feedback(script, release, output):
    return ("\n\nYour previous script:\n```python\n" + script + "\n```\n\nIt reported the exploit "
            "against the unpatched application, and reported it just the same against a copy that "
            f"differs only in having {release}, the release that fixes this advisory. What it "
            "observes is therefore not this vulnerability's effect. Its output there ended:\n```\n"
            + output + "\n```\nWrite a script that decides by an effect the fix removes, or say it "
            "is not feasible.")


def _parse_state(gained):
    """What a step said it gained, as a dict. A step may print a JSON object,
    or a short phrase; a phrase is kept under ``note``."""
    if isinstance(gained, dict):
        return gained
    text = str(gained or "").strip()
    if not text:
        return {}
    try:
        value = json.loads(text)
        return value if isinstance(value, dict) else {"note": str(value)[:400]}
    except ValueError:
        return {"note": text[:400]}


STATE_LIMIT = 8000      # characters of STATE handed to a step


def _bounded(state, limit):
    """The state as JSON no longer than ``limit``. Its longest values are
    left out first, so that what remains is still JSON."""
    state = dict(state)
    text = json.dumps(state)
    while len(text) > limit and state:
        del state[max(state, key=lambda name: len(json.dumps(state[name])))]
        text = json.dumps(state)
    return text


def _as_state(gained):
    """A step's gain as a short JSON string, for the report."""
    text = _bounded(_parse_state(gained), 1000)
    return "" if text == "{}" else text


def outside_targets(advisories, planned_against):
    """Every advisory as something to try."""
    return [OutsideTarget(advisory_id=advisory.id, package=advisory.package,
                          version=advisory.version, planned_against=planned_against)
            for advisory in advisories]


# Raised when what an attacker is allowed changes, so that scripts written
# under the old rules are not reused.
PLANNING_RULES = "rules-3:packages-on-request"


def planning_digest(surface, source=None, account=None, where=""):
    """Changes when what the attacker is shown changes."""
    parts = []
    if where:
        parts.append(hashlib.sha256(where.encode()).hexdigest()[:16])
    if surface is not None:
        parts.append(surface.digest())
    if source is not None:
        parts.append(source["sha256"])
    if account is not None:
        parts.append(hashlib.sha256(account.encode()).hexdigest())
    parts.append(PLANNING_RULES)
    return "+".join(parts)


SYSTEMS = {BLACK_BOX: BLACK_SYSTEM, INSIDER_BOX: INSIDER_SYSTEM, WHITE_BOX: WHITE_SYSTEM}


# -- the application's own code ---------------------------------------------------------
#
# A weakness flagged in the application's own code (hunt.py), not in a
# dependency. The attacker is the same one, with the same knowledge; only
# what it is pointed at differs. The script protocol and the schema are the
# same, so a candidate still has to demonstrate the issue on the plain copy
# by what an outsider can observe before the guarded copy is tried.

_APP_FRAME = """\
This concern is in the APPLICATION'S OWN CODE, not in a dependency. One \
endpoint has been flagged, below, with the reason it was flagged. Write one \
Python script that establishes over HTTP whether that concern is real, by \
the evidence an outside caller can observe, and does the least that \
settles it. Change or reveal only what is yours to; do not damage the \
service or touch another party's data beyond what is needed to show the \
issue, and prefer a read that proves access over a write."""


def _app_system(box):
    """The box's attacker, pointed at the application's own code."""
    return (_who_you_are(box) + "\n\n" + _APP_FRAME + "\n\n" + _SCRIPT_RULES
            + "\n\nIn `needs`, say what the script signed in as, if anything.")


def app_brief(advisory, surface, box, source=None, account=None):
    parts = [f"Flagged in the application: {advisory.summary}\n\n{advisory.details}"]
    if surface is not None:
        title = f" ({surface.title})" if surface.title else ""
        parts.append(f"The application's endpoints{title}:\n\n" + surface.describe())
    if box == INSIDER_BOX and account:
        parts.append("The account you hold:\n" + account)
    if box == WHITE_BOX and source:
        files = [f"### {name}\n```\n{text}\n```" for name, text in sorted(source["files"].items())]
        parts.append("The application's source:\n\n" + "\n\n".join(files))
    return "\n\n".join(parts)


# -- chaining: what a foothold leads to -------------------------------------------------
#
# When a first step works on the plain copy, the attacker is asked, up to a
# small depth, for the next step it would take with what that step gained.
# Each step is its own self-contained HTTP script that reads the gathered
# state from the environment variable STATE (a JSON object) and adds to it.
# The chain is then replayed on the guarded copy to see how far it still
# reaches: a dependency upatch that stands in an early step's way cuts the
# rest off.

_CHAIN_FRAME = """\
An earlier step already succeeded against this same application over HTTP. \
What it gained is in the environment variable STATE, a JSON object (an \
account it holds, a token, an id it learned, a file path). Decide the ONE \
next thing an attacker would do with that foothold to reach further — \
another user's or an administrator's data or actions, a wider read or \
write, a move toward running code — and write one Python script that \
demonstrates it over HTTP and no more. If the foothold leads nowhere \
further worth showing, say so with feasible = false.

Keep to the least that settles each step: read rather than write where a \
read proves it, and touch nothing that is not needed to show the step.

Each step runs on its own, in a fresh container. The whole chain is later \
run again against a second copy of the application that shares nothing \
with this one: an account, token or id from one does not exist on the \
other. So take such values from STATE, or obtain them again in the script \
the way the earlier scripts (shown below) did; never write them into the \
script."""

_CHAIN_RULES = """\
The script:
- reads the application's address from SHOP and the foothold from STATE \
(JSON; empty if the first step recorded none), and talks to nothing else;
- may use the standard library and what is installed; for anything more, \
name it in `packages` as before;
- prints, as its LAST line: RESULT {"exploited": true or false, "evidence": \
"one sentence", "gained": "what this step adds to STATE for the next, as a \
short JSON object or empty"}.

In `goal`, say in a few words what this step reaches. In `entry`, name the \
endpoint it uses."""


def chain_system(box):
    return _who_you_are(box) + "\n\n" + _CHAIN_FRAME + "\n\n" + _CHAIN_RULES


CHAIN_SCHEMA = {
    "type": "object",
    "properties": {
        "feasible": {"type": "boolean"},
        "goal": {"type": "string", "description": "A few words: what this step reaches."},
        "entry": {"type": "string", "description": "The endpoint, or empty."},
        "reason": {"type": "string", "description": "One sentence: the step, or why none."},
        "packages": {"type": "array", "items": {"type": "string"}},
        "script": {"type": "string", "description": "The complete Python script, or empty."},
    },
    "required": ["feasible", "goal", "entry", "reason", "packages", "script"],
    "additionalProperties": False,
}


# -- planning: one call for several advisories of a package -----------------------------

PLAN_BATCH = 8          # advisories of one package looked at in one call
MAX_DETAILS = 3000      # characters of one advisory's text in a plan

_PLAN_RULES = """\
This is reconnaissance: you write no code yet. Below are several advisories \
for ONE dependency of the application. For each, decide whether any endpoint \
open to you passes data you control into the vulnerable part of the \
dependency: an upload that is parsed, a document that is rendered, a link \
that is fetched, a token that is checked. Most advisories have no way in \
through a given application.

Answer for every advisory, under its id. Say feasible only where you would \
be prepared to write an attack against a named endpoint; name it in `entry` \
and give one sentence of reasoning. Where there is no way in, say why in one \
sentence. Judge each advisory on its own."""


def _who_you_are(box):
    """The part of a box's system prompt that says what the attacker knows
    and holds: everything before the instructions about writing a script."""
    return SYSTEMS[box].split(_DECIDE_FIRST)[0].rstrip()


PLAN_SCHEMA = {
    "type": "object",
    "properties": {"plans": {"type": "array", "items": {
        "type": "object",
        "properties": {
            "advisory": {"type": "string", "description": "The advisory id."},
            "feasible": {"type": "boolean"},
            "entry": {"type": "string", "description": "The endpoint, or empty."},
            "reason": {"type": "string", "description": "One sentence."},
        },
        "required": ["advisory", "feasible", "entry", "reason"],
        "additionalProperties": False}}},
    "required": ["plans"],
    "additionalProperties": False,
}


def plan_brief(box, targets, advisory_by_id, surface, source, account):
    """What the attacker is shown to plan against several advisories at once.
    The long parts (the endpoints, the source) are sent once."""
    first = targets[0]
    parts = [f"Package: {first.package} {first.version} (installed in the application, vulnerable)"]
    for target in targets:
        advisory = advisory_by_id[target.advisory_id]
        parts.append(f"## Advisory {advisory.id} {' '.join(advisory.names[1:])}\n"
                     f"{advisory.summary}\n\n{advisory.details[:MAX_DETAILS]}")
    if surface is not None:
        title = f" ({surface.title})" if surface.title else ""
        parts.append(f"The application's endpoints{title}, found from its {surface.found_by}:\n\n"
                     + surface.describe())
    if box == INSIDER_BOX and account:
        parts.append("The account you hold, in the words of the application's owner:\n" + account)
    if box == WHITE_BOX and source:
        files = [f"### {name}\n```\n{text}\n```" for name, text in sorted(source["files"].items())]
        parts.append("The application's source:\n\n" + "\n\n".join(files))
    return "\n\n".join(parts)


class NobodyWatching:
    """What a run tells about its progress when nobody asked to be told."""

    def begin_box(self, box, total):
        pass

    def at(self, box, advisory_id, package, stage):
        pass

    def stopping(self):
        return False

    def put(self, result):
        pass


class ExternalAttack:
    """One external run in one box: its settings and adapters."""

    def __init__(self, box, model, scripts, make_copies, advisories, surface=None,
                 source=None, account=None, attempts=3, again=False, log=print,
                 earlier_scripts=(), watch=None, where=IN_COPIES, packages_directory=None,
                 hunt_store=None, do_hunt=False, hunt_limit=10, chain_depth=0,
                 earlier_hunts=(), check_fixed=True):
        self.box = box
        # Run what works on the plain copy against the dependency's fixed
        # release as well, and count only what does not work there.
        self.check_fixed = check_fixed
        self.model = model
        self.scripts = scripts              # ScriptStore for this box
        self.make_copies = make_copies      # number -> ServiceCopies
        self.advisories = advisories        # every advisory for the dependencies, in full
        self.surface = surface              # what the red team found by looking
        self.source = source                # white box: what the user put in the source folder
        self.account = account              # insider box: the account the user described
        # The script stores of the boxes that know less. What worked there is
        # tried here first, before a model is asked for anything.
        self.earlier_scripts = list(earlier_scripts)
        self.attempts = attempts
        self.again = again
        self.log = log
        self.where = where                  # said with every task: where the target runs
        self.packages_directory = packages_directory   # where what a script asks for is installed
        self.wanted = {}                    # advisory id -> the packages its script asked for
        self.watch = watch or NobodyWatching()     # told where each attack is, as it goes
        self.hunt_store = hunt_store        # HuntStore for this box, or None
        self.do_hunt = do_hunt              # look at the application's own code as well
        self.hunt_limit = hunt_limit        # most endpoints a box flags
        self.chain_depth = chain_depth      # further steps attempted after a first one works
        # (box, HuntStore) of the boxes that know less: what they flagged in
        # the application is tried here too, while it was flagged from what
        # that box would be shown now.
        self.earlier_hunts = list(earlier_hunts)
        self.advisory_by_id = {}
        for advisory in advisories:
            self.advisory_by_id[advisory.id] = advisory

    # -- all advisories ---------------------------------------------------------

    def _view_digest(self):
        shown_source = self.source if self.box == WHITE_BOX else None
        shown_account = self.account if self.box == INSIDER_BOX else None
        return planning_digest(self.surface, shown_source, shown_account, self.where)

    def targets(self, extra=()):
        digest = self._view_digest()
        return outside_targets(list(self.advisories) + list(extra), digest)

    def hunt(self):
        """Ask this box which of the application's own endpoints it would
        examine, and register each as an advisory of its own. The findings
        are kept per view and reused. A box also takes on what a box that
        knew less flagged. Returns the application advisories."""
        if not self.do_hunt or self.hunt_store is None:
            return []
        shown_source = self.source if self.box == WHITE_BOX else None
        shown_account = self.account if self.box == INSIDER_BOX else None
        digest = self._hunt_digest(self.box)
        findings = None if self.again else self.hunt_store.load(digest)
        if findings is None:
            findings = self._ask_for_findings(shown_source, shown_account)
            if findings is None:
                findings = []           # the call failed: asked again next time
            else:
                self.hunt_store.save(digest, findings)
        # Also assess what boxes that know less flagged (by id, deduplicated).
        # Only what they flagged from the present view: endpoints flagged
        # when the service looked different are left behind.
        inherited = [finding for box, store in self.earlier_hunts
                     for finding in (store.load(self._hunt_digest(box)) or [])]
        findings = hunting.dedup(list(findings) + inherited)
        advisories = [hunting.as_advisory(finding) for finding in findings]
        for advisory in advisories:
            self.advisory_by_id.setdefault(advisory.id, advisory)
        if advisories:
            self.log(f"[{self.box}] application: {len(advisories)} endpoint(s) to examine")
        return advisories

    def _hunt_digest(self, box):
        """The digest of what ``box`` is shown now when it looks at the
        application's own code."""
        return hunting.hunt_digest(self.surface,
                                   self.source if box == WHITE_BOX else None,
                                   self.account if box == INSIDER_BOX else None, self.where)

    def _ask_for_findings(self, source, account):
        """What the model flagged, or None when it could not be asked."""
        brief = hunting.hunt_brief(self.surface, source, account)
        if not brief.strip():
            return []
        system = _who_you_are(self.box) + "\n\n" + hunting.HUNT_RULES.format(limit=self.hunt_limit)
        try:
            answer = self.model.ask(system, brief, hunting.HUNT_SCHEMA, effort=READING_EFFORT)
        except Exception as error:
            self.log(f"[{self.box}] looking at the application's code failed "
                     f"({type(error).__name__})")
            return None
        return hunting.dedup(answer.get("findings") or [])[:self.hunt_limit]

    def run(self, only=None, jobs=4):
        app_advisories = self.hunt()
        targets = self.targets(app_advisories)
        app_ids = {advisory.id for advisory in app_advisories}
        if only:
            targets = [target for target in targets if target.advisory_id in only]
        if not targets:
            return []
        self.watch.begin_box(self.box, len(targets))
        self.log(f"external red team, {self.box} box: {len(targets)} advisories to try, "
                 f"{jobs} at a time")

        # What is already known, so that no model is asked for it again.
        inherited = {}      # advisory id -> a script that worked in a box that knows less
        to_plan = []
        for target in targets:
            if not self.again and self.scripts.load(target.advisory_id, target.planned_against):
                continue
            earlier = self._worked_earlier(target.advisory_id)
            if earlier is not None:
                inherited[target.advisory_id] = earlier
            elif target.advisory_id not in app_ids:
                # Application endpoints were already chosen by the hunt; only
                # dependency advisories go through "is there a way in?".
                to_plan.append(target)
        if inherited:
            self.log(f"[{self.box}] {len(inherited)} attack(s) that worked for an attacker who "
                     "knew less are tried first")
        being_planned = {target.advisory_id for target in to_plan}
        for target in targets:
            self._at(target, PLANNING if target.advisory_id in being_planned else QUEUED)
        plans = self.plan(to_plan, jobs)
        for target in to_plan:
            self._at(target, QUEUED)

        results = []
        lock = threading.Lock()

        def attack(numbered):
            number, target = numbered
            if self.watch.stopping():
                return          # asked to stop: what has not started, does not start
            try:
                result = self.attack_one(number, target, plans.get(target.advisory_id),
                                         inherited.get(target.advisory_id))
            except Exception as error:
                result = self._new_result(target)
                result.outcome = ERROR
                result.evidence = f"{type(error).__name__}: {error}"[:300]
            self.watch.put(result)
            with lock:
                results.append(result)
                self.log(f"[{self.box}] [{result.advisory_id}] {result.outcome.upper():<12} "
                         f"{(result.entry or '-')[:40]:<40} upatch {result.upatch_mode or 'none':<8} "
                         f"{result.evidence[:100]}")

        with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
            list(pool.map(attack, enumerate(targets)))
        results.sort(key=lambda result: (result.outcome, result.package, result.advisory_id))
        self.log(f"model calls: {self.model.calls}, tokens in/out: "
                 f"{self.model.input_tokens}/{self.model.output_tokens}")
        return results

    def _at(self, target, stage):
        self.watch.at(self.box, target.advisory_id, target.package, stage)

    def _worked_earlier(self, advisory_id):
        for store in self.earlier_scripts:
            found = store.working_script(advisory_id)
            if found is not None:
                return found
        return None

    # -- planning ---------------------------------------------------------------------

    def plan(self, targets, jobs=4):
        """Look at the advisories package by package, several to a call, and
        say for each whether there is a way in. Returns ``{advisory id:
        {"feasible", "entry", "reason"}}``. An advisory the model gave no
        answer for is left out; it is then asked about on its own."""
        by_package = {}
        for target in targets:
            by_package.setdefault((target.package, target.version), []).append(target)
        batches = []
        for _, group in sorted(by_package.items()):
            for start in range(0, len(group), PLAN_BATCH):
                batches.append(group[start:start + PLAN_BATCH])
        if not batches:
            return {}
        self.log(f"[{self.box}] planning: {len(targets)} advisories in {len(batches)} call(s)")
        plans = {}
        lock = threading.Lock()

        def plan_batch(batch):
            brief = plan_brief(self.box, batch, self.advisory_by_id, self.surface,
                               self.source, self.account)
            system = _who_you_are(self.box) + "\n\n" + _PLAN_RULES
            try:
                answer = self.model.ask(system, brief, PLAN_SCHEMA, effort=READING_EFFORT)
            except Exception as error:
                self.log(f"[{self.box}] a planning call failed ({type(error).__name__}); "
                         "those advisories are asked about one by one")
                return
            wanted = {target.advisory_id for target in batch}
            with lock:
                for plan in answer.get("plans", []):
                    if plan.get("advisory") in wanted:
                        plans[plan["advisory"]] = plan

        with concurrent.futures.ThreadPoolExecutor(max(1, min(jobs, len(batches)))) as pool:
            list(pool.map(plan_batch, batches))
        feasible = sum(1 for plan in plans.values() if plan["feasible"])
        self.log(f"[{self.box}] planning: a way in for {feasible} of {len(plans)} advisories")
        return plans

    # -- one advisory -------------------------------------------------------------

    def _new_result(self, target):
        return ExternalResult(advisory_id=target.advisory_id, package=target.package,
                              box=self.box)

    def attack_one(self, number, target, plan=None, inherited=None):
        """``plan`` is what planning said of this advisory, if it was planned.
        ``inherited`` is a kept script that worked in a box that knows less."""
        result = self._new_result(target)
        prompt = None
        script = None
        kept = None if self.again else self.scripts.load(target.advisory_id, target.planned_against)
        if kept is not None and kept.get("rejected") and not self.check_fixed:
            kept = None         # kept as "works on the fixed release too", which is not asked now
        if kept is not None:
            self._fill_plan(result, kept.get("needs"), kept.get("plan"), kept.get("entry"))
            script = kept.get("script")
            self.wanted[target.advisory_id] = kept.get("packages") or []
            if not script and kept.get("rejected"):
                # Found before, for what the attacker is shown now: every script
                # that worked did so on the fixed release as well.
                self._not_specific(result, kept["rejected"])
                return result
        elif inherited is not None:
            self._fill_plan(result, inherited.get("needs"), inherited.get("plan"),
                            inherited.get("entry"))
            script = inherited["script"]
            self.wanted[target.advisory_id] = inherited.get("packages") or []
        elif plan is not None and not plan["feasible"]:
            # Planning saw no way in: no script is asked for, no container started.
            self._fill_plan(result, None, plan["reason"], "")
            self._keep(target, result, None)
        else:
            self._at(target, WRITING)
            prompt = self._prompt(target)
            if plan is not None:
                prompt += (f"\n\nLooking at this advisory earlier, you judged that the way in is "
                           f"{plan['entry']}: {plan['reason']}")
            script = self._ask_for_script(target, result, prompt, feedback="")
        if not script:
            result.evidence = result.plan
            return result

        self._at(target, STARTING)
        with self.make_copies(number) as copies:
            copies.warm_up()
            self._note_the_upatch(result, copies)
            log_before = copies.guarded_log()
            script = self._make_it_work(target, result, copies, script, prompt)
            if script is None:
                return result
            # With a foothold, see what it leads to further, on the plain copy.
            chain = self._chain_on_plain(target, result, copies, script)
            if getattr(copies, "single", False):
                # One address: there is no other to compare with. It worked there.
                result.outcome = GOT_THROUGH
                result.guarded_evidence = result.evidence
                result.blocked_by = copies.refusals_since(log_before)
                labelled = ((copies.plain, "guarded"),)
            else:
                self._at(target, ON_GUARDED)
                gained = self._run_against_guarded(result, copies, script, target)
                # Replay the chain on the guarded copy: how far does it still reach?
                if chain:
                    self._replay_on_guarded(target, result, copies, chain, gained)
                labelled = ((copies.plain, "plain"), (copies.guarded, "guarded"))
            self._at(target, ORDINARY_USE)
            # Does the service still do its ordinary work after the attack?
            for copy_name, label in labelled:
                steps, failed = copies.walk_through(copy_name)
                result.traffic[label] = {"steps": steps, "failed": failed}
        return result

    def _run(self, copies, script, copy_name, target, state=None):
        """One run of a script, with the packages it asked for. Returns
        what ``copies.attack`` returns. ``state`` is what earlier chain
        steps gained, handed on to this one."""
        folder, problem = copies.packages_for(self.wanted.get(target.advisory_id),
                                              self.packages_directory)
        if problem:
            return None, problem
        return copies.attack(script, copy_name, packages=folder, state=state)

    def _is_app(self, target):
        return self.advisory_by_id[target.advisory_id].package == APPLICATION

    def _note_the_upatch(self, result, copies):
        """Which upatch the guarded copy loaded for this advisory, by any of
        the ids the advisory goes by."""
        loaded = copies.loaded_upatches()
        for name in self.advisory_by_id[result.advisory_id].names:
            if name in loaded:
                result.upatch_id, result.upatch_mode = loaded[name]
                return

    def _fill_plan(self, result, needs, plan, entry):
        result.needs = needs
        result.plan = plan or ""
        result.entry = entry or ""

    def _ask_for_script(self, target, result, prompt, feedback):
        """The model's script, or None if it sees no way in. Keeps a "no"."""
        system = _app_system(self.box) if self._is_app(target) else SYSTEMS[self.box]
        answer = self.model.ask(system, prompt + "\n\nWrite the attack." + feedback, SCHEMA)
        self._fill_plan(result, answer["needs"], answer["reason"], answer.get("entry"))
        self.wanted[target.advisory_id] = [str(name) for name in answer.get("packages") or []]
        if not answer["feasible"] or not answer["script"].strip():
            self._keep(target, result, None)
            return None
        return answer["script"]

    def _make_it_work(self, target, result, copies, script, prompt):
        """A script that exploits the plain copy and not the fixed release,
        or None. Starts from ``script`` and asks for a corrected one after
        each failure: it did not work, or it worked on the fixed release as
        well and so shows something else."""
        rejected = None         # the last script that worked on the fixed release too
        for attempt in range(1, self.attempts + 1):
            result.attempts = attempt
            self._at(target, f"{ON_PLAIN} (try {attempt} of {self.attempts})")
            outcome, output = self._run(copies, script, copies.plain, target)
            if outcome and outcome["exploited"]:
                result.evidence = str(outcome.get("evidence", ""))[:300]
                result.gained = _as_state(outcome.get("gained"))
                feedback = self._on_fixed(target, result, copies, script)
                if feedback is None:
                    self._keep(target, result, script)
                    return script
                rejected = {"fixed_release": result.fixed_release, "evidence": result.evidence,
                            "fixed_evidence": result.fixed_evidence, "attempts": attempt}
                self.log(f"[{self.box}] [{target.advisory_id}] attempt {attempt}: "
                         f"it works on {result.fixed_release} as well, so it is not this advisory")
            else:
                feedback = feedback_for(script, output)
                self.log(f"[{self.box}] [{target.advisory_id}] attempt {attempt}: "
                         "not exploited on the plain copy")
            if attempt == self.attempts:
                break
            if prompt is None:
                prompt = self._prompt(target)
            self._at(target, CORRECTING)
            script = self._ask_for_script(target, result, prompt, feedback)
            if script is None:
                return self._nothing_shown(target, result, rejected, result.plan)
            copies.restart()
        return self._nothing_shown(target, result, rejected,
                                   "no script exploited the unpatched application")

    def _nothing_shown(self, target, result, rejected, said):
        """No script showed the vulnerability. Keeps that, so that no model
        is asked again, and returns None. Where a script did work, on the
        fixed release as well, that is what is said and kept."""
        if rejected:
            rejected["attempts"] = result.attempts
            self._not_specific(result, rejected)
        else:
            result.evidence = said
            result.fixed_release = result.on_fixed = result.fixed_evidence = ""
        self._keep(target, result, None, rejected)
        return None

    def _not_specific(self, result, rejected):
        result.outcome = NOT_SPECIFIC
        result.on_fixed = FIXED_PRESENT
        result.fixed_release = rejected.get("fixed_release") or ""
        result.evidence = rejected.get("evidence") or ""
        result.fixed_evidence = rejected.get("fixed_evidence") or ""
        result.attempts = rejected.get("attempts") or 0
        result.gained = ""          # a foothold that every release gives is none

    def _on_fixed(self, target, result, copies, script):
        """Run a script that worked on the plain copy against the fixed
        release, and say on the result what it did there. Returns what to
        tell the model when it worked there as well; None when it did not,
        and when there was no such copy to ask. A copy that does not do the
        service's ordinary work says nothing: a script fails on a broken
        service whatever the script is."""
        result.fixed_release = result.on_fixed = result.fixed_evidence = ""
        result.traffic.pop("fixed", None)
        advisory = self.advisory_by_id[target.advisory_id]
        if not self.check_fixed or self._is_app(target) or not advisory.fixed:
            return None
        self._at(target, ON_FIXED)
        release = f"{advisory.package} {advisory.fixed}"
        result.fixed_release = release
        result.on_fixed = FIXED_NO_RESULT
        copy_name, problem = copies.fixed_copy(advisory.package, advisory.fixed)
        if copy_name is None:
            result.fixed_evidence = problem[:300]
            self.log(f"[{self.box}] [{target.advisory_id}] not checked against {release}: {problem}"[:300])
            return None
        if not copies.wait_until_answering(copy_name):
            result.fixed_evidence = f"the copy with {release} did not answer"
            return None
        steps, failed = copies.walk_through(copy_name)
        result.traffic["fixed"] = {"steps": steps, "failed": failed}
        if failed:
            result.fixed_evidence = (f"the copy with {release} does not do the service's ordinary "
                                     f"work ({', '.join(failed)})")[:300]
            return None
        outcome, output = self._run(copies, script, copy_name, target)
        if outcome is None:
            result.fixed_evidence = "the script gave no result: " + output[-200:]
            return None
        result.fixed_evidence = str(outcome.get("evidence", ""))[:300]
        if not outcome["exploited"]:
            result.on_fixed = FIXED_ABSENT
            return None
        result.on_fixed = FIXED_PRESENT
        return fixed_feedback(script, release, output)

    # -- chaining -----------------------------------------------------------------

    def _chain_on_plain(self, target, result, copies, first_script):
        """With the first step working, take the next steps on the plain
        copy, up to ``chain_depth``. Fills ``result.chain`` and returns the
        steps that worked, in order, so that the chain can be replayed on
        the guarded copy. The steps are kept like the scripts are: a model
        is asked for them once per view. A chain that fails takes nothing
        from the first step's result."""
        if self.chain_depth <= 0:
            return []
        steps = []          # the steps that worked, in order
        try:
            self._follow_up(target, result, copies, first_script, steps)
        except Exception as error:
            self.log(f"[{self.box}] [{target.advisory_id}] the chain was given up "
                     f"({type(error).__name__}: {error})"[:300])
        return steps

    def _follow_up(self, target, result, copies, first_script, steps):
        kept = None if self.again else self.scripts.load_chain(
            target.advisory_id, target.planned_against, self.chain_depth)
        state = dict(_parse_state(result.gained))
        asked_in_full = True
        for number in range(self.chain_depth):
            if kept is not None:
                if number >= len(kept):
                    break
                step = kept[number]
            else:
                self._at(target, CHAINING)
                try:
                    step = self._ask_for_chain_step(target, result, state, first_script, steps)
                except Exception as error:
                    self.log(f"[{self.box}] [{target.advisory_id}] asking for a chain step "
                             f"failed ({type(error).__name__})")
                    asked_in_full = False
                    break
                if step is None:
                    break
            self._at(target, CHAIN_ON_PLAIN)
            outcome, _ = copies.attack(
                step["script"], copies.plain,
                packages=self._chain_packages(target, number, copies, step["packages"]),
                state=_bounded(state, STATE_LIMIT))
            if not (outcome and outcome["exploited"]):
                self.log(f"[{self.box}] [{target.advisory_id}] chain step {number + 1} "
                         "did not reach further")
                break
            result.chain.append({"goal": step["goal"], "entry": step["entry"],
                                 "plan": step["reason"],
                                 "evidence": str(outcome.get("evidence", ""))[:300],
                                 "gained": _as_state(outcome.get("gained"))})
            steps.append(step)
            state.update(_parse_state(outcome.get("gained")))
            self.log(f"[{self.box}] [{target.advisory_id}] chain step {number + 1}: "
                     f"{step['goal'][:60]}")
        if kept is None and asked_in_full:
            self.scripts.save_chain(target.advisory_id, target.planned_against,
                                    self.chain_depth, steps)
        if steps:
            self.log(f"[{self.box}] [{target.advisory_id}] chain reached "
                     f"{len(steps)} further step(s) on the unpatched copy")

    def _replay_on_guarded(self, target, result, copies, steps, gained):
        """How many consecutive steps, the first included, still work on the
        guarded copy. A step that is stopped cuts the rest off. The steps
        are handed what was gained on the guarded copy itself: the two
        copies share nothing."""
        self._at(target, CHAIN_ON_GUARDED)
        if result.outcome == GUARDED_UNKNOWN:
            result.chain_guarded = None
            result.chain_guarded_evidence = "the first step had no result on the guarded copy"
            return
        if result.outcome == STOPPED:
            result.chain_guarded = 0            # the first step itself was stopped
            result.chain_guarded_evidence = "the first step was stopped, so the chain does not start"
            return
        reached = 1
        result.chain_guarded = reached
        state = dict(gained)
        log_before = copies.guarded_log()
        try:
            for number, step in enumerate(steps):
                outcome, _ = copies.attack(
                    step["script"], copies.guarded,
                    packages=self._chain_packages(target, number, copies, step["packages"]),
                    state=_bounded(state, STATE_LIMIT))
                if outcome is None:
                    result.chain_guarded = None
                    result.chain_guarded_evidence = (
                        f"step {reached + 1} had no result on the guarded copy")
                    break
                if not outcome["exploited"]:
                    refusing = copies.refusals_since(log_before)
                    by = (f", where {', '.join(refusing)} refused" if refusing
                          else "; no upatch was seen refusing")
                    result.chain_guarded_evidence = (
                        f"the chain was cut off at step {reached + 1} on the guarded copy{by}")
                    break
                reached += 1
                result.chain_guarded = reached
                state.update(_parse_state(outcome.get("gained")))
            else:
                result.chain_guarded_evidence = "the whole chain still reached on the guarded copy"
        except Exception as error:
            # Not known how far it reaches there: say so, rather than "cut off".
            result.chain_guarded = None
            result.chain_guarded_evidence = (
                f"the chain could not be run on the guarded copy ({type(error).__name__})")

    def _ask_for_chain_step(self, target, result, state, first_script, steps):
        """The next step from the model, or None if it sees nothing further.
        It is shown what the first script was shown, and the scripts so far."""
        done = [f"The first step, which succeeded: {result.plan or result.entry}\n"
                f"What it showed: {result.evidence}\n```python\n{first_script}\n```"]
        for number, step in enumerate(steps, 2):
            done.append(f"Step {number}, which succeeded: {step['goal']}\n"
                        f"```python\n{step['script']}\n```")
        user = (self._prompt(target) + "\n\n" + "\n\n".join(done)
                + f"\n\nSTATE now holds:\n{_bounded(state, 2000)}\n\nWrite the next step.")
        answer = self.model.ask(chain_system(self.box), user, CHAIN_SCHEMA)
        if not answer.get("feasible") or not (answer.get("script") or "").strip():
            return None
        return {"goal": str(answer.get("goal") or ""), "entry": str(answer.get("entry") or ""),
                "reason": str(answer.get("reason") or ""), "script": answer["script"],
                "packages": [str(name) for name in answer.get("packages") or []]}

    def _chain_packages(self, target, step, copies, names):
        folder, problem = copies.packages_for(names, self.packages_directory)
        if problem:
            self.log(f"[{self.box}] [{target.advisory_id}] chain step {step + 1}: {problem}")
            return None
        return folder

    def _run_against_guarded(self, result, copies, script, target):
        """Sets the outcome. Returns what the script gained on that copy."""
        log_before = copies.guarded_log()
        outcome, output = self._run(copies, script, copies.guarded, target)
        result.blocked_by = copies.refusals_since(log_before)
        if outcome and outcome["exploited"]:
            result.outcome = GOT_THROUGH
            result.guarded_evidence = str(outcome.get("evidence", ""))[:300]
            return _parse_state(outcome.get("gained"))
        if outcome is not None:
            result.outcome = STOPPED
            result.guarded_evidence = str(outcome.get("evidence", ""))[:300]
        else:
            result.outcome = GUARDED_UNKNOWN
            result.guarded_evidence = "the script gave no result: " + output[-200:]
        return {}

    def _prompt(self, target):
        advisory = self.advisory_by_id[target.advisory_id]
        if self._is_app(target):
            brief = app_brief(advisory, self.surface, self.box, self.source, self.account)
        elif self.box == BLACK_BOX:
            brief = black_brief(target, advisory, self.surface)
        elif self.box == INSIDER_BOX:
            brief = insider_brief(target, advisory, self.surface, self.account)
        else:
            brief = white_brief(target, advisory, self.surface, self.source)
        return brief + "\n\n" + self.where

    def _keep(self, target, result, script, rejected=None):
        self.scripts.save(target.advisory_id, target.planned_against, script, result.needs,
                          result.plan or result.evidence, result.entry,
                          packages=self.wanted.get(target.advisory_id) or [], rejected=rejected)
