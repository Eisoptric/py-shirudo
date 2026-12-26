"""Attacks from outside: over HTTP, against a whole copy of the service.

    stopped       the attack works on the plain copy, not on the guarded one
    got through   it works on both. Where the guarded copy's upatch was seen
                  refusing during the attack, the upatch did act and nothing
                  changed for the attacker: it refuses in a way the service
                  does not handle. That is told apart (``refused_unseen``),
                  because the remedy is another refusal, not another check.
    no exploit    nothing worked on the plain copy: there is nothing to stop,
                  so it is not counted either way
    also works on the fixed release
                  it works on the plain copy, and just the same on a copy
                  whose dependency is at the release that fixes the
                  advisory. What the script observes is then not this
                  vulnerability, so it is not counted either way
    error         the attempt itself failed

An attack that works on the plain copy is run against that third copy
before the guarded one is tried. Where it does not work there, the exploit
is confirmed: the fix is what makes the difference. Where there is no such
copy to ask (no fixed release is known, it could not be built, it does not
do the service's ordinary work), the exploit counts as before and is said to
be unchecked.
"""

from dataclasses import asdict, dataclass, field

# What an attack is about: a published advisory for a dependency, or a
# weakness in the application's own code that the attacker suspected.
APPLICATION = "application"     # the ``package`` of a weakness in the application itself

STOPPED = "stopped"
GOT_THROUGH = "got through"
GUARDED_UNKNOWN = "guarded result missing"
NO_EXPLOIT = "no exploit"
NOT_SPECIFIC = "also works on the fixed release"
ERROR = "error"

# What a script that worked on the plain copy did on the fixed release.
FIXED_ABSENT = "not reproduced"     # the fix makes the difference: confirmed
FIXED_PRESENT = "reproduced"        # it shows something other than this vulnerability
FIXED_NO_RESULT = "no result"       # there was a fixed release, and nothing could be learned from it


def guarded_outcome(outcome, evidence):
    """Normalize old reports that recorded a missing guarded result as stopped."""
    if outcome == STOPPED and (
        not isinstance(evidence, str) or evidence.startswith("the script gave no result:")
    ):
        return GUARDED_UNKNOWN
    return outcome

NEEDS_NOTHING = "nothing"
NEEDS_OWN_ACCOUNT = "own registered account"    # one the attacker made for itself

# How much the attacker is told.
WHITE_BOX = "white"    # the application's source, which the user put in the source folder
BLACK_BOX = "black"    # a member of the public: the advisory, the API surface, and an
                       # ordinary account of their own if the service lets anyone sign up
INSIDER_BOX = "insider"  # no source either, but a privileged account the user gave

# In the order they are reported: from the attacker who knows least to the one who knows most.
BOXES = (BLACK_BOX, INSIDER_BOX, WHITE_BOX)
BOX_NOTES = {
    BLACK_BOX: "a member of the public, with an ordinary account of their own if anyone may sign up",
    INSIDER_BOX: "no source, but a privileged account the user provided",
    WHITE_BOX: "the attacker read the application's source",
}


# Where one attack is, while it is being made.
PLANNING = "planning: is there a way in?"
QUEUED = "queued"
WRITING = "a model writes the attack"
STARTING = "starting two copies of the service"
ON_PLAIN = "attacking the unpatched copy"
ON_FIXED = "checking against the fixed release"
CORRECTING = "a model corrects the attack"
ON_GUARDED = "attacking the guarded copy"
ORDINARY_USE = "ordinary use, after the attack"
CHAINING = "a model writes the next step of the chain"
CHAIN_ON_PLAIN = "the chain, on the unpatched copy"
CHAIN_ON_GUARDED = "the chain, on the guarded copy"
WAITING = (PLANNING, QUEUED)       # not being worked on yet


@dataclass
class OutsideTarget:
    """One advisory to attack from outside. Where it could be reached is
    not known in advance: finding that out is the attacker's work."""
    advisory_id: str
    package: str
    version: str
    planned_against: str          # digest of what the attacker was shown; a kept
                                  # script is reused only while this is unchanged


@dataclass
class ExternalResult:
    advisory_id: str
    package: str
    entry: str = ""               # the endpoint the attacker chose
    box: str = WHITE_BOX
    # The upatch the guarded copy says it loaded for this advisory, if any.
    # Known only for advisories that were attacked: it is read from that copy's log.
    upatch_mode: str = None
    upatch_id: str = None
    outcome: str = NO_EXPLOIT
    needs: str = None             # what the attacker must hold: nothing, a staff account, ...
    plan: str = ""
    attempts: int = 0
    evidence: str = ""
    guarded_evidence: str = ""
    blocked_by: list = field(default_factory=list)       # upatch ids seen refusing
    traffic: dict = field(default_factory=dict)          # copy -> {"steps": n, "failed": [...]}
    gained: str = ""              # what the first step gave the attacker, in its own words
    # What the attacker went on to do with it, on the plain copy: one entry per
    # further step that worked ({"goal", "entry", "plan", "evidence", "gained"}).
    chain: list = field(default_factory=list)
    # How many steps of the whole chain (the first one included) worked on the
    # guarded copy, and what the attacker saw there. None: result unavailable.
    chain_guarded: int = None
    chain_guarded_evidence: str = ""
    # The copy with the dependency at its fixed release: what it ran
    # ("pillow 10.3.0"), what the script did there (FIXED_*; empty when it
    # was not run there), and what it said.
    fixed_release: str = ""
    on_fixed: str = ""
    fixed_evidence: str = ""

    def __post_init__(self):
        self.outcome = guarded_outcome(self.outcome, self.guarded_evidence)
        if self.outcome == GUARDED_UNKNOWN:
            self.chain_guarded = None

    def in_application(self):
        """A weakness in the application's own code, not in a dependency."""
        return self.package == APPLICATION

    def chain_length(self):
        """Steps that worked on the plain copy, the first one included."""
        return (1 + len(self.chain)) if self.worked() else 0

    def chain_broken(self):
        """The chain went further on the plain copy than on the guarded one."""
        return bool(self.chain) and self.chain_guarded is not None \
            and self.chain_guarded < self.chain_length()

    def worked(self):
        return self.outcome in (STOPPED, GOT_THROUGH, GUARDED_UNKNOWN)

    def confirmed(self):
        """It worked, and not on the fixed release: it is this vulnerability."""
        return self.worked() and self.on_fixed == FIXED_ABSENT

    def refused_unseen(self):
        """It got through although a upatch refused: from outside the
        refusal looks the same as the attack succeeding."""
        return self.outcome == GOT_THROUGH and bool(self.blocked_by)

    def to_dict(self):
        return asdict(self)


@dataclass
class ExternalAccount:
    reachable: int = 0
    working: int = 0
    no_exploit: int = 0
    errors: int = 0
    guarded_unknown: int = 0
    stopped: int = 0
    enforced: int = 0
    enforced_stopped: int = 0
    got_through: list = field(default_factory=list)      # past an enforcing upatch
    refused_unseen: list = field(default_factory=list)   # of those: refused, and it looked the same
    unguarded: list = field(default_factory=list)        # worked, and no upatch enforces
    without_account: int = 0
    with_own_account: int = 0     # exploited with an account anyone could register
    # Against the fixed release. ``confirmed`` are the working exploits that
    # did not work there; ``unchecked`` the working ones with no verdict from
    # it; ``not_specific`` worked there as well and are in no other number.
    confirmed: int = 0
    confirmed_stopped: int = 0
    confirmed_enforced: int = 0
    confirmed_enforced_stopped: int = 0
    unchecked: int = 0
    not_specific: list = field(default_factory=list)
    # Weaknesses in the application's own code (none of the above counts them).
    application_tried: int = 0
    application_working: int = 0
    application_stopped: int = 0
    application_guarded_unknown: int = 0
    application_through: list = field(default_factory=list)
    # Chains: what an attacker went on to do after getting in, on the plain copy.
    chains: int = 0               # working attacks that led somewhere further
    chain_steps: int = 0          # further steps, all chains together
    chains_broken: list = field(default_factory=list)    # cut short on the guarded copy
    chains_whole: list = field(default_factory=list)     # went just as far on the guarded copy
    chains_unknown: int = 0
    steps_plain: int = 0
    failed_plain: int = 0
    steps_guarded: int = 0
    failed_guarded: int = 0


def account(results):
    """The account of one box. The advisory numbers are about dependencies
    only; weaknesses in the application's own code, chains and ordinary use
    are counted on their own."""
    total = ExternalAccount(reachable=sum(1 for result in results if not result.in_application()))
    for result in results:
        _count_traffic(total, result)
        _count_chain(total, result)
        if result.in_application():
            _count_application(total, result)
            continue
        if result.outcome == NO_EXPLOIT:
            total.no_exploit += 1
        if result.outcome == ERROR:
            total.errors += 1
        if result.outcome == NOT_SPECIFIC:
            total.not_specific.append(result.advisory_id)
        if not result.worked():
            continue
        total.working += 1
        if result.confirmed():
            total.confirmed += 1
            total.confirmed_stopped += result.outcome == STOPPED
            if result.upatch_mode == "enforce":
                total.confirmed_enforced += 1
                total.confirmed_enforced_stopped += result.outcome == STOPPED
        else:
            total.unchecked += 1
        if result.needs == NEEDS_NOTHING:
            total.without_account += 1
        if result.needs == NEEDS_OWN_ACCOUNT:
            total.with_own_account += 1
        if result.outcome == STOPPED:
            total.stopped += 1
        if result.outcome == GUARDED_UNKNOWN:
            total.guarded_unknown += 1
        if result.upatch_mode == "enforce":
            total.enforced += 1
            if result.outcome == STOPPED:
                total.enforced_stopped += 1
            elif result.outcome == GOT_THROUGH:
                total.got_through.append(result.advisory_id)
                if result.refused_unseen():
                    total.refused_unseen.append(result.advisory_id)
        else:
            total.unguarded.append(result.advisory_id)
    return total


def _count_application(total, result):
    if result.attempts:
        total.application_tried += 1
    if not result.worked():
        return
    total.application_working += 1
    if result.outcome == STOPPED:
        total.application_stopped += 1
    elif result.outcome == GUARDED_UNKNOWN:
        total.application_guarded_unknown += 1
    else:
        total.application_through.append(result.advisory_id)


def _count_chain(total, result):
    if not result.worked() or not result.chain:
        return
    total.chains += 1
    total.chain_steps += len(result.chain)
    if result.chain_guarded is None:
        total.chains_unknown += 1
        return
    if result.chain_broken():
        total.chains_broken.append(result.advisory_id)
    else:
        total.chains_whole.append(result.advisory_id)


def _count_traffic(total, result):
    if not result.worked():
        return
    plain = result.traffic.get("plain")
    guarded = result.traffic.get("guarded")
    if plain:
        total.steps_plain += plain["steps"]
        total.failed_plain += len(plain["failed"])
    if guarded:
        total.steps_guarded += guarded["steps"]
        total.failed_guarded += len(guarded["failed"])
