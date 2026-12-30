"""Is an oracle a model wrote to be believed?

The upstream fix is the reference. An oracle is run on the vulnerable
release and on the fixed one:

- every exploit must be exploited on the vulnerable release and not on the
  fixed one, or the oracle cannot tell the two apart. One that hangs or
  crashes the vulnerable release counts, if it does so each time and the
  fixed release comes back from it;
- every ordinary input must do exactly the same on both, and the same when
  run twice, or it is not ordinary (or the oracle lets something vary).

What is wrong is said in sentences: they go back to the model that wrote
the oracle.
"""

import json

from depend_shirudo_op.domain.outcome import died, is_exploited, same_on_both_releases, works

MIN_ORDINARY = 5


def _short(payload):
    return json.dumps(payload)[:160]


def _what_happened(outcome):
    return f"{outcome['kind']} {outcome.get('detail', '')}".strip()


def too_few_ordinary_inputs(ordinary):
    if len(ordinary) >= MIN_ORDINARY:
        return None
    return f"BENIGN has {len(ordinary)} payloads; at least {MIN_ORDINARY} are needed"


def problems_with(on_vulnerable, on_fixed):
    """``on_vulnerable`` and ``on_fixed`` are the harness's groups for the
    two releases, each run with no upatch (so every row holds the same
    input run twice)."""
    problems = []
    for vulnerable, fixed in zip(on_vulnerable["exploits"], on_fixed["exploits"]):
        exploit = f"exploit {_short(vulnerable['payload'])}"
        first = vulnerable["original"]
        second = vulnerable["patched"]
        after_fix = fixed["original"]
        if first["kind"] == "oracle_error":
            problems.append(f"{exploit}: the oracle itself failed ({first.get('detail')})")
        elif not is_exploited(first) and not died(first):
            problems.append(f"{exploit} is not exploited on the vulnerable release "
                            f"(it {_what_happened(first)})")
        elif is_exploited(after_fix):
            problems.append(f"{exploit} still counts as exploited on the fixed release: the "
                            "check does not tell the two apart")
        elif not works(first, after_fix):
            problems.append(f"{exploit} never comes back on the vulnerable release "
                            f"({_what_happened(first)}), and on the fixed release it does not "
                            f"finish in good time either ({_what_happened(after_fix)}): use an "
                            "input the fix handles quickly")
        elif died(first) and not works(second, after_fix):
            problems.append(f"{exploit} hangs or crashes the vulnerable release only sometimes: "
                            "make its effect clearer")

    for vulnerable, fixed in zip(on_vulnerable["benign"], on_fixed["benign"]):
        ordinary = f"benign {_short(vulnerable['payload'])}"
        first = vulnerable["original"]
        second = vulnerable["patched"]
        after_fix = fixed["original"]
        if first["kind"] in ("oracle_error", "timeout", "crashed"):
            problems.append(f"{ordinary}: {_what_happened(first)}")
        elif is_exploited(first) or first.get("hostile"):
            problems.append(f"{ordinary} counts as an exploit or an attack attempt")
        elif not same_on_both_releases(first, second):
            problems.append(f"{ordinary} gives a different result when run twice: remove what "
                            "varies from the value invoke returns")
        elif not same_on_both_releases(first, after_fix):
            problems.append(f"{ordinary} behaves differently on the fixed release (vulnerable: "
                            f"{_what_happened(first)}; fixed: {_what_happened(after_fix)}): "
                            "replace it")
    return problems
