"""Source triage: does the application ever reach the vulnerable function?

The ordinary triage knows only which modules a process imported. A process
that also sent its own source (``DEPEND_SHIRUDO_SEND_SOURCE`` on the target) can
be asked a sharper question, by one model call: is there a path from
something an attacker controls, through this application's code, into the
function a upatch would guard? If the answer is a sure no for every process
that imports the function's module, no case is built and no upatch forged:
that is where most of a pass's tokens would have gone.

A process that did not send its source is not guessed at: the ordinary rule
applies to it, and the advisory is built.
"""

import json
import os

from depend_shirudo_op.infrastructure.models.base import reading, system_prompt


MAX_SHOWN = 160_000   # characters of application source shown to the model

# The three verdicts.
REACHABLE = "reachable"
UNREACHABLE = "unreachable"
UNSURE = "unsure"

SYSTEM = """\
You are deciding whether a running Python application can be attacked \
through one vulnerable function of one of its dependencies. You are given \
the advisory, the function a guard would be placed on, and the \
application's own source code. The dependency's source is not shown; use \
what you know of the library to judge which of its public calls lead into \
that function.

Answer with one verdict.
- "reachable": some code path in this application calls the function, \
directly or through the library's public API or through a framework the \
application uses, with data an attacker can influence. An attacker here is \
anyone who can send the application input: requests, uploaded files, \
messages or documents it processes, and also the responses of remote \
servers when the attacker can choose or impersonate the server. Give the \
route.
- "unreachable": you are sure there is no such path. The application never \
calls anything that leads into the function; or it does, but every argument \
that matters is fixed by the application's own code or configuration and no \
outside input reaches it; or the vulnerable behaviour needs an option the \
application never enables.
- "unsure": you cannot tell from what you were shown, for example because \
the source is incomplete, the call goes through code you cannot see, or the \
library's internals are not clear to you.

Be strict about "unreachable": a guard that is not built leaves the \
function unprotected, so say it only when the source shows it. When you \
hesitate, say "unsure"; a guard is then built as if no source had been \
sent.

For "reachable", the route is one line per step, from the entry point an \
attacker uses (for a web application the method and path) to the function, \
naming the application's file and function at each step. Say which part of \
the input the attacker controls."""

SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["reachable", "unreachable", "unsure"]},
        "reason": {"type": "string", "description": "Two or three sentences."},
        "entry": {"type": "string",
                  "description": "For reachable: the entry point, e.g. 'POST /products/{sku}/image'. "
                                 "Otherwise empty."},
        "route": {"type": "string", "description": "For reachable: the path, one step per line. "
                                                   "Otherwise empty."},
    },
    "required": ["verdict", "reason", "entry", "route"],
    "additionalProperties": False,
}


def _json_files(paths):
    """The JSON files named by ``paths``: a file, or every one in a directory."""
    files = []
    for path in paths or []:
        if os.path.isdir(path):
            names = sorted(name for name in os.listdir(path) if name.endswith(".json"))
            files += [os.path.join(path, name) for name in names]
        else:
            files.append(path)
    return files


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as file:
            return json.load(file)
    except (OSError, ValueError):
        return None


def applications(inventory_paths, sources_directory):
    """One entry per reporting process:

        service   its name
        modules   the modules it imported, or None if its report does not say
        source    its own source, if it sent one the operator still holds
    """
    found = []
    for path in _json_files(inventory_paths):
        report = _read_json(path)
        if report is None:
            continue
        packages = report.get("packages", [])
        modules = set()
        modules_known = True
        for package in packages:
            if "modules" not in package:
                modules_known = False
            modules.update(package.get("modules") or [])
        source = None
        digest = report.get("source_sha256")
        if digest and sources_directory:
            source = _read_json(os.path.join(sources_directory, digest + ".json"))
        name = report.get("service") or os.path.basename(path)[:-len(".json")]
        found.append({"service": name, "modules": modules if modules_known else None,
                      "source": source})
    return found


def facing(applications, module, through=None):
    """The applications that import ``module``, or, for a module that loads
    later, the module ``through`` which it is imported. Returns ``(sources,
    someone_sent_none)``: the distinct sources to ask about, as
    ``{digest: (service, source)}``, and whether any of those applications
    sent no source."""
    sources = {}
    someone_sent_none = False
    for application in applications:
        imported = application["modules"]
        imports_it = imported is None or module in imported or (through and through in imported)
        if not imports_it:
            continue
        if application["source"] is None:
            someone_sent_none = True
        else:
            digest = application["source"]["sha256"]
            sources.setdefault(digest, (application["service"], application["source"]))
    return sources, someone_sent_none


def _loaded_before(record):
    """For a target whose module loads later: the loaded module that
    imports it, directly or through others."""
    later = record.get("loads_later")
    if not later or not later["path"]:
        return None
    first = later["path"][0]
    if "." not in first and not first.isidentifier():      # "the application" names it itself
        return later["path"][-1].partition(".")[0]
    return first


def _show(source):
    """The source as text for the model, and whether some of it is missing."""
    shown = []
    total = 0
    for name in sorted(source["files"]):
        text = source["files"][name]
        if total + len(text) > MAX_SHOWN:
            shown.append(f"(the remaining files are not shown: {MAX_SHOWN} characters reached)")
            return "\n\n".join(shown), True
        total += len(text)
        shown.append(f"### {name}\n```python\n{text}\n```")
    return "\n\n".join(shown), bool(source.get("truncated"))


BATCH = 8               # advisories of one package asked about in one call
MAX_DETAILS = 3000      # characters of one advisory's text in a batch

MANY_SCHEMA = {
    "type": "object",
    "properties": {"verdicts": {"type": "array", "items": {
        "type": "object",
        "properties": dict(SCHEMA["properties"], advisory={
            "type": "string", "description": "The advisory id this verdict is for."}),
        "required": ["advisory"] + SCHEMA["required"],
        "additionalProperties": False}}},
    "required": ["verdicts"],
    "additionalProperties": False,
}


def ask_about(model, items, service, source):
    """Verdicts for several advisories of ONE package, in one call: the
    application's source is the long part of the prompt, and this way it is
    sent once. ``items`` are ``(finding, record)`` pairs. Returns
    ``{advisory id: verdict}``; an advisory the model left out is "unsure".
    """
    listing, incomplete = _show(source)
    note = ", incomplete: some files were too large to send" if incomplete else ""
    first = items[0][0]
    parts = [f"Package: {first['package']} {first['version']} (installed, vulnerable)",
             f"There are {len(items)} advisories for it below. Give one verdict for each, "
             "under its advisory id. Judge each on its own."]
    for finding, record in items:
        advisory = finding["advisory"]
        details = (advisory.get("details") or "")[:MAX_DETAILS]
        parts.append(
            f"## Advisory {advisory['id']} {' '.join(advisory.get('aliases', []))}\n"
            f"{advisory.get('summary', '')}\n\n{details}\n\n"
            f"Function a guard would be placed on: `{record['triage']['target']}`\n"
            f"Why that function: {record['triage'].get('reason', '')}" + _not_yet(record))
    parts.append(f"The application's source (service `{service}`){note}:\n\n{listing}")
    with reading(model):       # it reads and judges; it writes nothing
        answer = model._call(system_prompt(model, "reach", SYSTEM), "\n\n".join(parts),
                             MANY_SCHEMA)

    answered = {}
    for verdict in answer.get("verdicts", []):
        answered[verdict.get("advisory")] = verdict
    verdicts = {}
    for finding, _ in items:
        advisory_id = finding["advisory"]["id"]
        verdict = dict(answered.get(advisory_id) or {
            "verdict": UNSURE, "reason": "the model gave no verdict for it", "entry": "",
            "route": ""})
        verdict.pop("advisory", None)
        if incomplete and verdict["verdict"] == UNREACHABLE:
            # A sure no cannot be given about source that was not all shown.
            verdict["verdict"] = UNSURE
            verdict["reason"] = "the source was incomplete. " + verdict["reason"]
        verdict["service"] = service
        verdict["source_sha256"] = source["sha256"]
        verdicts[advisory_id] = verdict
    return verdicts


def _not_yet(record):
    later = record.get("loads_later")
    if not later:
        return ""
    return ("\nIts module is not imported in the running process yet. It is imported when this "
            f"chain runs: {' > '.join(later['path'])} ({later['why']}). Judge whether a request "
            "from outside can make that happen and then reach the function.")


def ask(model, finding, record, service, source):
    """One verdict for one advisory."""
    return ask_about(model, [(finding, record)], service, source)[finding["advisory"]["id"]]


def cache_key(key, target, digest, model):
    """Where a verdict is kept. One made with other prompts is another verdict."""
    version = getattr(getattr(model, "prompts", None), "VERSION", "v1")
    return f"{key}|{target}|{digest}" + ("" if version == "v1" else f"|{version}")


def verdicts_for(items, applications, kept, model, lock, at_once, may_call=None):
    """Source triage for many findings at once.

    ``items`` are ``(key, finding, record)``; ``kept`` is the cache of
    earlier verdicts, filled in as new ones arrive. Findings of one package
    are asked about together, ``BATCH`` at a time, so that the application's
    source is sent once per batch and not once per advisory.

    Returns ``{key: verdicts}``. The value is None where the ordinary rule
    applies instead: an application imports the module and sent no source.
    ``may_call`` returns an error to raise instead of calling the model.
    """
    from concurrent.futures import ThreadPoolExecutor

    result = {}
    to_ask = {}      # (package, version, digest) -> [(key, finding, record)]
    sources_of = {}  # digest -> (service, source)
    facing_of = {}   # key -> the digests to look up
    for key, finding, record in items:
        target = record["triage"]["target"]
        sources, someone_sent_none = facing(applications, target.partition(":")[0],
                                            _loaded_before(record))
        if someone_sent_none or not sources:
            result[key] = None
            continue
        facing_of[key] = [(digest, cache_key(key, target, digest, model)) for digest in sources]
        for digest, pair in sources.items():
            sources_of[digest] = pair
            if cache_key(key, target, digest, model) not in kept:
                group = (finding["package"], finding["version"], digest)
                to_ask.setdefault(group, []).append((key, finding, record))

    batches = []
    for (_, _, digest), waiting in sorted(to_ask.items()):
        for start in range(0, len(waiting), BATCH):
            batches.append((digest, waiting[start:start + BATCH]))

    not_asked = {}   # cache key -> a verdict that is not kept, because nothing was learned

    def ask_one_batch(batch):
        digest, waiting = batch
        service, source = sources_of[digest]
        try:
            if may_call is not None and may_call():
                raise may_call()
            answers = ask_about(model, [(finding, record) for _, finding, record in waiting],
                                service, source)
        except Exception as error:
            for key, _, record in waiting:
                not_asked[cache_key(key, record["triage"]["target"], digest, model)] = {
                    "verdict": UNSURE, "reason": f"not assessed: {error}"[:300], "entry": "",
                    "route": "", "service": service, "source_sha256": digest}
            return
        with lock:
            for key, finding, record in waiting:
                place = cache_key(key, record["triage"]["target"], digest, model)
                kept[place] = answers[finding["advisory"]["id"]]

    if batches:
        with ThreadPoolExecutor(max(1, min(at_once, len(batches)))) as pool:
            list(pool.map(ask_one_batch, batches))

    for key, lookups in facing_of.items():
        result[key] = [kept.get(place) or not_asked[place] for _, place in lookups]
    return result


def worth_building(verdicts):
    """Build unless every application said it does not reach the function."""
    return any(verdict["verdict"] != UNREACHABLE for verdict in verdicts)


def in_words(verdicts):
    """The verdict that decided for building, as one line for the log."""
    for verdict in verdicts:
        if verdict["verdict"] != UNREACHABLE:
            via = f" via {verdict['entry']}" if verdict.get("entry") else ""
            return f"source triage: {verdict['verdict']}{via}: {verdict['reason'][:200]}"
    return "source triage: unreachable"
