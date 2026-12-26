"""What the dashboard shows.

    state()      the whole picture, as one document; each part of it is made
                 by one method below
    replica()    one reporting process and its dependency chain
    case()       one case: the oracle, the fix, the candidate, the rounds

Nothing here changes anything: it reads the operator's directories and what
the targets reported.
"""

import collections
import hashlib
import json
import os
import re
import time

import pyshirudo_spec
from pyshirudo_spec import tree as tree_mod, versions

from pyshirudo_op.application import notices, promote
from pyshirudo_op.domain import coverage
from pyshirudo_op.infrastructure import reports
from pyshirudo_op.interface.service.util import ID, load_json, read

ONLINE_WITHIN = 60   # seconds since a target's last report
HOST_PID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")

# Outcomes that are still open, and outcomes that ended without a upatch.
STILL_OPEN = ("queued", "to_build", "new", "error", "target_not_loaded", "not_reachable")
NO_UPATCH = ("upgrade_only", "no_fix_released", "target_insufficient", "not_accepted",
             "build_failed", "not_covered")
SHOWN_OF_AN_ADVISORY = ("id", "aliases", "summary", "outcome", "reason", "verdict", "target",
                        "fixed_version", "url", "case", "reach", "coverage")

# What stands between one advisory and one reporting process. Only the first
# is protection: the function refuses, and nothing known was left untested.
PROTECTED = "protected"
PARTIAL = "partial"          # it refuses, but not everything was tested, or nobody wrote down what was
OBSERVED = "observed"        # the upatch is loaded and only records: every call goes through
EXPOSED = "exposed"          # no upatch is loaded here


def _release_order(version):
    try:
        return versions.release(version)
    except ValueError:
        return ()


def standing(upatch, tested):
    """Where a process stands with one advisory. ``upatch`` is what it runs
    against it (None for nothing), ``tested`` that upatch's coverage."""
    if not upatch or not upatch["loaded"]:
        return EXPOSED
    if upatch["mode"] != "enforce":
        return OBSERVED
    return PARTIAL if coverage.is_partial(tested) else PROTECTED


def _advisory_url(advisory_id):
    if advisory_id.startswith("GHSA-"):
        return f"https://github.com/advisories/{advisory_id}"
    return f"https://osv.dev/vulnerability/{advisory_id}"


class Views:
    """Mixed into the operator."""

    def _work_file(self, name, default=None):
        return load_json(os.path.join(self.work, name), {} if default is None else default)

    # -- the whole picture ------------------------------------------------------------

    def state(self):
        now = time.time()
        targets, events = self._targets_and_events(now)
        document = read(os.path.join(self.tree_dir, "tree.json"), binary=True)
        parsed = tree_mod.parse(document) if document else None
        tree = self._tree(document, parsed, targets)
        advisories = self._advisories()
        passes = self._passes()

        usage_total = {}
        for field in ("calls", "input_tokens", "output_tokens"):
            usage_total[field] = sum(one_pass.get(field, 0) for one_pass in passes)
        model = getattr(self.args, "current_model", None)
        calls_now = None
        if model is not None and self.scan["running"]:
            calls_now = model.usage["calls"]
        scan = dict(self.scan, usage=self._work_file("report.json").get("usage"),
                    paused=self.paused(), calls_now=calls_now,
                    progress=self.progress.snapshot(),
                    log=list(self.log_lines)[-200:])

        return {
            "now": now, "started": self.started,
            "settings": self.public_settings(),
            "operator": self._operator(),
            "packages": self._packages(advisories, tree),
            "history": self._history(parsed)[:60],
            "passes": passes[-30:][::-1], "usage_total": usage_total,
            "scan": scan,
            "targets": sorted(targets, key=lambda target: target["host"]),
            "tree": tree, "advisories": advisories, "audits": self.audits,
            "counts": collections.Counter(row["outcome"] for row in advisories),
            "events": events,
            "notices": [{name: notice[name] for name in ("id", "at", "kind", "upatch", "text", "facts",
                                                         "send", "sent", "tries", "error")}
                        for notice in notices.load(self.work)[-50:][::-1]],
        }

    def _operator(self):
        args = self.args
        return {
            "data": self.data, "interval": args.every, "budget": args.budget_calls,
            "soak": args.promote_after, "soak_calls": args.promote_calls,
            "soak_by": args.promote_by, "backend": args.backend, "effort": args.effort,
            "jobs": args.jobs, "model": args.model, "signing": bool(args.key),
            "key": self.key_fingerprint(), "keys": self.keyring.state(),
            "publish_cmd": bool(getattr(args, "publish_cmd", None)),
            "version": pyshirudo_spec.__version__, "pid": os.getpid(),
        }

    def _targets_and_events(self, now):
        with self.lock:
            targets = []
            for target in self.targets.values():
                online = now - target["last_seen"] < ONLINE_WITHIN
                targets.append(dict(target, online=online))
            newest_first = list(self.events)[-150:][::-1]
        return targets, newest_first

    def _tree(self, document, parsed, targets):
        """The published tree, and for each upatch which online targets run it."""
        tree = {"generation": 0, "signed": False, "upatches": []}
        if parsed is None:
            return tree
        tree["generation"] = parsed.generation
        tree["signed"] = os.path.exists(os.path.join(self.tree_dir, "tree.json.sig"))
        tree["sha256"] = hashlib.sha256(document).hexdigest()
        staged_at = self._work_file("staged.json")
        observed = self._work_file(promote.OBSERVED)
        holds = promote.holds(self.work)
        tested = {}      # upatch id -> its coverage; none for one written by hand
        for result in self._work_file("results.json").values():
            if result.get("case_id"):
                tested[result["case_id"]] = self._coverage_of(result["case_id"])
        online = [target for target in targets if target["online"]]

        for upatch in parsed.desired().values():
            def is_this_one(entry, upatch=upatch):
                return (entry["id"] == upatch.id
                        and entry["payload_sha256"] == upatch.payload_sha256)

            loaded = [entry for target in online for entry in target["upatches"]
                      if is_this_one(entry)]
            refused = [entry for target in online for entry in target["not_loaded"]
                       if is_this_one(entry)]
            since = staged_at.get(upatch.id)
            by_itself = upatch.mode == "observe" and self.args.promote_after is not None
            seen = observed.get(upatch.id) or {}
            hold = holds.get(upatch.id) or {}
            held = None             # {"since", "hits", "faults"}: see promote.py
            if by_itself and hold.get("payload_sha256") == upatch.payload_sha256:
                held = hold["held"]
            enforce_at = None       # no process has it yet, it is held, or a person promotes it
            if by_itself and not held and seen.get("payload_sha256") == upatch.payload_sha256:
                enforce_at = seen["since"] + self.args.promote_after
            tree["upatches"].append({
                "id": upatch.id, "target": upatch.target, "mode": upatch.mode,
                "fixes": upatch.fixes, "selector": upatch.selector,
                "payload_sha256": upatch.payload_sha256,
                "staged_at": since, "enforce_at": enforce_at, "enforces_by_itself": by_itself,
                "held": held, "calls": promote.calls_seen(seen) if enforce_at else None,
                "coverage": tested.get(upatch.id),
                "partial": coverage.is_partial(tested.get(upatch.id)),
                "loaded_on": len(loaded),
                "hits": sum(entry.get("hits", 0) for entry in loaded),
                "not_loaded": sorted({entry["category"] for entry in refused}),
            })
        return tree

    def _coverage_of(self, case_id):
        """What the case's upatch was tested against, over all its advisories."""
        report = load_json(os.path.join(self.work, "cases", case_id, "out", "report.json"), {})
        return report.get("coverage")

    def _advisories(self):
        """One row per advisory ever seen, with where it stands."""
        results = self._work_file("results.json")
        known = self._work_file("advisories.json")
        triage_cache = self._work_file("triage_cache.json")
        settled = self._work_file("state.json")
        reach_cache = self._work_file("reach_cache.json")

        rows = []
        for key, advisory in known.items():
            triaged = triage_cache.get(key, {})
            verdict = triaged.get("triage") or {}
            result = results.get(key, {})

            outcome = result.get("outcome") or settled.get(key)
            if not outcome and triaged.get("outcome") == "to_build":
                outcome = "queued"
            if not outcome:
                outcome = triaged.get("outcome") or "new"

            # Source triage, where a process sent its source: how the function is reached.
            reach = result.get("reach")
            if not reach:
                prefix = f"{key}|{verdict.get('target')}|"
                reach = [kept for cache_key, kept in reach_cache.items()
                         if cache_key.startswith(prefix)]
            rows.append({
                "key": key, "id": advisory["id"], "aliases": advisory.get("aliases", []),
                "package": advisory["package"], "version": advisory["version"],
                "summary": advisory.get("summary", ""), "loaded": advisory.get("loaded"),
                "verdict": verdict.get("verdict"), "target": verdict.get("target"),
                "triage_reason": verdict.get("reason"),
                "outcome": outcome, "reason": result.get("reason"),
                "reach": reach or None, "coverage": result.get("coverage"),
                "case": result.get("case_id"), "rounds": result.get("rounds"),
                "attempts": result.get("attempts_on_final"), "at": result.get("at"),
                "fixed_version": result.get("fixed_version") or triaged.get("fixed_version"),
                "url": _advisory_url(advisory["id"]),
            })
        rows.sort(key=lambda row: (row["package"], row["id"]))
        return rows

    def _packages(self, advisories, tree):
        """The dependency chain: what the targets run, and what is known about it."""
        advisories_of = collections.defaultdict(list)
        for row in advisories:
            advisories_of[(row["package"], row["version"])].append(row)
        upatches_on = collections.Counter()      # (package, mode) -> how many
        for upatch in tree["upatches"]:
            package = (upatch["selector"] or {}).get("dist")
            if package:
                upatches_on[(package, upatch["mode"])] += 1
        try:
            inventory_now = reports.merge([self.inventory_dir])
        except (OSError, ValueError):
            inventory_now = []

        packages = []
        for package in inventory_now:
            mine = advisories_of.get((package["name"], package["version"]), [])
            fixes = [row["fixed_version"] for row in mine if row.get("fixed_version")]
            packages.append({
                "name": package["name"], "version": package["version"],
                "loaded": package["loaded"], "modules": len(package["modules"] or []),
                "advisories": len(mine),
                "open": sum(1 for row in mine if row["outcome"] in STILL_OPEN),
                "no_upatch": sum(1 for row in mine if row["outcome"] in NO_UPATCH),
                "enforcing": upatches_on[(package["name"], "enforce")],
                "observing": upatches_on[(package["name"], "observe")],
                "fix": max(fixes, key=_release_order, default=None),
            })
        packages.sort(key=lambda row: (-row["advisories"], not row["loaded"], row["name"]))
        return packages

    def _history(self, parsed):
        """What the tree went through, newest first."""
        if parsed is None:
            return []
        history = []
        last_mode = {}      # upatch id -> the mode of its last "add"
        for operation in parsed.operations:
            if operation.op == "delete":
                kind = "withdrawn"
            elif last_mode.get(operation.id) == "observe" and operation.mode == "enforce":
                kind = "enforced"
            elif operation.mode == "observe":
                kind = "staged"
            else:
                kind = "published"
            is_add = operation.op == "add"
            last_mode[operation.id] = getattr(operation, "mode", None) if is_add else None
            history.append({"seq": operation.seq, "id": operation.id, "kind": kind,
                            "target": operation.target if is_add else None})
        history.reverse()
        return history

    def _passes(self):
        """The last 200 passes, oldest first."""
        text = read(os.path.join(self.work, "passes.jsonl"), "") or ""
        passes = []
        for line in text.splitlines()[-200:]:
            try:
                passes.append(json.loads(line))
            except ValueError:
                continue
        return passes

    # -- one reporting process -----------------------------------------------------------

    def replica(self, instance):
        """One reporting process: its dependency chain, and for each package
        the advisories that match it and where each stands, including
        whether this very process runs the upatch."""
        if not ID.match(instance.lower()) and not HOST_PID.match(instance):
            return None
        report = load_json(os.path.join(self.inventory_dir, os.path.basename(instance) + ".json"),
                           None)
        if report is None:
            return None
        with self.lock:
            target = dict(self.targets.get(instance) or {})
        state = self.state()

        advisories_of = collections.defaultdict(list)
        for row in state["advisories"]:
            advisories_of[(row["package"], row["version"])].append(row)
        upatch_for = {}      # advisory id -> the published upatch that answers it
        for upatch in state["tree"]["upatches"]:
            for advisory_id in upatch["fixes"]:
                upatch_for[advisory_id] = upatch
        reported = report.get("upatches") or {}
        loaded_here = {entry["id"]: entry for entry in reported.get("loaded") or []}
        refused_here = {entry["id"]: entry["category"] for entry in reported.get("not_loaded") or []}

        reported_packages = report.get("packages", [])
        installed = {package["name"] for package in reported_packages}
        packages = []
        for package in reported_packages:
            rows = []
            for advisory in advisories_of.get((package["name"], package["version"]), []):
                row = {field: advisory.get(field) for field in SHOWN_OF_AN_ADVISORY}
                row["upatch"] = None
                upatch = upatch_for.get(advisory["id"])
                if upatch:
                    entry = loaded_here.get(upatch["id"])
                    row["upatch"] = {
                        "id": upatch["id"], "mode": upatch["mode"], "target": upatch["target"],
                        "loaded": bool(entry), "hits": (entry or {}).get("hits", 0),
                        "why_not": refused_here.get(upatch["id"])}
                row["standing"] = standing(row["upatch"], advisory.get("coverage"))
                rows.append(row)
            requires = [name for name in package.get("requires") or [] if name in installed]
            packages.append({
                "name": package["name"], "version": package["version"],
                "loaded": bool(package.get("loaded")), "modules": package.get("modules") or [],
                "requires": requires, "advisories": rows})

        last_seen = target.get("last_seen")
        online = bool(target) and time.time() - (last_seen or 0) < ONLINE_WITHIN
        return {"instance": instance, "service": target.get("service") or instance,
                "version": target.get("version"), "python": report.get("python"),
                "online": online, "last_seen": last_seen,
                "has_requires": any("requires" in package for package in reported_packages),
                "packages": packages}

    # -- one case ---------------------------------------------------------------------------

    def key_fingerprint(self):
        """The first 16 hex digits of the signing key's fingerprint: what a
        target shows as the signer of a tree it accepted."""
        if not self.args.key:
            return None
        return self.signer_id

    def _triage_of(self, case_id):
        """The triage verdict that led to this case, with the fixed release."""
        results = self._work_file("results.json")
        triage_cache = self._work_file("triage_cache.json")
        for key, result in results.items():
            if result.get("case_id") == case_id and key in triage_cache:
                verdict = dict(triage_cache[key].get("triage") or {})
                verdict["fixed_version"] = triage_cache[key].get("fixed_version")
                return verdict
        return None

    def case(self, case_id):
        if not ID.match(case_id):
            return None
        directory = os.path.join(self.work, "cases", case_id)
        document = load_json(os.path.join(directory, "case.json"), None)
        if document is None:
            return None
        report = load_json(os.path.join(directory, "out", "report.json"), {})
        rounds = []
        for entry in report.get("rounds", []):
            rounds.append({
                "round": entry.get("round"), "outcome": entry.get("outcome"),
                "mode": entry.get("mode"), "red_tried": entry.get("red_tried"),
                "bypasses": len(entry.get("bypasses") or []),
                "false_positives": len(entry.get("false_positives") or []),
                "failures": len(entry.get("failures") or [])})
        scouted = report.get("samples") or {}
        return {
            "triage": self._triage_of(case_id),
            "source_file": document.get("source_file"),
            "id": case_id, "target": document.get("target"), "fixes": document.get("fixes"),
            "package": document.get("package"), "version": document.get("version"),
            "advisory": (document.get("advisory") or "")[:6000],
            "oracle": read(os.path.join(directory, "oracle.py"), ""),
            "fix": (read(os.path.join(directory, "fix.diff"), "") or "")[:20000],
            "patch": report.get("patch") or "", "accepted": report.get("accepted"),
            "reason": report.get("reason"), "perf": report.get("perf"),
            "attempts_on_final": report.get("attempts_on_final"), "rounds": rounds,
            "conflicts": report.get("conflicts") or [], "exam": report.get("exam"),
            "coverage": report.get("coverage"),
            "partial": bool(report.get("accepted")) and coverage.is_partial(report.get("coverage")),
            "scouted": {"exploits": len(scouted.get("bypass") or []),
                        "ordinary": len(scouted.get("false_positive") or [])},
        }
