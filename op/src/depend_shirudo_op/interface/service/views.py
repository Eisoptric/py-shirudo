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

import depend_shirudo_spec
from depend_shirudo_spec import tree as tree_mod, versions

from depend_shirudo_op.application import notices, promote
from depend_shirudo_op.domain import coverage
from depend_shirudo_op.infrastructure import reports
from depend_shirudo_op.interface.service.util import ID, load_json, read

def _add_inventory(inventory, targets, packages):
    """Project read-only container inventories after computing all Python-only metrics."""
    replicas = {}
    seen = {("PyPI", p["name"], p["version"]) for p in packages}
    for item in inventory:
        service = item["service"]
        instance = "v2." + service + "." + item["instance"]
        if instance in replicas:
            continue
        rows = item["packages"]
        target = dict(service=service, instance=instance, host=service, version=item["version"],
                      language=item["language"], runtime=item["runtime"], role=item["role"],
                      online=item["online"], last_seen=item["seen"], origin=item["origin"],
                      packages_total=len(rows), inventory_only=True, upatches=[], not_loaded=[],
                      source=None, generation=None)
        targets.append(target)
        replicas[instance] = dict(target, packages=rows, has_requires=False)
        for p in rows:
            key = (p["ecosystem"], p["name"], p["version"])
            if key not in seen:
                seen.add(key)
                packages.append(dict(p, inventory_only=True, advisories=None))
    return replicas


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


def _dist_key(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _applies(selector, package):
    """Do not count a published guard against unrelated installed versions."""
    selector = selector or {}
    if selector.get("dist") and _dist_key(selector["dist"]) != _dist_key(package["name"]):
        return False
    try:
        return not selector.get("specifier") or versions.matches(package["version"], selector["specifier"])
    except (ValueError, TypeError):
        return False


class Views:
    """Mixed into the operator."""

    def _work_file(self, name, default=None):
        return load_json(os.path.join(self.work, name), {} if default is None else default)

    # -- the whole picture ------------------------------------------------------------

    def state(self, replica=None):
        """An optional replica reuses this pass over the tree and advisory files."""
        now = time.time()
        targets, events = self._targets_and_events(now)
        document = read(os.path.join(self.tree_dir, "tree.json"), binary=True)
        parsed = tree_mod.parse(document) if document else None
        results = self._work_file("results.json")
        tree = self._tree(document, parsed, targets, results)
        advisories = self._advisories(results)
        passes = self._passes()

        usage_total = {}
        for field in ("calls", "input_tokens", "output_tokens"):
            usage_total[field] = sum(one_pass.get(field, 0) for one_pass in passes)
        model = getattr(self.args, "current_model", None)
        calls_now = None
        if model is not None and self.scan["running"]:
            calls_now = model.usage["calls"]
        with self.lock:
            scan = dict(self.scan, enabled=not self.args.no_scan,
                        pending=not self.args.no_scan and self.wake.is_set())
        scan.update(usage=self._work_file("report.json").get("usage"),
                    paused=self.paused(), calls_now=calls_now,
                    progress=self.progress.snapshot(),
                    log=list(self.log_lines)[-200:])

        enforcing = [u for u in tree["upatches"] if u["mode"] == "enforce" and u["loaded_on"]]
        observing = [u for u in tree["upatches"] if u["mode"] == "observe" and u["loaded_on"]]
        inventory = []
        adapters = self.adapters.view(targets, now, inventory=inventory)
        packages = self._packages(advisories, tree)
        replicas = _add_inventory(inventory, targets, packages)
        state = {
            "now": now, "started": self.started,
            "deployment": {
                "enforcing": len(enforcing), "observing": len(observing),
                "blocked": (sum(u["hits"] for u in enforcing)
                            if all(u["hits"] is not None for u in enforcing) else None),
            },
            "settings": self.public_settings(),
            "operator": self._operator(),
            "packages": packages,
            "history": self._history(parsed)[:60],
            "passes": passes[-30:][::-1], "usage_total": usage_total,
            "scan": scan,
            "adapters": adapters,
            "targets": sorted(targets, key=lambda target: target["host"]),
            "tree": tree, "advisories": advisories, "audits": self.audits,
            "counts": collections.Counter(row["outcome"] for row in advisories),
            "events": events,
            "notices": [notices.public_view(n) for n in reversed(notices.load(self.work)[-50:])],
        }

        if replica is not None:
            ordered = state["targets"]
            chosen = (next((t for t in ordered if t["instance"] == replica), None)
                      or next((t for t in ordered if t["online"]), None)
                      or (ordered[0] if ordered else None))
            state["replica"] = None
            if chosen:
                key = chosen["instance"]
                state["replica"] = replicas[key] if key in replicas else self.replica(key, state)
        return state

    def _operator(self):
        args = self.args
        return {
            "data": self.data, "interval": args.every, "budget": args.budget_calls,
            "soak": args.promote_after, "soak_calls": args.promote_calls,
            "soak_by": args.promote_by, "backend": args.backend, "effort": args.effort,
            "jobs": args.jobs, "model": args.model, "signing": bool(args.key),
            "key": self.key_fingerprint(), "keys": self.keyring.state(),
            "publish_cmd": bool(getattr(args, "publish_cmd", None)),
            "version": depend_shirudo_spec.__version__, "pid": os.getpid(),
        }

    def _targets_and_events(self, now):
        with self.lock:
            targets = []
            for target in self.targets.values():
                online = now - target["last_seen"] < reports.ONLINE_WITHIN
                targets.append(dict(target, online=online))
            newest_first = list(self.events)[-150:][::-1]
        return targets, newest_first

    def _tree(self, document, parsed, targets, results):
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
        cases = {result.get("case_id") for result in results.values()}
        loaded_by_id = collections.defaultdict(list)
        refused_by_id = collections.defaultdict(list)
        for target in targets:
            if target["online"]:
                for entry in target["upatches"]:
                    loaded_by_id[entry["id"]].append(entry)
                for entry in target["not_loaded"]:
                    refused_by_id[entry["id"]].append(entry)

        for upatch in parsed.desired().values():
            tested = self._coverage_of(upatch.id) if upatch.id in cases else None
            reported = loaded_by_id[upatch.id]
            loaded = [entry for entry in reported
                      if entry.get("payload_sha256") == upatch.payload_sha256
                      and entry.get("mode") == upatch.mode]
            refused = [entry for entry in refused_by_id[upatch.id]
                       if entry.get("payload_sha256") == upatch.payload_sha256]
            # Legacy counters may include both would-block and blocked calls.
            hits = sum(entry.get("hits", 0) for entry in loaded)
            exact = all(entry.get("hits_by_mode") or not entry.get("hits") for entry in loaded)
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
            review = []
            if held:
                review.append("held")
            elif upatch.mode == "observe" and not by_itself:
                review.append("manual")
            if (not loaded or len(loaded) != len(reported)
                    or any(r["category"] != "not_selected" for r in refused)):
                review.append("unconfirmed")
            tree["upatches"].append({
                "id": upatch.id, "target": upatch.target, "mode": upatch.mode,
                "fixes": upatch.fixes, "selector": upatch.selector,
                "payload_sha256": upatch.payload_sha256,
                "staged_at": since, "enforce_at": enforce_at, "enforces_by_itself": by_itself,
                "held": held, "review": review,
                "calls": promote.calls_seen(seen) if enforce_at else None,
                "coverage": tested, "partial": coverage.is_partial(tested),
                "loaded_on": len(loaded), "outdated_on": len(reported) - len(loaded),
                "hits": hits if exact else None,
                "not_loaded": sorted({entry["category"] for entry in refused}),
            })
        return tree

    def _coverage_of(self, case_id):
        """What the case's upatch was tested against, over all its advisories."""
        report = load_json(os.path.join(self.work, "cases", case_id, "out", "report.json"), {})
        return report.get("coverage")

    def _advisories(self, results):
        """One row per advisory ever seen, with where it stands."""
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
        published = collections.defaultdict(list)
        for upatch in tree["upatches"]:
            dist = (upatch["selector"] or {}).get("dist")
            if dist:
                published[_dist_key(dist)].append(upatch)
        try:
            inventory_now = reports.merge([self.inventory_dir])
        except (OSError, ValueError):
            inventory_now = []

        packages = []
        for package in inventory_now:
            mine = advisories_of.get((package["name"], package["version"]), [])
            fixes = [row["fixed_version"] for row in mine if row.get("fixed_version")]
            modes = collections.Counter(u["mode"] for u in published[_dist_key(package["name"])]
                                        if _applies(u["selector"], package))
            packages.append({
                "name": package["name"], "version": package["version"],
                "loaded": package["loaded"], "modules": len(package["modules"] or []),
                "advisories": len(mine),
                "open": sum(1 for row in mine if row["outcome"] in STILL_OPEN),
                "no_upatch": sum(1 for row in mine if row["outcome"] in NO_UPATCH),
                "enforcing": modes["enforce"],
                "observing": modes["observe"],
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

    def replica(self, instance, state=None):
        """One reporting process: its dependency chain, and for each package
        the advisories that match it and where each stands, including
        whether this very process runs the upatch."""
        if not ID.match(instance.lower()) and not HOST_PID.match(instance):
            return None
        if state is None and instance.startswith("v2."):
            selected = self.state(replica=instance).get("replica")
            return selected if selected and selected["instance"] == instance else None
        report = load_json(os.path.join(self.inventory_dir, os.path.basename(instance) + ".json"),
                           None)
        if report is None:
            return None
        if state is None:
            state = self.state()
        target = next((t for t in state["targets"] if t["instance"] == instance), {})
        last_seen = target.get("last_seen")
        online = bool(target.get("online"))

        advisories_of = collections.defaultdict(list)
        for row in state["advisories"]:
            advisories_of[(row["package"], row["version"])].append(row)
        upatch_for = collections.defaultdict(list)
        for upatch in state["tree"]["upatches"]:
            for advisory_id in upatch["fixes"]:
                upatch_for[advisory_id].append(upatch)
        reported = report.get("upatches") or {}
        loaded_here = {entry["id"]: entry for entry in reported.get("loaded") or []}
        refused_here = {(entry["id"], entry.get("payload_sha256")): entry["category"]
                        for entry in reported.get("not_loaded") or []}

        reported_packages = report.get("packages", [])
        installed = {package["name"] for package in reported_packages}
        packages = []
        for package in reported_packages:
            rows = []
            for advisory in advisories_of.get((package["name"], package["version"]), []):
                row = {field: advisory.get(field) for field in SHOWN_OF_AN_ADVISORY}
                row["upatch"] = None
                for upatch in upatch_for[advisory["id"]]:
                    if not _applies(upatch["selector"], package):
                        continue
                    entry = loaded_here.get(upatch["id"])
                    reason = refused_here.get((upatch["id"], upatch["payload_sha256"]))
                    if not online:
                        entry, reason = None, "offline"
                    elif entry and (entry.get("payload_sha256") != upatch["payload_sha256"]
                                    or entry.get("mode") != upatch["mode"]):
                        entry, reason = None, "outdated"
                    row["upatch"] = {
                        "id": upatch["id"], "mode": upatch["mode"], "target": upatch["target"],
                        "loaded": bool(entry), "hits": entry.get("hits", 0) if entry and entry.get("hits_by_mode") else None,
                        "why_not": reason}
                    if entry:
                        # Results for a different case cannot attest to this patch.
                        row["coverage"] = advisory.get("coverage") if advisory.get("case") == upatch["id"] else None
                        break
                row["standing"] = standing(row["upatch"], row["coverage"])
                rows.append(row)
            requires = [name for name in package.get("requires") or [] if name in installed]
            packages.append({
                "name": package["name"], "version": package["version"],
                "loaded": bool(package.get("loaded")), "modules": package.get("modules") or [],
                "requires": requires, "advisories": rows})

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
