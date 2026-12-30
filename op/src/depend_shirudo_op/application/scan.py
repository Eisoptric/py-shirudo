"""One pass of the pipeline.

    inventory -> new advisories -> triage -> what is reachable -> cases
    -> upatches -> staged in observe mode

``Pass.run`` is the order; each step is one method. ``Work`` is the set of
small files a scan keeps between passes, which is also what the dashboard
reads.
"""

import json
import os
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from depend_shirudo_op.application import builder, forge, keep_best, promote, publish, reach
from depend_shirudo_op.application import triage, watch
from depend_shirudo_op.application.progress import Progress
from depend_shirudo_op.application import progress as stages
from depend_shirudo_op.domain import advisory as advisories
from depend_shirudo_op.domain import coverage, imports
from depend_shirudo_op.domain.case import Case
from depend_shirudo_op.errors import ForgeError
from depend_shirudo_op.infrastructure import installed, json_files, languages, models, reports, sandbox, upstream

# Failures that may pass on another day. Anything else is a property of the
# advisory or the case, and trying again would give the same answer.
TRANSIENT = {"model_quota", "model_error", "model_unreachable", "model_rate_limit",
             "model_truncated", "model_auth", "model_config",
             "sandbox_failed", "sandbox_timeout", "osv_error"}

# How a finding can end.
STAGED = "staged_observe"                # a upatch was published, in observe mode
ACCEPTED = "accepted"                    # a candidate was written; no tree to publish to
NOT_ACCEPTED = "not_accepted"            # no candidate held
NOT_COVERED = "not_covered"              # a upatch on its function was accepted, but no exploit
                                         # was tested for this advisory: it is not protected
TARGET_INSUFFICIENT = "target_insufficient"   # no upatch on that function can stop it
TARGET_NOT_LOADED = "target_not_loaded"  # no process imported the function's module, and none will
NOT_REACHABLE = "not_reachable"          # source triage: no application reaches the function
ERROR = "error"                          # something that may pass next time

# Outcomes that are not written down: the next pass looks at the finding again.
NOT_SETTLED = (ERROR, TARGET_NOT_LOADED, NOT_REACHABLE)

# What the dashboard is told about each finding.
SHOWN_TO_PEOPLE = ("outcome", "reason", "rounds", "attempts_on_final", "evidence",
                   "fixed_version", "perf", "reach", "conflicts", "coverage")

MOST_AT_ONCE = 64   # threads, containers and model calls one machine is asked to carry


def run_pass(args, log, progress=None):
    """One pass. ``args`` carries the settings (``application/options.py``).
    ``progress``, if given, is told where each advisory is as the pass goes."""
    return Pass(args, log, progress).run()


def workers(setting, count):
    """How many to run at the same time. No setting (0 or None) means all
    of them, up to what one machine can be expected to carry."""
    wanted = setting or count
    return max(1, min(wanted, count, MOST_AT_ONCE))


def label(finding):
    return f"{finding['advisory']['id']} {finding['package']}"


def module_of(target):
    """The module part of ``module:qualname``."""
    return target.partition(":")[0]


class Work:
    """The files a scan keeps in its work directory. Worker threads write
    them, under one lock."""

    def __init__(self, directory):
        self.directory = directory
        os.makedirs(directory, exist_ok=True)
        self.lock = threading.Lock()
        self.state = self._load("state.json")          # finding -> how it was settled
        self.results = self._load("results.json")      # finding -> the last record, for people
        self.triage = self._load("triage_cache.json")  # finding -> verdict; never paid for twice
        self.known = self._load("advisories.json")     # every advisory ever seen
        self.reach = self._load("reach_cache.json")    # finding, function, source -> verdict

    def path(self, name):
        return os.path.join(self.directory, name)

    def _load(self, name):
        return json_files.load(self.path(name))

    def save(self, name, value):
        json_files.save(self.path(name), value)

    def forget(self, outcomes):
        """Drop what was recorded with these outcomes, so that it is tried again."""
        forgotten = [key for key, outcome in self.state.items() if outcome in outcomes]
        for key in forgotten:
            del self.state[key]
        if forgotten:
            self.save("state.json", self.state)
        return len(forgotten)

    def note_staged(self, upatch_id):
        staged = self._load("staged.json")
        staged[upatch_id] = time.time()
        self.save("staged.json", staged)

    def remember_pass(self, started, records, model):
        """One line per pass in passes.jsonl: what it cost and what came of it."""
        counts = {}
        for record in records:
            counts[record["outcome"]] = counts.get(record["outcome"], 0) + 1
        with open(self.path("report.json"), "w", encoding="utf-8") as file:
            json.dump({"records": records, "usage": model.usage}, file, indent=1)
        line = {"started": started, "finished": time.time(), "counts": counts,
                "calls": model.usage["calls"], "input_tokens": model.usage["input_tokens"],
                "output_tokens": model.usage["output_tokens"],
                "cached_tokens": getattr(model, "cached_tokens", 0),
                "stopped": getattr(model, "exhausted", None)}
        with open(self.path("passes.jsonl"), "a", encoding="utf-8") as file:
            file.write(json.dumps(line) + "\n")
        return counts


class Pass:
    def __init__(self, args, log, progress=None):
        self.args = args
        self.log = log
        self.progress = progress or Progress()      # where each advisory is, for people
        self.started = time.time()
        self.work = Work(args.work)
        self.records = []
        self.runner = None      # the sandbox
        self.model = None
        self.example = None     # an oracle shown to the model as an example of the form
        self.later = {}         # (package, version) -> which unloaded modules can load later
        self.later_lock = threading.Lock()

    # -- the order ---------------------------------------------------------------

    def run(self):
        args = self.args
        self.log(f"scan pass {time.strftime('%Y-%m-%d %H:%M:%S')}")
        promote.promote_soaked(args, self.log)
        findings = self.findings()
        if args.list or not findings:
            return 0
        self.prepare()
        if args.limit:
            findings = findings[:args.limit]
        for finding in findings:
            self.progress.at(finding, stages.WAITING_FOR_TRIAGE)
        to_build = self.select(self.triage(findings))
        if to_build and not args.triage_only:
            at_once = workers(args.jobs, len(to_build))
            pace = f"{at_once} at a time" if args.jobs else "all at once"
            self.log(f"build: {len(to_build)} advisory(ies), {pace}")
            with ThreadPoolExecutor(at_once) as pool:
                list(pool.map(self.build, to_build))
        self.finish()
        return 0

    # -- 1. what is new ------------------------------------------------------------

    def findings(self):
        args, work = self.args, self.work
        if args.retry:
            forgotten = work.forget(args.retry)
            if forgotten:
                self.log(f"retrying {forgotten} entry(ies) recorded as {', '.join(args.retry)}")
        packages = reports.merge(args.inventory)
        if not packages:
            self.log("no process has reported its packages yet; nothing to look up")
        findings = watch.new_advisories(packages, work.state, args.include_unloaded)
        if args.only:
            wanted = set(args.only)
            findings = [finding for finding in findings
                        if advisories.names_of(finding["advisory"]) & wanted]

        # Remember every advisory ever seen: ``findings`` lists only the open ones.
        for finding in findings:
            advisory = finding["advisory"]
            work.known[advisories.key_of(finding)] = {
                "id": advisory["id"], "aliases": advisory.get("aliases", []),
                "package": finding["package"], "version": finding["version"],
                "summary": advisory.get("summary", ""), "loaded": finding["loaded"]}
        work.save("advisories.json", work.known)

        self.log(f"{len(findings)} new advisory(ies) for the inventory")
        for finding in findings:
            advisory = finding["advisory"]
            loaded = "loaded" if finding["loaded"] else "not loaded"
            self.log(f"  {advisory['id']:<22} {finding['package']}=={finding['version']:<10} "
                     f"{loaded:<10} {advisory['summary'][:80]}")
        return findings

    def prepare(self):
        self.runner = languages.named(languages.DEFAULT).runner(self.args)
        self.model = models.make(self.args)
        if self.args.budget_calls:
            self.model.budget = self.args.budget_calls
        # An oracle the pipeline wrote earlier, shown to the model as an example of the form.
        example_path = os.path.join(os.path.dirname(sandbox.__file__), "example_oracle.py")
        with open(example_path, encoding="utf-8") as file:
            self.example = file.read()

    # -- shared by the steps -------------------------------------------------------

    def out_of_calls(self):
        """A ForgeError if the model's allowance for this pass is spent."""
        why = getattr(self.model, "exhausted", None)
        return ForgeError(why, "model_quota") if why else None

    def failed(self, finding, error):
        """The record of a finding that ended in an error."""
        category = getattr(error, "category", ERROR)
        if category == TARGET_INSUFFICIENT:
            outcome = TARGET_INSUFFICIENT
        elif isinstance(error, ForgeError) and category not in TRANSIENT:
            outcome = builder.BUILD_FAILED      # the case itself does not work
        else:
            outcome = ERROR
        return {"advisory": finding["advisory"]["id"], "package": finding["package"],
                "version": finding["version"], "outcome": outcome,
                "reason": f"{category}: {error}"}

    def settle(self, finding, record):
        """Report one finished finding and remember it. What may pass next
        time (a refused model call, a container that would not start) is
        not remembered, so that the next pass tries again."""
        work = self.work
        self.progress.done(finding)
        with work.lock:
            self.log(f"[{label(finding)}] => {record['outcome']}: {record['reason'][:300]}")
            self.records.append(record)
            members = finding.get("members") or [finding]
            untested = self.untested(record, members)
            if record["outcome"] not in NOT_SETTLED:
                advisories.mark_handled(work.state, finding, record["outcome"])
                for member in untested:
                    advisories.mark_handled(work.state, member, NOT_COVERED)
                work.save("state.json", work.state)

            # What the dashboard shows, under every id the finding goes by.
            shown = {name: record.get(name) for name in SHOWN_TO_PEOPLE}
            shown["at"] = time.time()
            shown["case_id"] = os.path.basename(record["case"]) if record.get("case") else None
            for member in members:
                work.results[advisories.key_of(member)] = self.shown_for(
                    member, shown, member in untested)
            work.save("results.json", work.results)

    @staticmethod
    def untested(record, members):
        """The advisories a upatch was accepted for in name only: they were
        merged with others on one function, and no exploit is for them."""
        if record["outcome"] not in (STAGED, ACCEPTED) or not record.get("coverage"):
            return []
        covered = record["coverage"]["covered"]
        return [member for member in members if member["advisory"]["id"] not in covered]

    @staticmethod
    def shown_for(member, shown, untested):
        """One advisory's own share of what a merged finding ended as."""
        advisory_id = member["advisory"]["id"]
        mine = dict(shown, coverage=coverage.for_advisory(shown.get("coverage"), advisory_id))
        if shown.get("reach"):
            mine["reach"] = [verdict for verdict in shown["reach"]
                             if verdict.get("advisory") in (None, advisory_id)]
        if untested:
            mine.update(outcome=NOT_COVERED, reason=(
                f"{shown['case_id']} guards the same function, but no exploit was tested for this "
                "advisory: it counts as not protected"))
        return mine

    # -- 2. triage: one model call each, none depends on another ---------------------

    def triage(self, findings):
        """The findings worth building, each with its triage record and the
        fix's diff. Verdicts are kept: a finding that waits is not paid for
        again."""
        work = self.work

        def assess(finding):
            key = advisories.key_of(finding)
            self.progress.at(finding, stages.TRIAGE)
            try:
                kept = work.triage.get(key)
                if kept is not None and "fix_modules" not in kept:
                    return finding, dict(kept), None
                if kept is not None and self.only_unloaded(finding, kept["fix_modules"]):
                    return finding, dict(kept), None      # still waiting for its module
                diff = upstream.fix_diff(finding["advisory"])
                # Before a model is asked anything: a fix that changes only modules
                # no process imported is for code that cannot be reached here.
                touched = advisories.modules_a_fix_touches(diff, finding.get("modules"))
                if touched and self.only_unloaded(finding, touched):
                    waiting = self.waiting_for_its_module(finding, touched)
                    with work.lock:
                        work.triage[key] = waiting
                    return finding, waiting, None
                if self.out_of_calls():
                    raise self.out_of_calls()
                record, diff = triage.assess(finding, self.model, diff=diff)
                with work.lock:
                    work.triage[key] = record
                return finding, record, diff
            except (ForgeError, OSError) as error:
                return finding, self.failed(finding, error), ""

        at_once = workers(self.args.triage_jobs, len(findings))
        self.log(f"triage: {len(findings)} advisory(ies), {at_once} at a time")
        worth_building = []
        with ThreadPoolExecutor(at_once) as pool:
            for finding, record, diff in pool.map(assess, findings):
                if record["outcome"] != triage.TO_BUILD:
                    self.settle(finding, record)
                    continue
                worth_building.append((finding, record, diff))
                self.progress.at(finding, stages.WAITING_TO_BUILD, record["triage"]["target"])
                self.log(f"[{label(finding)}] triage: {record['triage']['verdict']}: "
                         f"{record['reason'][:300]}")
        work.save("triage_cache.json", work.triage)
        return worth_building

    def only_unloaded(self, finding, modules):
        """True if none of ``modules`` was imported by any process, and none
        can be imported later by what is loaded."""
        if self.args.include_unloaded or finding.get("modules") is None:
            return False
        if set(modules) & set(finding["modules"]):
            return False
        return not any(self.loads_later(finding, module) for module in modules)

    def loads_later(self, finding, module):
        """How a module no process imported yet can still be imported: the
        verdict of ``domain/imports.py``, or None if it cannot. The release
        is installed and read once per pass; if that fails nothing is
        assumed, and the module counts as one that stays out."""
        release = (finding["package"], finding["version"])
        with self.later_lock:
            if release not in self.later:
                try:
                    sources = installed.modules(*release, self.work.path("sites"))
                    outside = [text for application in
                               reach.applications(self.args.inventory, getattr(self.args, "sources", None))
                               if application["source"]
                               for text in application["source"]["files"].values()]
                    self.later[release] = imports.classify(sources, finding["modules"], outside)
                except (ForgeError, OSError, subprocess.SubprocessError) as error:
                    self.log(f"{release[0]}=={release[1]}: its source could not be read, so a "
                             f"module nobody imported is taken to stay out: {error}")
                    self.later[release] = {}
            verdict = self.later[release].get(module)
        if verdict is None or verdict.kind == imports.NEVER:
            return None
        return verdict

    def waiting_for_its_module(self, finding, fix_modules):
        """The record of a finding set aside without asking a model."""
        listed = ", ".join(fix_modules[:3]) + (" …" if len(fix_modules) > 3 else "")
        return {"advisory": finding["advisory"]["id"], "package": finding["package"],
                "version": finding["version"], "case": None, "outcome": TARGET_NOT_LOADED,
                "fix_modules": fix_modules,
                "reason": f"the fix changes only {listed}, which no process imported"}

    # -- 3. what is reachable, merged and in order -------------------------------------

    def select(self, triaged):
        """From triaged findings to the list of builds: drop what cannot be
        reached, merge the advisories that name one function, and put the
        likeliest first."""
        reachable = self.source_triage(self.with_a_loaded_target(triaged))
        to_build = self.merged_by_function(reachable)

        # The likeliest to succeed first, and those that close most: a pass
        # may run out of calls before it reaches the end of the list.
        def likeliest_first(item):
            finding, record = item
            return (record["triage"]["verdict"] != "guard", -len(record.get("also") or []),
                    finding["package"], record["advisory"])

        to_build.sort(key=likeliest_first)
        self.log(f"reachable: {len(reachable)} advisory(ies) on {len(to_build)} function(s)")

        listing = [dict(record, to_build=False) for record in self.records]
        listing += [dict(record, to_build=True) for _, record in to_build]
        with open(self.work.path("triage.json"), "w", encoding="utf-8") as file:
            json.dump(listing, file, indent=1)
        upgrade_only = sum(1 for record in self.records
                           if record["outcome"] == triage.UPGRADE_ONLY)
        self.log(f"triage done: {len(to_build)} to build, {upgrade_only} upgrade only, "
                 f"{len(self.records) - upgrade_only} other")
        return to_build

    def with_a_loaded_target(self, triaged):
        """A target in a module no process has imported, and none can import
        later, cannot be reached. Such a finding waits: nothing is recorded,
        a later pass looks again. One whose module loads later goes on, and
        its upatch waits in the process for the module."""
        kept = []
        for finding, record, _ in triaged:
            module = module_of(record["triage"]["target"])
            modules_known = finding.get("modules") is not None
            if not modules_known or module in finding["modules"] or self.args.include_unloaded:
                kept.append((finding, record))
                continue
            later = self.loads_later(finding, module)
            if later is None:
                waiting = dict(record, outcome=TARGET_NOT_LOADED, reason=(
                    f"{module} is not imported by any process, and nothing that is "
                    "loaded imports it"))
                self.settle(finding, waiting)
                continue
            through = " > ".join(later.path)
            self.log(f"[{label(finding)}] {module} is not imported yet but can be "
                     f"({later.kind}: {through}): {later.why}")
            kept.append((finding, dict(record, loads_later={
                "kind": later.kind, "path": later.path, "why": later.why})))
        return kept

    def source_triage(self, items):
        """For applications that sent their source: drop what none of them
        can reach. Findings of one package are asked about together, so
        that the source is sent once; answers are kept, so that a finding
        that waits is not paid for again. An application
        that sent no source is not guessed at; for it the finding is built."""
        args, work = self.args, self.work
        applications = reach.applications(args.inventory, getattr(args, "sources", None))
        sources_held = {app["source"]["sha256"] for app in applications if app["source"]}
        if not items or not sources_held:
            return items

        at_once = workers(args.triage_jobs, len(items))
        self.log(f"source triage: {len(items)} advisory(ies) against {len(sources_held)} "
                 f"application source(s), by package, {reach.BATCH} advisories to a call")
        keyed = [(advisories.key_of(finding), finding, record) for finding, record in items]
        for finding, record in items:
            self.progress.at(finding, stages.SOURCE_TRIAGE)
        verdicts_of = reach.verdicts_for(keyed, applications, work.reach, self.model, work.lock,
                                         at_once, may_call=self.out_of_calls)
        kept = []
        for key, finding, record in keyed:
            verdicts = verdicts_of[key]
            if verdicts is None:
                kept.append((finding, record))      # the ordinary rule: build
                self.progress.at(finding, stages.WAITING_TO_BUILD)
            elif reach.worth_building(verdicts):
                kept.append((finding, dict(record, reach=verdicts)))
                self.progress.at(finding, stages.WAITING_TO_BUILD)
                self.log(f"[{label(finding)}] {reach.in_words(verdicts)}")
            else:
                services = ", ".join(sorted({verdict["service"] for verdict in verdicts}))
                waiting = dict(record, outcome=NOT_REACHABLE, reach=verdicts, reason=(
                    f"{record['triage']['target']} is not reached by {services}: "
                    f"{verdicts[0]['reason']}"))
                self.settle(finding, waiting)
        work.save("reach_cache.json", work.reach)
        return kept

    def merged_by_function(self, reachable):
        """Advisories that name the same function are closed by one upatch."""
        groups = {}
        for finding, record in reachable:
            function = (finding["package"], finding["version"], record["triage"]["target"])
            groups.setdefault(function, []).append((finding, record))

        to_build = []
        for members in groups.values():
            merged = advisories.merge([finding for finding, _ in members])
            first_record = members[0][1]
            record = dict(first_record, advisory=merged["advisory"]["id"],
                          also=[finding["advisory"]["id"] for finding, _ in members[1:]])
            if len(members) > 1:
                # Each advisory may be reached its own way: keep every route.
                routes = [dict(verdict, advisory=finding["advisory"]["id"])
                          for finding, one in members for verdict in one.get("reach") or []]
                if routes:
                    record["reach"] = routes
                record["fixed_version"] = advisories.fixed_version(merged["advisory"],
                                                                   merged["version"])
                if record["fixed_version"] is None:
                    record.update(outcome=triage.NO_FIX_RELEASED,
                                  reason="no release fixes all of the merged advisories")
                    self.settle(merged, record)
                    continue
            # One row for the function: the advisories it closes are named on it.
            for finding, _ in members:
                self.progress.done(finding)
            self.progress.at(merged, stages.WAITING_TO_BUILD, record["triage"]["target"])
            to_build.append((merged, record))
        return to_build

    # -- 4. one build: a case, then a upatch -------------------------------------------

    def build(self, item):
        finding, assessed = item
        advisory = finding["advisory"]

        def say(line):
            self.progress.doing(finding, line)
            self.log(f"[{label(finding)}] {line.strip()}")

        self.progress.at(finding, stages.BUILDING)
        directory = self.work.path(os.path.join(
            "cases", builder.case_id(finding["package"], advisory["id"])))
        try:
            if self.out_of_calls():
                raise self.out_of_calls()      # before two releases are installed for nothing
            record = builder.build(finding, directory, self.model, self.runner,
                                   example=self.example, log=say,
                                   assessed=(assessed, upstream.fix_diff(advisory)))
            if assessed.get("reach"):
                record.setdefault("reach", assessed["reach"])
            if record["outcome"] == builder.CASE_READY:
                self.progress.at(finding, stages.FORGING)
                record = self.forge(Case(directory), record, say)
        except (ForgeError, OSError, subprocess.SubprocessError) as error:
            record = self.failed(finding, error)
        self.settle(finding, record)

    def loop(self, out):
        """Which loop the forge runs, and where the shared tools keep their record."""
        if self.args.flow == keep_best.KeepBest.name:
            return {"loop": keep_best.KeepBest,
                    "note": lambda entry: json_files.append_line(
                        os.path.join(out, "tools.jsonl"), entry)}
        return {}

    def forge(self, case, record, say):
        args = self.args
        lists = case.lists()
        out = os.path.join(case.directory, "out")
        os.makedirs(out, exist_ok=True)
        say("scout: red attacks the unpatched function")
        samples = forge.scout(case, lists, self.model, self.runner, say)
        # The other cases of this package: upatches are loaded together, so a
        # candidate must leave the ordinary calls of their functions alone.
        neighbours = forge.neighbours_of(case, self.work.path("cases"))
        result = forge.run(case, lists, self.model, self.runner, rounds=args.rounds,
                           clean_rounds=args.clean_rounds, blind_rounds=args.blind_rounds,
                           min_evidence=args.min_evidence, samples=samples,
                           **self.loop(out),
                           neighbours=neighbours, log=say,
                           after_round=lambda rounds: json_files.save(
                               os.path.join(out, "rounds.json"), rounds))

        candidate = os.path.join(out, f"{case.id}.upatch.py")
        with open(candidate, "w", encoding="utf-8") as file:
            file.write(result["patch"] or "")
        tested = coverage.with_unsettled(record.get("coverage"), result.get("unsettled"))
        record["coverage"] = tested
        if result["accepted"]:
            say("comparing the accepted candidate with the original, call by call")
            result["comparison"] = forge.compare_answers(
                case, lists, result["patch"], result["corpus"]["false_positive"], self.runner)
        with open(os.path.join(out, "report.json"), "w", encoding="utf-8") as file:
            json.dump(dict(result, case=case.id, target=case.target, coverage=tested), file,
                      indent=1)
        record.update(candidate=candidate, rounds=len(result["rounds"]),
                      evidence=result.get("evidence"), conflicts=result.get("conflicts") or [],
                      attempts_on_final=result["attempts_on_final"], perf=result["perf"])

        if result.get("reason") == forge.TARGET_INSUFFICIENT:
            record.update(outcome=TARGET_INSUFFICIENT, reason=(
                f"an exploit never enters {case.target}; a upatch on that function alone "
                "cannot stop it"))
        elif not result["accepted"]:
            if result.get("reason") == forge.UNTESTED:
                reason = result.get("untested") or (
                    f"a candidate held, but only {result['evidence']} of "
                    f"{args.min_evidence} tests were made against it")
            else:
                reason = f"no candidate held in {args.rounds} rounds"
            record.update(outcome=NOT_ACCEPTED, reason=reason)
        elif args.tree:
            with self.work.lock, publish.TREE_LOCK:
                tree = publish.stage(args.tree, case, result["patch"], args.key)
                self.work.note_staged(case.id)
            record.update(outcome=STAGED, generation=tree.generation, reason=(
                f"in {args.tree}, observe mode, {publish.signed_note(args.key)}"))
        else:
            record.update(outcome=ACCEPTED, reason="candidate written; no --tree given")
        if result["accepted"] and tested and tested["gaps"]:
            record["reason"] += f"; protection in part: {coverage.gaps_in_words(tested)}"
        if result["accepted"]:
            record["reason"] += "; " + forge.comparison_in_words(result["comparison"])
        return record

    # -- 5. the account of the pass -----------------------------------------------------

    def finish(self):
        model = self.model
        counts = self.work.remember_pass(self.started, self.records, model)
        summary = ", ".join(f"{count} {outcome}" for outcome, count in sorted(counts.items()))
        self.log("summary  " + summary)
        self.log(f"{model.usage['calls']} model call(s), {model.usage['input_tokens']} input and "
                 f"{model.usage['output_tokens']} output tokens")
        if getattr(model, "exhausted", None):
            self.log(f"stopped early: {model.exhausted}. Unfinished work is tried again next pass.")
        # A long pass may have outlasted an observation period.
        promote.promote_soaked(self.args, self.log)
