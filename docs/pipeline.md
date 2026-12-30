# The pipeline

How an advisory becomes a upatch that a service enforces. Two parts: the
**scan** decides what to work on and what becomes of each advisory; the
**forge** turns one case into one upatch.

```
inventory ──► advisories ──► triage ──► reachable? ──► case ──► forge ──► observe ──► enforce
(targets)     (OSV)          (model)    (modules)      (model,   (blue, red,  (staged)    (after 300 calls
                                                        checked   sandbox)                 or approval)
                                                        against
                                                        the fix)
```

Every step that a model takes is followed by one that runs code: a case is
checked against the fixed release, a candidate against the sandbox, a
staged upatch against a live process.

## The scan: from what targets run to staged upatches

The operator service runs a pass every so often (set in the dashboard) and
whenever "Scan now" is pressed. One pass does this:

1. **Inventory.** A process started with `DEPEND_SHIRUDO_INVENTORY_DIR` writes
   its installed packages there, and which of them it has imported.
   `depend-shirudo inventory` prints the same for the current interpreter.
2. **Watch.** The pass asks OSV about those package versions (names and
   versions only leave the machine) and keeps what it has not seen before
   (`scan/state.json`). A vulnerability listed under several ids (GHSA,
   PYSEC, CVE) counts once. Packages no process imported are skipped unless
   the `include_unloaded` option.
3. **Triage.** A model reads the advisory and the upstream fix (fetched
   from the github.com commit or pull-request links in the advisory) and
   answers `guard` or `unsure` (both go on to a build, which settles it by running code) with one target function, or `upgrade_only` when it is sure no single function can do it.
4. **Build the case.** The vulnerable release and the fixed one are
   installed into the case directory by `pip` in a container. A model
   writes `oracle.py`; the harness runs it against both releases. Every
   exploit must work on the vulnerable release and not on the fixed one,
   and every ordinary input must behave the same on both. An oracle that
   disagrees with the fix goes back with what was observed, four tries.
   The model is also told how the application reaches the function, when
   source triage found a route, and has to say which exploit tests what:
   see [Protection in part](#protection-in-part).
5. **Forge**, as above.
6. **Stage.** An accepted candidate is added to the tree in **observe
   mode**, selected for exactly that package version and pinned to the
   target's source file. The tree is signed with the operator's key.

An observe-mode upatch refuses nothing: where it would raise `Blocked` it
emits `upatch_would_block` and the call goes through. The service makes it
enforce once enough real calls have been observed (300, and 15 minutes at least, unless changed). A
person can do so sooner with the button next to it in the dashboard, or
withdraw it. With the setting left empty nothing enforces until that button
is pressed.

The pass runs in two parallel phases: triage (verdicts
are kept in `triage_cache.json` and not paid for twice), then builds
(as many at once as the dashboard's setting allows). Before building:

- a target in a module no process has imported, and none can import later,
  waits (`target_not_loaded`); it is looked at again every pass. Whether a
  module can be imported later is read off the release's own source
  (`domain/imports.py`): an import inside a function of a loaded module, or
  a plug-in the package lists and imports when asked, loads when that line
  runs. Such a target is built like any other, and its upatch waits in the
  process until the module is imported;
- source triage, for services that sent their source: a target that no
  application reaches waits too (`not_reachable`); see below;
- advisories that name the same function become one case and one upatch.

Running unattended:

- The setting "model calls per pass" ends a pass after that many calls. If the account's
  usage limit is reached the pass also ends at once. Either way unfinished
  work is tried again next pass; nothing is recorded as failed.
- A staged upatch enforces by itself once the function it guards was called
  often enough while it was observed: 300 real calls over all processes, and
  no less than 15 minutes. Both are settings. The calls are what decides; the
  minutes only keep a burst of a few seconds from being enough. **A upatch
  that is never called keeps observing**, for as long as that lasts. That
  includes one that waits for a module nobody has imported: the first calls
  after the import are observed, not refused.
- Which of the two is asked for can be chosen: both (the default), the calls
  alone, or the time alone. **By time alone a upatch that was never called
  enforces as well**, without having been tested on a single call. The
  settings say so where it is chosen, the upatch's row says so while it waits,
  and a notice says so when it happens. The time runs only while some process
  has it loaded, so one whose module is not imported still waits.
- Why 300: when none of n calls would have been refused, fewer than 3/n of
  calls like them would be, with 95% confidence (the rule of three). 300 says
  1 in 100, 3,000 says 1 in 1,000. It is about calls like those seen. The
  same request 300 times is one observation, which the count cannot know.
- The clock and the count start with the first report that a process runs
  exactly that payload, not when it was staged. A further copy of a service
  adds its calls; the calls of a copy that is gone still count. When every
  copy is gone both start over. None may report that it failed to load the
  upatch or tripped its circuit breaker. A target from before calls were
  counted reports none. Choose manual approval to require a person to approve each upatch.
- One call a upatch would have refused while it was observed, or on which it
  failed by itself, **holds** it: it no longer enforces by itself. From outside, an attack and a false positive
  look the same, so a person has to say which it was. The dashboard shows the
  hold and the number of calls; the events panel has the reason of each. Three
  ways out: *Enforce* (they were attacks), *Withdraw* (the upatch is wrong), or
  *Observe again*, which sets those calls aside and starts the period over;
  one more call holds it again. A hold outlives a restart of the service and
  of the operator. It works on what processes report: a call refused in the
  last seconds before the period ends, or in a process that died before it
  reported, is not seen.

An observation needs a matching replica that reported within the last 60 seconds.
Calls recorded while replicas were online remain counted while observation
continues. A stale inventory cannot add new calls. If the last observer trips
its breaker, the operator still records the notice and keeps a hold when the
report contains faults. For automatic withdrawal, both the failed and the
running processes must have reported within the same 90-second window.

### After it enforces

- **A upatch that does not work is withdrawn by itself.** Failing by itself
  means that its own code raised: not a refusal, not an exception of the
  original function, not one it raises with a `raise` statement. Each process
  takes it out at 3 such calls within a minute if they are at least a tenth
  of the calls in that minute. When half of the processes that report it have
  done so, the operator deletes it from the tree. Every process unloads it on
  its next pass, and one that starts later never loads it. It is not staged
  again by itself.
- **Refusals never withdraw anything**, however many there are. Blocked
  attacks and wrongly refused requests count the same, so an attacker could
  switch the protection off by attacking. They make a [notice](operate.md#notices).
- **What cannot be told apart**: whether an input that makes the upatch fail
  comes from an attacker or a customer. Somebody who knows such an input and
  sends it as a tenth or more of the calls, to half of the processes, gets
  the upatch withdrawn. On a function that is hardly ever called that takes
  three requests. Below that share only their own requests fail.

Each advisory ends as one of: `staged_observe`, `accepted` (no tree to publish to),
`not_covered` (a upatch guards the same function, but no exploit was tested
for this advisory), `not_accepted`, `target_insufficient`, `upgrade_only`, `no_fix_released`,
`build_failed` (recorded), or `error`, `target_not_loaded` and
`not_reachable` (not recorded: looked at again).
A pass always runs in the sandbox: its oracles are written by a model.

### Keeping the cost down

Three things a pass does so as not to pay a model for what it can know
more cheaply. None of them changes which upatches are built.

- **The fix says where the bug is.** Before triage, the pass reads which
  files the upstream fix changes. If every one of them belongs to a module
  no process imported and none can import later, the finding waits
  (`target_not_loaded`) without a model call; triage would only have come
  to the same end. When the module is imported after all, triage runs.
- **Reading costs less than writing.** Triage, source triage and scouting
  read and judge; they are asked for with the least effort the model has.
  Writing a upatch and writing an oracle keep the effort set in the
  dashboard. Thought is paid for as output, and output is most of the bill.
- **One question for a package, not one per advisory.** Source triage
  sends the application's source, which is the long part of its prompt.
  Advisories of the same package are asked about together, eight to a
  call, so the source goes out once per call. An advisory the model leaves
  out of its answer counts as unsure, never as unreachable.

### Beside the original: what a upatch changes inside

The oracle judges what the application sees. An accepted candidate is also
compared with the original function itself, and the outcome is kept in
`out/report.json` (`shape` per round, `comparison`) and named in the scan's
result. It is a record: it rejects no candidate and is no condition for
enforcing.

- **The form**, read off the source (`domain/shape.py`): does the upatch only
  refuse or `return original(...)` with its own parameters unchanged, or does
  it rewrite something? This is a reading by simple rules, not a proof. Calls
  it does not follow, such as `fp.read(4)`, are listed as `unread`.
- **The comparison** (`infrastructure/compare.py`): on every ordinary input
  known, each call of the target is tried three times from the same memory, in
  forked copies of the process: the original, the original again, the upatch.
  The answer, the type of the exception and the state of the arguments must be
  the same. Where the original differs from itself the call is `unsteady` and
  says nothing.

A call that would write a file, use the network or start a program is stopped
before it does, and counted as `unsafe`: not compared. The same goes for a
process that holds an open connection. A difference is not always a mistake;
the fix itself may answer in another way. It says only what inputs were tried,
so "same" is never "proved the same".

### Neighbours: upatches are loaded together

A upatch is written for one function and tested through that function's
own inputs. A service loads all of them at once, and other code calls the
same function: a guard on `ImageFile.load` that is right for its own
advisory can refuse an image that the PNG reader loads perfectly well. The
red team, when it still called functions directly, measured exactly that: every ordinary input it found broken was
broken by a upatch on a different function than the one being tested.

So a case's neighbours are the other cases of the same package and
version, and the forge checks both directions:

- **A candidate must not change its neighbours.** Each neighbour's ordinary
  inputs are run through the neighbour's own oracle with the candidate
  loaded. A change sends the candidate back to the blue side, which is told
  how many ordinary calls of which other function it changed, never the
  inputs.
- **An accepted neighbour must not change this case.** This case's ordinary
  inputs are run with each neighbour's accepted upatch loaded. A change is
  no fault of this case's candidate; it is reported as a conflict with the
  neighbour's upatch (in the log, the case's report and the dashboard's case
  page) and the neighbour is not re-forged automatically.

A neighbour's ordinary inputs are its oracle's own and those the red side
found while it was forged. The second kind matter most: they were chosen to
look suspicious and be harmless.

The dashboard's Tools has a neighbour check that runs the first check on
every accepted upatch at once, in the sandbox only. It names the upatches
that change a neighbour and changes nothing.

Only cases that exist can object. A function that no advisory has named has
no case, and its ordinary inputs are not checked.

### Source triage

The ordinary triage knows which modules a process imported and nothing
about what the application does with them. Most advisories for a loaded
module are still out of an attacker's reach: the application never calls
that function, or calls it only with values of its own.

A service started with `DEPEND_SHIRUDO_SEND_SOURCE=1` includes its own source
in its reports. For such a service the pass asks one more question before
building, with one model call per advisory and application source: is
there a path from input an attacker controls, through this application,
into the function? The model answers `reachable` (with the entry point
and the route), `unreachable`, or `unsure`.

- Built: `reachable` and `unsure`. As everywhere in triage, doubt costs a
  build and nothing else.
- Not built: `unreachable` for every service that imports the module. The
  advisory is shown as `not_reachable`. Nothing is recorded: when the
  application's source changes, its digest changes and the question is
  asked again; while it does not, the kept answer costs nothing.
- A service that imports the module and sent no source is not guessed
  at. The advisory is built, as without source triage.
- An answer about source that was sent incomplete (over 300,000
  characters) is never `unreachable`.

What it saves is the case and the forge, which are most of a pass. What it
risks: a wrong `unreachable` leaves a reachable function without a upatch.
The model does not see the dependency's source, only the application's,
and judges the library's internals from what it knows of them.

Before a case is built, two checks that cost no model call: the function
triage named must be in a module some process imported, and it must exist
and be a Python function in the installed release. Builds run in order of
promise: `guard` verdicts before `unsure` ones, and functions that close
several advisories first, because a pass may use up its budget before the
end of the list.

## Protection in part

A upatch can hold against everything it was tested with and still leave
open a way in that nobody tried. What was not tested is written down as the
upatch's `coverage`, and a upatch with a gap is shown as protection in
part. Three things count as a gap:

- **An advisory.** Advisories that name one function share one upatch. When
  the oracle has no exploit for one of them, that advisory ends as
  `not_covered`, and the tree does not list it among what the upatch fixes.
- **A route.** Source triage names the ways an application reaches the
  function. A route that no exploit follows is a gap.
- **An attempt.** An attack that hangs or crashes the call with and without
  the upatch, when nothing says whether that is this vulnerability: there is
  no fixed release to compare with, or the call had left the function and
  was held up elsewhere.

The oracle's author says in `COVERS` which exploit is for which advisory and
route. A missing one is asked for once more; after that the upatch is built
with the gap on record, because a guard in part is better than none. That
each exploit works was measured. That it is for the name it is given to is
the model's word. An application that sent no source has no known routes,
so no route can be reported missing for it.

The dashboard counts an advisory as protected on a replica only if that
replica runs the upatch, the upatch enforces, and nothing is on record as
untested. One that only observes is counted apart. A upatch with no
`coverage` (made before this was recorded, or written by hand) is shown as
in part. None of this holds a upatch back: it is staged and starts to
enforce like any other.

## The forge: one case, one upatch

The forge is what a pass runs for each case it built. Its report is on the
dashboard's page for the case: the oracle, the fix, the candidate, and what
happened in each round.

The forge
and `attack` need Claude API credentials and `pip install
'depend-shirudo-op[api]'` for the Claude API backend. The harness decides every claim by running it; every
run is in a container with no network, a read-only root, no capabilities
and an unprivileged user.

The forge has two loops. The one described first is what the published patches
were made with and what runs by default (`flow = "last"`). The other is
[at the end of this section](#the-loop-that-keeps-the-best-candidate).

`forge` has four stages:

1. **Scout.** Before any candidate exists, the red model attacks the
   unpatched target. Exploit variants that work, and ordinary inputs that
   behave the same on two unpatched runs, become a hidden corpus. It is
   kept with the case.
2. **Black box.** Each candidate is replayed against the hidden corpus,
   then probed by the red model without its source (the option `blind_rounds`,
   default 1).
3. **White box.** The red model reads the candidate. Only these rounds
   count: a candidate is accepted after the red side fails
   `clean_rounds` times in a row (2).

4. **Exam.** A candidate that would now be accepted first sits one exam:
   exploits and ordinary inputs from an examiner who is shown the
   advisory, the source and the oracle, and never the candidate or any
   feedback on it. It is the only test in the forge that the candidate was
   not shaped by. The score of that first sitting is kept in the report
   (`exam`: how many unseen exploits it stopped, how many ordinary inputs
   it left alone) and shown with the case. A candidate that passes is
   accepted. What a candidate fails joins the hidden corpus and goes back
   to the blue side as counts; the next candidate must pass it as known
   payloads and is not examined again, because a second sitting would no
   longer be unseen. One model call per function that gets this far.

Stopping an exploit is not enough: it has to be refused the way the fixed
release refuses it. Every exploit the forge holds is also run on the fixed
release. Where that release answers it with an exception, callers were
written to handle that exception, so a candidate must raise the same type
(`Blocked(reason, instead=ThatError(...))`, see [formats](formats.md)); a
bare refusal there counts as a failure (`unlike_the_fix`) and goes back to
the blue side. What counts is the exception the application sees, and other
code of the package may stand in between: Pillow's `Image.open` catches a
`SyntaxError` from a file plugin and raises `UnidentifiedImageError`. So on
such a failure the forge finds out by trying, in the sandbox and without a
model, which exception raised by the target arrives as the wanted one, and
tells the blue side its name, for a withheld input as well: it says nothing
about the input. Which input asks for it stays unknown to the blue side, and
mostly does not matter: the forge also tries the candidate with that one
exception in all its refusals, and says so when that passes everything. A fix that does not raise asks for nothing more. Without
this a upatch for "an uncaught exception takes the request down" only
swaps one uncaught exception for another.

A red side that proposes nothing also fails to break a candidate. A
white-box round in which it tried fewer than three new inputs counts only
if the candidate has `min_evidence` tests behind it (8): exploits
from the hidden corpus that it stops, plus red attempts made against this
very candidate. A candidate that held without that much behind it ends as
`not_accepted`, with the reason.

The pass runs the forge with no black-box model round: replaying the hidden
corpus is the black-box test, and the extra round cost a model call per
candidate.

The blue model gets the bug, not the scoring:

| Blue sees | Blue does not see |
| --- | --- |
| advisory, target name, the vulnerable source file, the route the application has into it | `setup` (the fixtures) |
| `EXPLOITS`, `PAYLOAD_DESCRIPTION`, `invoke` | `exploited`, `side_effect` (the judging) |
| about 70% of `BENIGN` | the other 30%, used only to judge |
| the upatch rules and limits | the hidden corpus, and anything the red side tried |
| | `hostile` (which inputs count as attack attempts) |
| its previous candidate and the feedback on it | earlier candidates |

Feedback follows one rule. A failure on something blue was shown is named
("known exploit #2 still works"). A failure on anything it was not shown
is never the input. Blue gets the kind of failure, a count, the red side's
few words on each input ("an empty attribute name"; dropped if they quote
the payload), and how many of them its previous candidate failed too.

When the case has a fixed release (every case the scan builds does), that
release is the reference for both sides. Blue and red read the upstream
fix. A red "exploit" that also works on the fixed release is not this
vulnerability and is discarded; a red "ordinary input" the fixed release
itself changes is not ordinary.

A call that hangs (more than two seconds) or takes the process with it never
gets as far as the oracle. It counts as an exploit when the fixed release
comes back from the same input unharmed and within half that time. That
holds for the oracle's own exploits, the scout's, the red side's and the
examiner's. Until December 2026 such attempts were discarded as "not an
exploit", so a upatch that left a hang open could be accepted.

One kind of hang does not count. The fixed release is often several versions
on, and may be quick for a reason that has nothing to do with the fix. So
the harness looks at where a call is while it runs. If it entered the target,
left it, and spent the second half of its time elsewhere, the attempt is
`unsettled`: blue is not asked to stop it, nobody calls it stopped, and it
goes on record as a gap in the coverage.

A crash counts only if it happens again. A process can die for a reason that
is not the input, so a call that crashed is made up to three more times. One
more crash settles it. If there is none, what the last call did is what
counts, and a red attempt that is not a finding by that is `unsettled` as
well, not discarded: a fault in memory does not show every time.

The harness also records whether a call
entered the target function: a confirmed exploit that never does ends the
run as `target_insufficient`, because no upatch on that function can stop
it. Gate and install errors are passed on as they are.
Counts converge more slowly than examples, so a run has 10 rounds.

### The loop that keeps the best candidate

`flow = "best"` (`application/keep_best.py`) runs the same steps with four
differences. It has been tested with scripted answers only. Whether it needs
fewer rounds than the first loop is not measured.

- **The best candidate is the start.** Blue improves the best candidate so
  far, not the last one. A candidate that fails a check the best one passes
  never replaces it. Blue also gets one line on each earlier candidate, told by
  the same rule as all feedback. After three candidates in a row without
  progress it is asked for another approach.
- **There is no exam.** Red's clean rounds in a row (2) are the last test, so a
  round counts only if it brought at least three exploits that work on the
  unpatched function and three ordinary inputs, confirmed by the harness and
  not used on this candidate before. The same attacks sent twice are one round.
  The minimum replaces what the exam did for false alarms: in 11 of the 23
  accepted runs of December 2026 the two clean rounds brought no new ordinary
  input at all, and only the scout's and the exam's were tried.
- **Shared tools** (`domain/toolbox.py`, `application/tools.py`):

  | Tool | Blue | Red | What it does |
  | --- | --- | --- | --- |
  | `check_patch` | yes | | does the gate take it, and can it do more than refuse |
  | `run_inputs` | up to 10 of its own | yes | the call without and with the candidate; blue is not told what counts as an exploit |
  | `compare_calls` | public ordinary inputs | | is the answer the original's, inside the program |
  | `history` | earlier candidates | its own attempts | |

  The program uses them at fixed points; no model calls one by itself. Each use
  is a line in `out/tools.jsonl`: role, tool, a digest of what was given,
  result in a few words, seconds. No input is written there.
  The [read-only model tool prototype](model-tools.zh-TW.md) summarizes
  completed checks for different providers. It is separate from the live loop.
- **A check on what blue is sent** (`domain/secrecy.py`). Every text for blue is
  searched for the strings of withheld inputs. One that is found stops the run
  (`secret_leaked`). Strings shorter than eight characters would be found in
  any text and are not searched for.

What the unpatched function and the fixed release do with an input is
remembered within a run, in both loops (`application/originals.py`). An
accepted candidate is tried on everything known once more with nothing
remembered.

`prompts = "v2"` selects the second version of the system prompts
(`infrastructure/models/prompts/`), with either loop. Its effect is not
measured, so `v1` is the default.


An oracle may define `hostile(ctx, payload)`: true for an input that is an
attack attempt whether or not it succeeds. Refusing such an input is never
a false positive. The Claude Code backend runs the models through the
`claude` CLI and its login instead of an API key.

The forge never signs or publishes. It writes a candidate and a report,
and prints the `tree add` command for a person to run after reading it.

A case is a directory with `case.json` and an operator-written `oracle.py`
that builds fixtures and says what counts as exploited; see
`tests/fixtures/forge_case/` (a toy), or any directory under
`.depend-shirudo/scan/cases/` (written by the pipeline).
