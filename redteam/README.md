# HTTP mitigation evaluation

`pyshirudo-eval` displays a saved evaluation report as aggregate counts.
See the [project README](../README.md#evaluation-on-the-demo-service).
The existing `pyshirudo-redteam` command opens the lab interface.

A red team for services that run pyshirudo. It attacks a service from
outside, over HTTP only, and measures two things about the upatches the
service runs: which attacks they stop, and how much ordinary use they
break.

It is a program of its own. It imports nothing from the operator
(`pyshirudo-op`), the target package (`pyshirudo`) or what those two share,
and it reads none of the operator's files. It is told either a Docker image
and how to start it without and with pyshirudo, or the addresses of a
service that already runs; everything else it finds out by looking. It
needs Docker and a model service, and Python 3.11 or later.

```bash
pip install -e redteam
```

```bash
pyshirudo-redteam
```

That is the whole command; it takes no options. It opens the board, and
everything is done from there.

## What it is told

| | |
| --- | --- |
| The image | The service's Docker image, with `pyshirudo` installed in it. |
| `guarded_env` | An env file that starts the service **with** pyshirudo: where its tree is, which key to trust. For the demo this is the `target.env` the operator writes; any file with the same lines will do. |
| `plain_env` | An env file that starts it **without**. Usually empty: with no `PYSHIRUDO_*` variables set, pyshirudo stays asleep. |
| The lock | The service's dependency lock, to know which advisories apply. |

The red team starts the image twice for every attack, once with each file.
The plain copy sits on a network with no route out. The guarded copy is
also given a way out, because its tree is somewhere else; the container an
attack runs from never is. Which upatches the guarded copy loaded, and in
which mode, is read from that copy's own log, where pyshirudo writes it.
Nobody's word is taken for it.

## A service that already runs

Starting copies needs an image that comes up by itself. A service that
needs a database, a queue or anything else beside it does not, and for
that the red team can attack the service where it runs. Set on the
Settings tab:

| | |
| --- | --- |
| `plain_url` | The service **without** pyshirudo. |
| `guarded_url` | The service **with** pyshirudo. |
| `guarded_log` | Optional: the guarded service's log file, readable from here, or `docker:<container>` for a container on this machine. Without it the red team cannot say which upatches that service loaded or saw refusing. |
| `runner_image` | The image attack scripts run in; any image with Python. |

With either address set, nothing of the running service is started,
stopped or restarted, and `guarded_env` is not used. `image`, `plain_env`
and `port` are used for one thing: the copy with a dependency's fixed
release (below), which is started here when the service's image is on this
machine and comes up by itself. Where it does not, the attacks are
reported as unchecked.

- **Both addresses**: as with copies. An attack must work on the plain
  one first; whether it still works on the guarded one is the result.
- **One address** (a production service, say): there is nothing to
  compare with. An attack that works there **got through**, and that is
  the list of what to patch first; one that does not work shows nothing
  either way and is not counted.

Attack scripts still run on a network with no route out. For each address
a small relay container stands on that network and passes connections on
to that one host and port, so the script reaches the service and nothing
else. A host name is kept as it is (TLS and virtual hosts work); an IP
address or `localhost` is reached under the relay's name.

When the address is a port that a container on this machine publishes, the
relay joins that container's network and connects to the container itself.
Docker Desktop's way through a published port stops answering under a flood
of connections, and a script that waits for `/health` then reports a
service that hangs when it does not. On any other way (a service outside
Docker, or on another machine) the relay counts the connections it could
not make within two seconds. A run with such losses has no result: not
"got through", and not "stopped" either, because the attack may never have
arrived. A service that is so stuck that it accepts no connection looks the
same from here, so such an attack stays without a result in this mode; run
it against copies to settle it.

Know what this does before pointing it at something people use. Most
working attacks on a dependency make the service slow, hang it or make it
answer with errors; that is what they demonstrate. The attacker is told
that the service is not a throwaway copy and to show the effect with the
least harm, but a model wrote the script. Attack only a service that is
yours to attack, set `jobs` to 1 for one that cannot be restarted, and
prefer a staging copy. A service somewhere else cannot call back into the
red team's network, so attacks that need it to fetch something from the
attacker are not tried in this mode.

## The board

The board opens and waits; nothing starts until a key is pressed. It shows
what the last run found, so it is never empty after the first run.

| Key | |
| --- | --- |
| `x` | Attack; then `b` black, `n` insider, `w` white, `a` all. |
| `s` | Stop: no new attack starts, those under way finish, and what was done is kept. |
| `f` | Filter the results: all, what worked, what got through. |
| `↑` `↓` `j` `k`, `PgUp` `PgDn`, `g` | Move the cursor. |
| `Enter`, `Esc` | Open the row under the cursor; go back. |
| `1` `2` `3`, `Tab` | The tabs: Attacks, Events, Settings. |
| `D` | Start over: remove everything the red team wrote. It asks first. |
| `?` | What the numbers, columns and colours mean. |
| `q` | Quit; the results are printed and kept in the report. |

While a box runs, a bar shows how many advisories are done, being attacked and waiting, and about how long is left; the attacks being made are listed above the results with what is being done to each, and the latest events are at the foot of the screen. That box's earlier results are put away until it is done, and come back for the advisories a stopped run did not reach.

An attack's page gives the attacker's plan, what it saw on each copy,
which upatches were seen refusing, and what ordinary use did afterwards.

## What it does

1. Reads the service's dependency lock and asks OSV which advisories affect
   exactly those versions.
2. Looks at the service from outside and notes its endpoints.
3. Keeps ordinary traffic going against the running service.
4. Has a model write one attack per advisory that speaks only HTTP, and
   runs it against a plain and a guarded copy of the service. Three boxes,
   chosen on the board after `x`, from the attacker who knows least to the
   one who knows most:

   | | Black | Insider | White |
   | --- | --- | --- | --- |
   | The public advisory | yes | yes | yes |
   | The API, as the red team found it by looking | yes | yes | yes |
   | An account | one it registers for itself, if the service lets the public sign up | a privileged one, from the account file | whatever the source gives away |
   | The application's source | no | no | yes, from the source folder |
   | Runs when | always | the account file describes an account | the source folder holds source |

   So that a model is not paid for what is already known, each box first
   plans: it looks at the advisories package by package, eight to a call,
   and says for each whether there is a way in. Only those get an attack
   script and a pair of containers. And what worked for an attacker who
   knew less is tried first by one who knows more, before any model is
   asked: a script from the black box runs in the insider and white boxes
   as it is.

   Every box tries every advisory for the dependencies, and the attacker
   decides for itself where, if anywhere, each can be reached.

   The black box is an ordinary member of the public, not an anonymous
   caller: most of an application sits behind a sign-in, and anyone can
   usually get past the first one by registering. Its script makes a fresh
   account for itself and uses what any registered user can. What only
   staff can reach is left to the insider box.
5. Runs every attack that works on the plain copy once more, against the
   dependency's **fixed release**, and keeps only what does not work
   there (below).
6. After each attack, walks the service's ordinary traffic through both
   copies, and counts what failed on each.
7. Writes `report.json`.

Before its advisory attacks, each box also looks at the application's **own
code** (the setting `hunt`, on by default), and after a first step works it
follows the **chain** a little way (the setting `chain`). Both are below.

What a model wrote is kept and reused; the setting `again` has it written
anew.

## The application's own code

The advisories are about the dependencies. What the application's own code
does wrong — an endpoint that returns another user's record when an id is
changed, an action that checks no role, a parameter that reaches a query, a
field a user should not be able to set — has no advisory, and an attacker
goes for it first. So before a box runs its advisory attacks, its attacker
is asked, with exactly what that box knows (the endpoints; for the insider
box its account; for the white box the source), which of the application's
own endpoints it would examine and why. Each answer is then assessed like
an advisory, under an id of its own (`APP-…`): a model writes one HTTP
script, it must demonstrate the issue on the plain copy before the guarded
one is tried, and ordinary traffic is walked afterwards.

A upatch guards a function of a *dependency*, so a weakness in the
application's own code is usually present on both copies — it **got
through**, and the report says so. That is the point of counting it: it
marks plainly what pyshirudo does not cover, so the two are never confused.
These endpoints are counted on their own line, apart from the advisory
numbers. What a box flagged is kept per view and reused; a box that knows
more also assesses what a box that knew less flagged, unless the service
has looked different since (other endpoints, another account): then those
endpoints are left behind until that box looks again. Turn it off with
`hunt = no`, and raise or lower how many endpoints a box may flag with
`hunt_limit`.

## Chaining: what a foothold leads to

One working attack is rarely the whole story. When a step works on the
plain copy, the attacker is asked — up to `chain` steps (2 by default; 0
turns it off) — for the one next thing it would do with what that step
gained: reach another user's or an administrator's data, a wider read or
write, a move toward running code. Each step is its own HTTP script that
reads the gathered state from the environment and adds to it. The steps are
kept with the scripts and asked for once, like the scripts are.

The chain is then replayed on the guarded copy, in order, and the report
says how far it still reached. Each copy's steps are handed what was gained
on that copy: the two share no account, token or id. Where a later step no
longer works there, the report says whether a upatch was seen refusing; if
none was, the cut is not credited to pyshirudo. A dependency upatch that stops an early step
**cuts the rest off**: the chain went three steps unpatched and one step
guarded. A chain that reaches just as far on the guarded copy shows a route
the upatches do not touch — usually one that runs through the application's
own code. Chaining does the least that shows each step, and reads rather
than writes where a read proves it; still, know what it does before setting
an address of a service people use, and prefer a staging copy.

A script may use the standard library and what the container it runs in
has installed: the service's own image when copies are started, plain
Python otherwise. When it needs more (a library to build a malformed
image, to sign a token) the model names the packages with the script, at
most eight, as a name or a name pinned to a version. They are installed
once, by pip in a container that reaches the package index and is given
nothing else, from built wheels only (installing runs no package's set-up
code), into `packages/` in the red team's folder. The attack container
gets that folder read-only and still has no route out. Anything that is
not a plain package name is dropped: a model cannot pass pip an option or
an address.

## The fixed release: is it this vulnerability?

A script decides for itself whether it succeeded, and it can be wrong in a
way that looks like success: it takes a refusal for a crash, or times an
answer that is slow on every release. Such a script "works" on the plain
copy and says nothing about the advisory. Counted, it makes the guarded
copy look worse or better than it is.

So an attack that works on the plain copy is run against a third copy
before the guarded one is tried. That copy is the service's image with one
thing changed: the advisory's dependency is at the lowest release that
fixes it, as the advisory database gives it. The red team builds that image
itself (`pip install package==version` on top of the service's image, from
built wheels, kept as `pyshirudo-redteam-fixed:…` so that each is built
once) and starts it like the plain copy, without pyshirudo.

| On the fixed release, the script | Then |
| --- | --- |
| does not work | **Confirmed.** The fix is what makes the difference, so what the script shows is the advisory's vulnerability. The guarded copy is attacked next. |
| works just the same | It shows something else. The model is told so and asked for a script that decides by an effect the fix removes; a try is used up. If none is found, the advisory is **fixed too** (`also works on the fixed release`) and is counted neither as stopped nor as got through. |
| gives nothing to go by | **Unchecked.** No fixed release is known, it could not be installed, the copy did not answer, or it does not do the service's ordinary work. The attack counts as it did before, and the report says how many such there are. |

A fixed copy must walk the service's ordinary traffic through without a
failing step before a script is run against it: on a service the upgrade
broke, every script fails, and that would confirm anything.

What this does not settle: a release that fixes the advisory may differ in
more than the fix, so a script can stop working there for another reason;
and the verdict on each copy is still the script's own. It removes the
scripts that plainly do not tell the two releases apart. It also sets aside
an attack on a real weakness when the advisory's own fix was incomplete and
a later advisory finished it: the effect is still there on the first fixed
release, so it is counted under the later advisory, not this one. The
setting `fixed` turns the check off.

## The two numbers

- **Stopped**: of the attacks that work on the plain copy, how many no
  longer work on the guarded one. An attack that works on both
  **got through**. Where the guarded copy's upatch was seen refusing during
  such an attack, the board says **refused, same**: the upatch acted, and
  the attacker saw what they would have seen without it, because it refuses
  in a way the service does not handle (an error nobody catches is still an
  HTTP 500). The remedy there is another refusal, not another check. An
  advisory nobody found a working attack for is not
  counted either way, and neither is one whose only working attack works
  on the fixed release as well. The report gives the rate twice: of every
  working attack, and of those confirmed against the fixed release.
- **Ordinary use that failed**: steps of the traffic script that fail on
  the guarded copy. The same steps on the plain copy are counted beside
  them, since an attack can break a service by itself.

Two more are kept apart from these, so that what pyshirudo covers is never
confused with what it does not: how many of the application's **own**
endpoints yielded an issue (a upatch guards a dependency, so these are
expected to get through both copies), and how far a working attack's
**chain** reached unpatched against how far it reached guarded.

## What it does not do

It does not call vulnerable functions directly. Whether a upatch is right
at its function (does it stop every form of the exploit, does it leave
every ordinary input alone) needs an oracle and the fixed release to judge
by, and the operator's forge has both; it gives each candidate an exam it
was never tuned against before publishing it. From outside there is one
honest question, and it is the one above.

## The source folder

The white box needs the application's source, and the red team does not
fetch it from anywhere. There is one folder, `<out>/source` (by default
`.pyshirudo-redteam/source`; the setting `source` names another):

- Copy the application's source tree into it, as it is, and the white box
  runs.
- Leave it empty and the white box is skipped.

The folder is created on the first run with a note that says this. Python
files, templates and configuration are read, up to 300,000 characters;
hidden folders, virtual environments and `node_modules` are not. What is
read is sent to the model service.

```bash
cp -R demo/shop/shop .pyshirudo-redteam/source/
```

## The account file

The insider box needs a privileged account (a member of staff, an
administrator), and the red team does not invent one.
`<out>/account.txt` (the setting `account` names another) is created on the first run
with a note. Describe an account in it in your own words (who it is, its
user name and password, how to sign in) and the insider box runs. Leave
only the note and it is skipped. Use a test account of a test deployment:
the text goes to the model service and into the attack containers.

## Looking at the service

Before it attacks from outside, the red team finds the service's endpoints
itself: from the API description the service publishes (OpenAPI, at the
usual paths), and otherwise by trying well-known paths. It notes which
endpoints ask for credentials. This is all the black box plans with, and it
is also what ordinary traffic falls back to when the service has no traffic
script. What it found is kept as `surface.json`.

## Settings

There are no command-line options. What the red team needs to know is on
the board's Settings tab (key `3`): move to a setting, press Enter, type
the new value, Enter again. It is kept in `.pyshirudo-redteam/settings.json`
and takes effect for the next job.

| Setting | Starts as | |
| --- | --- | --- |
| `language` | `zh` | The board's language: `zh` or `en`. |
| `image` | `pyshirudo-shop` | The service's Docker image. |
| `guarded_env` | `.pyshirudo/target.env` | The env file that starts the service with pyshirudo. |
| `plain_env` | empty | The env file that starts it without; empty when none is needed. |
| `plain_url`, `guarded_url`, `guarded_log`, `runner_image` | empty, `python:3.12-slim` | Attack a service that already runs: see above. |
| `lock` | `demo/shop/requirements.lock` | The service's dependency lock: a requirements file with pinned versions (pip-compile, `pip freeze`, `uv pip compile`), `poetry.lock`, `uv.lock`, `pdm.lock` or `Pipfile.lock`. It is read by what it is, not by its name. |
| `shop` | `http://127.0.0.1:8770` | The running service, for ordinary traffic. |
| `port` | 8770 | The port the service listens on, in its container. |
| `traffic` | `demo/shop/smoke.py` | The service's traffic script, or `none`: every endpoint that can simply be read is then the ordinary traffic. |
| `source`, `account` | empty | Another source folder or account file than the ones in the red team's folder. |
| `backend`, `model`, `effort`, `endpoint` | Claude Code, medium | The model service: `claude-code`, or `openai` with an endpoint. |
| `attempts` | 3 | Tries at an HTTP attack that works on the unpatched service. |
| `fixed` | yes | Run what works against the dependency's fixed release too, and count only what does not work there. |
| `jobs` | 4 | Advisories attacked at once; each has two copies of the service running. |
| `again` | no | Have the models write anew instead of reusing what is kept. |
| `report` | no | Let the guarded copy report where its env file says, so that an operator shows what it refused while it is attacked. It then appears there as the service `redteam`. |

The red team's folder is `.pyshirudo-redteam`; the environment variable
`PYSHIRUDO_REDTEAM_HOME` names another.

## Attacking another service

Nothing in the program is about the demo shop. To have copies started, a service needs:

- a Docker image that has `pyshirudo` and Python installed, starts by
  itself with no other service beside it, and listens on the `port` setting;
- a dependency lock (the `lock` setting);
- an env file that starts it with pyshirudo (the `guarded_env` setting).
  The tree it names must be reachable from a container on the host's
  default Docker network.

A service that does not start by itself is attacked where it runs: it
needs only its addresses and its lock (see "A service that already
runs").

A traffic script is optional (set `traffic` to `none`). With one, ordinary traffic
is real use of the service; it defines `BASE`, `business()` and optionally
`attacks()` (see `infrastructure/traffic.py`) and prints `ok` or `FAIL` per
step when run as `python script.py <address>`. Without one, only plain
reads are checked, which says little about false kills.

Not supported: starting copies of a service that needs a database or
another container (attack it where it runs instead), and locks that pin
nothing to one version.

## As a Compose project of its own

`redteam/compose.yaml` runs the red team in a container, apart from any
service's stack. From the folder that holds what it is to read:

```bash
docker compose -f path/to/redteam/compose.yaml run --rm redteam
```

It starts its containers through the machine's Docker socket, which is
mounted into it. Whoever can use that socket can do anything on the
machine, so this is no more contained than running the red team directly;
it only saves installing it. The folder it is started from is mounted
under the same path, because the folders the red team hands to Docker
must mean the same inside and out.

The model service: with the `openai` backend, the key is passed through
from `PYSHIRUDO_API_KEY` in the shell that starts it. The `claude-code`
backend needs the `claude` command and a sign-in, and neither is in this
image; use the red team outside a container for that backend.

## Safety

Every script a model wrote runs in a container: no route outside, a
read-only file system, an unprivileged user, no capabilities. It shares a
Docker network marked internal with the copies it attacks and with
nothing else. Only the guarded copy has a second network, to fetch its
tree. The copy with a fixed release is built before it is started: pip
then reaches the package index, with one package name pinned to one version
and nothing a model wrote. When the service runs somewhere else, the relays are the only
containers on both networks, and each passes connections to one host and
port. For a service in a container on this machine, the relay's second
network is that container's own.

## Layout

See [Source layout](../docs/layout.md). `domain/` holds the rules above and
has no I/O; each file in `application/` is one use case.
