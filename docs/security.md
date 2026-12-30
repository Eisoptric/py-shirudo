# Security model, and where it stops

## What is trusted, and for what

| | Trusted for | Not trusted for |
| --- | --- | --- |
| The signing key | Everything. Whoever holds it decides what code runs inside every process that trusts it. | |
| The root key | Everything, one step removed: it says which key signs. Keep it off the operator | |
| The operator host | Holding the signing key; running models' output in its sandbox | |
| A model | Proposing triage verdicts, oracles, upatches and attacks | Deciding anything. Each of its outputs is followed by a step that runs code. |
| The upstream fix | Being the reference for what the vulnerability is | Being a good change for a service that cannot take it yet |
| Where the tree is published, and the network | Availability | Integrity. A target verifies the signature and every payload's digest. |
| A target's report | Telling the operator what to work on | Anything about another target |
| The dashboard's user | Promoting, withdrawing, changing model settings | Admin sessions and the private admin token grant full control. Guest sessions have read-only access. |

## What a upatch is

A check in front of one Python function, inside the application. It is a
mitigation until the dependency is upgraded, not a boundary: code that
already runs in the process can undo it.

## What each mechanism does not cover

**The engine**

- Only pure-Python functions reachable by name. No C extensions, no
  functions defined inside other functions.
- Calls already in progress finish on the old code.
- A module imported after a upatch arrives is patched on the next pass, not
  at import.
- Calls are counted without a lock: threads may lose a few, so the count is
  never too high.
- One upatch per function. A second one for the same target waits.
- Observe mode works for functions and coroutines, not for generators. If
  a upatch passes `original` on as a value instead of calling it, a
  would-be refusal runs the original a second time.
- In observe mode a call never fails because the upatch does: whatever
  goes wrong in its own code, the caller gets the original's answer. Three
  things remain. A upatch that hangs holds the call up. One that has already
  changed something (read from a stream, closed it) before it failed leaves
  that changed for the original. And a upatch that repeats the fixed
  function's body and refuses with the library's own exception, through a
  plain `raise`, does refuse: that is not told apart from what the function
  raises for ordinary bad input, and is not counted.
- Every Python process that has the variables set starts an engine,
  including one-off commands run in a service's container, unless
  `DEPEND_SHIRUDO_ONLY` names the processes it is meant for.

**Source triage**

- Off unless a service sets `DEPEND_SHIRUDO_SEND_SOURCE`. With it, the
  service's own source leaves the process, is stored by the operator, and
  is sent to the operator's model service.
- A function judged unreachable gets no upatch. That judgement is a
  model's, made without the dependency's source. It is strict by
  instruction (doubt means build) and is asked again when the source
  changes, but a wrong "unreachable" leaves a reachable function
  unguarded. The dashboard's source triage report lists every such judgement for review.

**Trust and delivery**

- Rollback protection of the tree lives in memory: a restarted process
  accepts any validly signed generation, including an older one.
- Whoever serves the tree can withhold updates. Nothing expires.
- The signing key can be replaced: see [Keys](#keys). A process that restarts
  with its old settings has forgotten which key was replaced, unless it has
  `DEPEND_SHIRUDO_STATE_DIR` or the new `DEPEND_SHIRUDO_KEYS_EPOCH`. Until it reads the
  current key list, whoever serves the tree and holds the old key could
  serve it the old list and a tree of their own.
- The root key cannot be replaced from the dashboard. If it leaks, make a new
  installation and give every service its settings.
- Registry access is anonymous only.
- `mldsa.py` is checked against signatures made by OpenSSL 3.5 and 4.1, not
  against the NIST ACVP vectors.
- A upatch describes a vulnerability the service still has. Where the tree
  is published does not have to be trusted, but it should not be public.

### Keys

A new installation has two keys. Targets are given the public half of the
**root key**. It signs one thing: the key list (`keys.json`), which names the
key that signs trees and has a number, the epoch. The **signing key** signs
trees and stays with the operator.

*Replace the signing key* in the settings makes a new one, signs a list with
the next epoch and signs the tree again. A running process takes the list on
its next pass, in seconds. It keeps every loaded upatch while it does so. From
then on it refuses a tree signed by the old key and a list with a lower epoch,
and the tree's generation starts over, so that a high number the old key may
have signed blocks nothing.

- Move `keys/root_key.pem` off the operator after the first start. Without it
  there, somebody who takes over the operator gets a signing key that can be
  revoked. With it there, they get everything. For a replacement put it back,
  or point `DEPEND_SHIRUDO_OP_ROOT_KEY` at it.
- After a replacement give services the new `target.env` when they are next
  deployed: it has the epoch below which they accept nothing.
- An installation from before this has one key that targets trust directly.
  The first replacement turns it into the root key. That is for routine
  replacement: a leaked key of that kind can sign key lists too.
- Targets of v0.1.0 do not know key lists. They accept no tree of a new
  installation, and none of an older one after its first replacement.

**The pipeline**

- It handles disclosed advisories that have a fixed release. With no fix
  there is nothing to check an oracle against, and it stops.
- A result is only as good as the oracle. The oracle is written by a model
  and checked against the two releases; an oracle that agrees with the fix
  on the examples it wrote can still be wrong elsewhere.
- The upstream fix is the reference. A fix that also changes ordinary
  behaviour makes ordinary inputs fail validation, and the case is not
  built.
- The forge's verdict comes from a harness that shares a process tree with
  the candidate. The sandbox contains the candidate; it does not make the
  verdict tamper-proof.
- A candidate is accepted when the red side fails to break it. A red side
  that tries little also fails to break it, so a round in which it tried
  fewer than three new inputs counts only once the candidate has eight
  tests behind it (hidden exploits it stops, plus attempts made against
  it). Eight is a floor, not a measure of how hard it was attacked.
- Triage rarely says `upgrade_only` since it was told to build when unsure.
  What filters is module reachability, a check that the named function
  exists and is Python in the installed release, and failed builds. The
  first two cost no model call; the last does.
- Overhead is measured and reported. Nothing is refused for being slow.
- The forge sends the target's source and the fix with every call. They
  are sent as a prefix that is the same from call to call, and the Claude
  API backend marks it for caching; that backend has not been run live, so
  the saving is not measured. The other backends cache whatever their
  service caches by itself.

**Running unattended**

- A new installation runs unattended to the end: a upatch is generated,
  tested, signed, observed for 300 real calls and at least 15 minutes, and then enforces. The case for
  that default is the cost of undoing it. Withdrawal is one signed operation
  that every process applies within seconds, with no rebuild and no restart.
  Noticing one that refuses ordinary requests is left to people, who are told.
- Automatic promotion stops at the first call a upatch would have refused
  while it was observed, until a person decides. That finds a upatch that is
  too
  strict only if the observed traffic shows it. A upatch that no call reached
  never enforces by itself, unless the operator was set to go by time
  alone, so it protects nothing until a person presses
  Enforce. Nothing covers a false positive that
  first comes up after that. A upatch that fails by itself is
  withdrawn: see [After it enforces](pipeline.md#after-it-enforces), also for how
  an attacker could bring that about.
- A process that reports, or whoever holds the report token, can say that a
  upatch failed and so have it withdrawn, or that it was called often enough.
  All targets share one token.
- Anyone who can send an attack during the observation period can keep a
  upatch from enforcing by itself, since that call holds it. The service then
  stays as exposed as it was until a person presses Enforce.
- The operator holds the signing key so that it can run unattended.
  Whoever controls the operator, or the models it calls, can publish to
  every process that trusts that key.
- A target's report decides which packages the operator looks up and
  installs in its sandbox. A hostile target can waste the operator's model
  budget.
- The stored API key and the webhook URL are protected by file permissions
  only. A notice tells the webhook's service which upatch, and so which
  vulnerability, this installation has.
- The operator binds to loopback. Dashboard requests require an authorized session or the private admin token. Only administrators may change application state. Never expose demo accounts outside the local machine.
  The dashboard marker on writes is an extra browser check. Targets get a separate
  shared report token. A report token holder can impersonate a reporting instance.
- Docker Desktop uses a separate target-only HTTPS listener on loopback.
  The generated profile pins its self-signed certificate for that connection.
  The target bypasses proxy settings for this endpoint and refuses redirects.
  Never distribute the TLS private key. See [rotation and enrollment](../deploy/README.md#docker-desktop-on-macos).
- Only direct reports may include application source. Reports omit command-line
  arguments. Inventory, paths, package names, model outputs, dashboard events
  and diagnostic logs can still be sensitive. Keep them in a private directory.
- Model keys are bound to the normalized base URL. Changing that URL clears the
  saved key unless a new one is supplied. Only the default OpenAI URL may use
  the fallback environment keys. Report and model requests require HTTPS
  outside loopback and do not follow redirects.
- New installations promote a upatch after 300 real calls and at least 15 minutes in observe mode. A person
  can be required for each one in the settings; a saved
  choice is kept. Restarting verifies an existing tree and checks the active
  public key. The target ignores the old unsigned environment flag.
- Keep the local data directory out of repositories and backups shared with
  other accounts. Use private vulnerability reporting as described in [SECURITY.md](../SECURITY.md).

**Not verified**

- The OpenAI-compatible backend is tested against a stand-in server, not a
  real provider, and the forge has not been run end to end through it.
- The Claude API backend has not been run live since the forge was split
  into three stages; the live runs used the Claude Code CLI.
- The deployment examples are experimental. Validate them separately in an isolated lab.
- `depend-shirudo attach <pid>` (PEP 768) needs CPython 3.14 or newer on both
  sides. It works for the same user in a default Linux container; macOS
  refuses it without root.
