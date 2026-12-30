# Formats and interfaces

What crosses the line between the operator and a target, and what the
pipeline reads and writes. All of it is small enough to read by hand.

## A upatch

A upatch is Python source: one top-level function with the target's exact
name and parameters. Two names are supplied when it is loaded.

```python
def read_user_file(base_dir, name):
    if ".." in name.split("/"):
        raise Blocked("path traversal in file name")
    return original(base_dir, name)
```

- `Blocked(reason)` refuses the call. The caller sees `UpatchBlocked`.
- `Blocked(reason, instead=SomeError("message"))` refuses it too, and the
  caller sees `SomeError`, with the refusal as its cause. This is for a fix
  that answers bad input with an exception: callers were written to handle
  that exception, and one they do not handle is an uncaught error, which for
  a crash is the bug itself. The upatch runs with the target module's own
  globals, so an exception that module imports or defines can be named as it
  is. The refusal is counted and reported either way; in observe mode nothing
  is raised.
- `original(...)` runs the function as it was.

The **gate** checks the source before anything is compiled. Imports are
allowed only inside the function and only from `re`, `string`, `math`,
`ipaddress`, `urllib.parse`, `posixpath`, `ntpath`, `unicodedata`, `html`,
`base64`, `binascii`, `json`. Not allowed: `eval`, `exec`, `compile`,
`open`, `getattr` and their relatives; any name or attribute starting with
two underscores; frame and code attributes; `str.format` and the same
operation under its other names; `global`, `nonlocal`, class definitions,
decorators, more than one statement at the top level. The gate is a lint
that keeps a upatch small and readable. It is not a sandbox.

Loading never executes the upatch as a module. The source is compiled, the
function's code object is taken out of the result, checked against the
target's signature (parameters, free variables, sync or async), and stored
into `function.__code__`. Every reference to the function runs the new
code on its next call; calls in progress finish on the old code.

## The tree

One JSON document lists everything a target should have loaded. It only
grows: a change publishes a new document, one generation higher, that
still holds every earlier operation.

```json
{"schema": 1, "tree_id": "scan", "generation": 3, "operations": [
  {"seq": 1, "op": "add", "id": "jinja2-ghsa-h5c8-rqwp-cp95",
   "target": "jinja2.filters:do_xmlattr",
   "payload_sha256": "5f5c…",
   "fixes": ["GHSA-h5c8-rqwp-cp95", "CVE-2024-22195"],
   "selector": {"dist": "jinja2", "specifier": "==3.1.2"},
   "source_sha256": "8840…",
   "mode": "observe"},
  {"seq": 2, "op": "add", "id": "jinja2-ghsa-h5c8-rqwp-cp95", "…": "…", "mode": "enforce"},
  {"seq": 3, "op": "delete", "id": "some-other-upatch"}]}
```

| Field | Meaning |
| --- | --- |
| `id` | the upatch. The last operation for an id wins. |
| `target` | `module:qualname` of the function |
| `payload_sha256` | digest of the upatch source: the tree pins every payload |
| `fixes` | the advisories it answers |
| `selector` | which processes it is for: `python`, `dist`, `specifier` |
| `source_sha256` | digest of the target's source file, so that a upatch is loaded only onto the code it was written for |
| `mode` | `observe`: record what would be refused. `enforce` (the default): refuse. |

A target refuses a tree whose `tree_id` changed, whose generation went
back, or that claims a generation it has already seen with other content.

### Where it is published

Files and a directory, the same wherever they are kept:

```
tree.json            the document
tree.json.sig        its signature: raw ML-DSA-87 (FIPS 204), 4627 bytes,
                     context string "pyshirudo-tree-v1"
keys.json            the key list, if there is one: which keys sign the tree
keys.json.sig        its signature by a trusted key, context string
                     "pyshirudo-keys-v1"
blobs/<sha256>.py    the payloads
```

A target reads them from a directory, from `<operator>/tree`, from any web
server or object store, or from an OCI registry (as an artifact of type
`application/vnd.pyshirudo.tree.v1+json`). Trusted keys are raw 2592-byte
public keys: `*.pub` files, or base64 text in `DEPEND_SHIRUDO_KEYS`. Without a key
list they sign the tree. With one only the keys it names do:

```json
{"schema": 1, "epoch": 2, "signers": ["<base64 raw public key>"]}
```

A process takes a list only if a trusted key signed it and its `epoch` is
higher than that of the list it has. See [Keys](security.md#keys).

## A report

What a process tells the operator. Sent by HTTP (`POST /v1/reports`, bearer
token) or written to the process's log.

```json
{"schema": 1, "service": "checkout", "version": "v7", "host": "pod-abc",
 "instance": "pod-abc-1", "pid": 1, "python": "3.12.16", "started": 1795717229.2,
 "packages": [{"name": "jinja2", "version": "3.1.2", "loaded": true,
               "modules": ["jinja2", "jinja2.filters", "…"],
               "requires": ["markupsafe"]}],
 "upatches": {"generation": 17,
              "loaded": [{"id": "…", "target": "…", "payload_sha256": "…",
                          "mode": "enforce", "hits": 2}],
              "not_loaded": [{"id": "…", "payload_sha256": "…", "category": "not_selected"}]},
 "events": [{"seq": 7, "ts": 1795717300.1, "event": "upatch_blocked", "id": "…", "reason": "…"}]}
```

Only direct HTTP reports can include application source. The target must
also explicitly enable `DEPEND_SHIRUDO_SEND_SOURCE=1`. An example follows.

```json
"source": {"sha256": "…", "truncated": false,
           "files": {"shop/main.py": "…", "shop/catalog.py": "…"}}
```

The files go out in full until a report that carried them is known to have
left, again when the source changes, and once an hour; in between only
`{"sha256": "…"}`. The operator keeps each source under its digest and
uses it for [source triage](pipeline.md#source-triage). At most 300,000
characters are sent, 60,000 per file; `truncated` says that something was
left out.

`modules` is what makes reachability decidable: a vulnerable function in a
module no process imported is not worked on. `requires` gives the edges of
the dependency chain, so that an advisory in a package nobody chose
directly can be traced to the one that pulled it in. `calls` counts calls of
the guarded function, `hits` refusals, or would-be refusals in observe mode,
and `faults` the calls on which the upatch itself failed (also in `not_loaded`, for
one whose breaker tripped), all since it was
loaded in that mode. A new report goes out each time the calls have doubled.

### As log lines

Every line the engine writes is one JSON object on stderr with `ts`, `pid`,
`event` and, once started, `service`, `version`, `host`, `instance`. With
`DEPEND_SHIRUDO_REPORT=log` the report itself is written as lines too:

```
{"event": "report", "format": "inventory-v1", "report": 3, "part": 1, "parts": 2, "data": "{\"schema\":1,…", …}
{"event": "report", "format": "inventory-v1", "report": 3, "part": 2, "parts": 2, "data": "…}", …}
{"event": "heartbeat", …}
```

The target writes a changed inventory in parts of at most 6000 characters,
or a heartbeat once a minute. The collector forwards newline-separated
events to `POST /v1/logs`. Both ends filter events and drop unrecognized
fields. Only `inventory-v1` report chunks are accepted. Old chunks could
include arguments or source code. Start a new dedicated stream after upgrading
the target. The format marker is for compatibility. It cannot authenticate
a producer or inspect arbitrary fragments from an untrusted application.

### Events

| Event | When |
| --- | --- |
| `engine_started` | the engine began, with its source, verifier and report mode |
| `tree_accepted`, `tree_refused` | a new tree was verified, or was not (`category` says why) |
| `keys_accepted`, `keys_refused` | a new key list was accepted, or was not |
| `upatch_loaded`, `upatch_unloaded` | a function's code was swapped, or put back |
| `upatch_pending` | its module is not imported yet, or its function is taken |
| `upatch_refused` | it will not be loaded: not selected, source mismatch, gate, signature |
| `upatch_would_block`, `upatch_blocked` | it refused a call (observe, enforce) |
| `upatch_fault` | the upatch failed by itself; once per kind of exception (`category`). In observe mode the call got the original's answer |
| `report_failed`, `engine_error` | something on the engine's side failed; the application was not disturbed |

## A case

What the forge works from. The pipeline writes one per function; one can
also be written by hand.

```
<case>/case.json     id, target, fixes, advisory, package, version, where the
                     vulnerable and the fixed release are installed; from the
                     pipeline also the merged `advisories`, `reached_by` (the
                     routes source triage found) and `coverage`
<case>/oracle.py     how to tell an exploit from ordinary use
<case>/fix.diff      the upstream fix
<case>/site/         the vulnerable release;  <case>/site-fixed/  the fixed one
```

`oracle.py` defines:

| Name | Meaning |
| --- | --- |
| `PAYLOAD_DESCRIPTION` | what one payload is (any JSON value) |
| `EXPLOITS` | payloads known to exploit the bug |
| `BENIGN` | ordinary use; about 30% is held back from the model that writes the upatch |
| `setup(workdir)` | build fixtures, return a context |
| `invoke(func, ctx, payload)` | turn one payload into a call |
| `exploited(ctx, payload, result)` | did the result show the bug? |
| `side_effect(ctx, payload)` | optional: did the call leave the mark of an exploit? |
| `hostile(ctx, payload)` | optional: is this an attack attempt whether or not it succeeds? |
| `COVERS` | optional: which `EXPLOITS`, by position, test which merged advisory or route |

An exploit that hangs or crashes the vulnerable release needs no help from
`exploited`: it counts if the fixed release finishes it.

`coverage`, in `case.json`, in the forge's report and in `results.json`:

```json
{"covered": ["GHSA-..."],
 "gaps": [{"kind": "route", "name": "shop: POST /upload", "detail": "..."}]}
```

`kind` is `advisory`, `route` or `attempt`. See
[Protection in part](pipeline.md#protection-in-part).

## The operator's HTTP interface

| Request | For | |
| --- | --- | --- |
| `GET /tree/keys.json`, `/tree/keys.json.sig` | targets | the key list |
| `GET /tree/tree.json`, `/tree/tree.json.sig`, `/tree/blobs/<sha>.py` | targets | the published tree |
| `POST /v1/reports` | targets | one report; bearer token |
| `POST /v1/logs` | log collectors | log lines; bearer token |
| `GET /api/state` | the dashboard | overview including confirmed deployments and per-upatch review groups |
| `GET /api/state?replica=<instance>` | the dashboard | the same snapshot plus the selected dependency chain. An empty or missing instance name in this parameter selects the first online replica if available |
| `GET /api/case/<id>` | the dashboard | one case: candidate, rounds, oracle, fix |
| `GET /api/replica/<instance>` | the dashboard | one process: its dependency chain, each advisory, and whether that process runs the upatch |
| `POST /api/upatches/<id>/promote`, `/withdraw`, `/resume` | the dashboard | `resume` observes a held upatch again; 409 if it is not held |
| `POST /api/keys/replace` | the dashboard | a new signing key takes over; 409 without the root key |
| `POST /api/notices/test` | the dashboard | send one test notice to the webhook |
| `POST /api/scan/run` | the dashboard | 202 if queued, 409 with `scan_disabled` or `scan_busy` otherwise |
| `POST /api/settings`, `/api/settings/test` | the dashboard | model settings; the key is never returned |
| `POST /api/claude/login`, `/enable`, `/disable` | the dashboard | Claude Code |

The dashboard includes the displayed tree's integer `generation` in each promote,
withdraw and resume request. The operator checks it under the publication lock
and returns 409 with `stale_tree` on mismatch. Clients omitting the field retain
the previous behavior.

The management interface is loopback-only. The browser uses the `/api/dashboard/`
prefix for sign-in, status, logout and other operations. It sends the dashboard
marker on every request. A successful login sets a host-only HttpOnly cookie
scoped to that prefix. `GET /api/dashboard/session` reports whether the session
is still valid. An eight-hour absolute lifetime applies even across reloads.
The browser receives no bearer credential in the response body.

For existing API clients, `POST /api/login` exchanges username
and password for an in-memory bearer session. `POST /api/logout` revokes that
session. Guests may read the filtered state and replica views only. Other
management endpoints require an administrator session or the existing local
admin bearer credential. Writes and sign-in require `X-Depend-Shirudo: dashboard`.
The report token authorizes only `/v1/reports` and `/v1/logs`. The signed
tree is readable without a token. Limit any TLS proxy to the specific
data-plane paths its clients need. Never forward the management interface.
