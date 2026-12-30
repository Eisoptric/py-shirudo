# Running the operator

The operator is one long-running process: the pipeline's loop, the service
targets read from and report to, and the dashboard. For adding depend-shirudo to
the services themselves, see [deploy/README.md](../deploy/README.md).

## Requirements

- Python 3.10 or newer.
- Docker: every case, oracle and candidate runs in a container with no
  network, a read-only root, no capabilities and an unprivileged user.
- OpenSSL 3.5 or newer, for ML-DSA-87 signing.
- A model service: a logged-in `claude` CLI, an OpenAI-compatible endpoint
  with a key, or the Claude API with a key in the environment.
- Node, only to build the dashboard.

Because of Docker the operator runs on a machine or VM, not on a platform
that will not let a container start containers.

## Start and stop

Use the [clean installation steps](../README.md#try-it-in-one-process).
Start `depend-shirudo-op` on a dedicated account with a private working directory.
A browser opens unless disabled. Sign in with your [dashboard account](#dashboard-accounts).
Keep passwords out of URLs, screenshots, shell history and tickets.
Stop the service with Ctrl-C. This preview supports one local operator.

Everything about how it runs is set in the dashboard, under Settings, and
kept in the data directory:

| Setting | Starts as | Meaning |
| --- | --- | --- |
| Model service, model, effort | Claude Code, medium | who answers, and how hard it thinks |
| Minutes between passes | 30 | how often the pipeline looks for new advisories |
| A upatch goes live by itself after | both | `both`: the time and the requests below. `calls`: the requests alone. `time`: the time alone. Or never, and a person approves each one. **By time alone a upatch whose function was never called goes live untested**; a notice says so. |
| Minutes in observe mode | 15 | Counted from the first report that it is loaded. |
| Ordinary requests that pass | 300 | Real calls of the guarded function it would not have refused, over all processes. |
| Functions built at the same time | 0 | 0 for all of them |
| Model calls per pass | 0 | 0 for no limit |

Settings also shows the lines a target needs in its environment to find
this operator, and has the button that starts over: it removes everything
the pipeline learned and published, and keeps the signing key and the
settings.

Startup settings come from the environment.

| Variable | Default | Meaning |
| --- | --- | --- |
| `DEPEND_SHIRUDO_OP_LISTEN` | 127.0.0.1:8780 | address of the service and the dashboard |
| `DEPEND_SHIRUDO_OP_DOCKER_PORT` | next port on macOS (8781), off elsewhere | HTTPS for Docker Desktop targets on loopback. Choose a free port or `off`. See the [container guide](../deploy/README.md#docker-desktop-on-macos). |
| `DEPEND_SHIRUDO_OP_DATA` | `.depend-shirudo` | the operator's directory |
| `DEPEND_SHIRUDO_OP_PUBLISH_CMD` | none | run after every publish; `{dir}` is the tree directory |
| `DEPEND_SHIRUDO_OP_ROOT_KEY` | `keys/root_key.pem` | where the root key is, when it is needed |
| `DEPEND_SHIRUDO_OP_NO_BROWSER` | unset | set it to not open a browser |

## Dashboard accounts

- The dashboard accepts a username and password. The `admin` role has management access. Set `DEPEND_SHIRUDO_OP_ADMIN_PASSWORD` privately before startup. If unset, use the private `admin_token` file as the admin password on a regular installation.
- The optional `guest` account is read-only. Set `DEPEND_SHIRUDO_OP_GUEST_PASSWORD` to enable it. Both overrides require at least 12 characters outside demo mode. Restart the Operator after changing them.
- Only for a private loopback demonstration, opt in with `DEPEND_SHIRUDO_OP_DEMO_LOGIN=1` or `Options(demo_login=True)`. This enables the sample accounts `guest/guest` and `admin/admin` unless individually overridden. Anyone with local access can use the public demo passwords. Never expose this mode via a proxy or tunnel.
- The browser uses a host-only, HttpOnly, SameSite=Strict cookie scoped to the dashboard API. Refreshing or opening another tab in the same browser profile preserves the account for up to eight hours from sign-in. Sign-out revokes the session. An Operator restart clears all active sessions. Use separate browser profiles for simultaneous guest and admin demonstrations.
- Existing local automation using the admin bearer credential remains supported. Service reports use separate credentials. Do not hand either kind of management credential to a target.

## Migrating from pyshirudo

Use a fresh virtual environment. Install the matching `depend-shirudo-spec`,
`depend-shirudo` and `depend-shirudo-op` wheels together. The console scripts are
`depend-shirudo` and `depend-shirudo-op`. Python imports use underscores, for
example `import depend_shirudo`. The startup hook is `depend_shirudo.pth`.
Keep only one generation of the target runtime in each interpreter.

Stop the old operator and back up its private data directory. Rename
`.pyshirudo` to `.depend-shirudo` if the destination is unused, or set
`DEPEND_SHIRUDO_OP_DATA` to the existing directory. With no override, the
CLI prefers `.depend-shirudo` and reuses an existing `.pyshirudo` containing
`admin_token` if the new directory does not exist. Check the path printed at
startup. Keep the entire directory, including trusted keys, the signed tree,
settings and tokens. The v1 signature context and OCI media types stay stable.

Replace `PYSHIRUDO_` with `DEPEND_SHIRUDO_` in deployment configuration.
Regenerate target environments by starting the new operator, rebuild the target
image or bundle, and restart targets using the new `target.env`. Verify the
reported payload, mode and replica before relying on enforcement. Reload any
open dashboard. Management clients now send `X-Depend-Shirudo: dashboard`.

## What it keeps

Everything is under the data directory (`.depend-shirudo/`):

| Path | What |
| --- | --- |
| `keys/docker-tls.pem` | private key and leaf for the Desktop HTTPS listener. Rotate before its one-year expiry and refresh all container profiles |
| `keys/signing_key.pem` | the ML-DSA-87 private key that signs trees. Generated on first start |
| `keys/root_key.pem` | the private key that signs the key list. Generated on first start; [move it elsewhere](security.md#keys) |
| `keys/key_list.json` | the key list and its signature, published with the tree as `keys.json` and `keys.json.sig` |
| `keys/revoked-*.pem` | signing keys that were replaced. No use is left for them |
| `trusted/*.pub` | the public half of the root key, or of the only key of an older installation: what targets are given |
| `tree/` | the published tree: `tree.json`, `tree.json.sig`, `blobs/` |
| `inventory/` | the last report of each reporting process |
| `scan/state.json` | every advisory that was settled, and how |
| `scan/triage_cache.json` | triage verdicts, so that none is paid for twice |
| `scan/results.json`, `advisories.json`, `passes.jsonl`, `staged.json` | what the dashboard shows |
| `scan/observed.json` | since when a process runs each upatch that is still in observe mode, and the calls seen |
| `scan/held.json` | which of them are held because they would have refused a call or failed on one, and what a person set aside |
| `scan/notices.json` | the last 200 notices, and whether each was delivered |
| `scan/cases/<id>/` | one case: `case.json`, the oracle the model wrote, the fix, both releases, the candidate and the forge report |
| `settings.json` | model settings, readable by this user only |
| `admin_token` | local dashboard credential, never copied to targets |
| `report_token` | the token targets send with reports |
| `target.env` | the lines a target needs in its environment; holds the report token |
| `sources/` | application source that targets sent, by digest |

"Start over" clears scan results, the tree, target inventories and received
source files. It preserves the signing key, settings and credentials. Do this
only in a disposable lab. Restart targets to clear their remembered generation.

## The dashboard

A React app (`dashboard/`), built into the operator package and served by
the operator. The sidebar groups seven pages under Monitoring and Protection.
Select a number on Overview or a review group to open its corresponding page.
Services & replicas links each process to its dependency chain. The All packages
tab shows the combined inventory. Scans contains the live queue, previous passes
and pipeline log. Activity pairs host events with the publication history.

Each page has a local URL fragment such as `#/advisories`. Back and forward
work within the signed-in session. Reloading restores the current page and verifies
the session with the Operator. Queries and replica selections stay in memory until sign-out or
reload. Collapse the sidebar for wider tables, or use the menu on small screens.

Most pages request `GET /api/dashboard/state`. Only the dependency tree includes replica
details via `GET /api/dashboard/state?replica=<instance>`. The next update runs two seconds after a
response during a scan, five seconds when idle. Hidden tabs pause polling.
Use the refresh button to request an immediate update.

The overview shows confirmed versus published upatches. Confirmation requires
the same ID, payload digest and mode on at least one online replica. It does
not imply full coverage or deployment to every replica. Select a group in
**Needs review** to inspect holds, manual approvals or missing confirmations.
Observed calls and actual refusals have separate counters. A dash means an
older report combined the two and a reliable total is unavailable.

The dashboard also shows

- how many advisories match the targets, and where each one is in the
  pipeline (queued, observing, enforcing, or why it produced no upatch);
- every published upatch: target function, mode, how many hosts run it,
  how many calls it refused, and when it will start enforcing,
  or that it is held and why;
- each target host and what it last reported;
- notices: what a person should look at (below);
- the hosts' events as they happen (loaded, would refuse, refused);
- the pipeline's log.

The interface is in English and Traditional Chinese; the switch is in the
header and the choice is remembered in the browser.

**Model settings** (sidebar) choose which model service the pipeline
calls, from the next pass on:

- *Claude Code login*: the `claude` CLI and whatever account it is logged
  in with. No key.
- *OpenAI-compatible API*: any server with `/chat/completions`. Enter the
  endpoint (a base URL such as `https://api.openai.com/v1`), an API key and
  a model name. "Test connection" saves and sends one tiny request.
- *Claude API*: the Anthropic SDK, with the key from the environment.

The same panel has the **Claude Code** controls, and the overview shows its
state at a glance:

- *Open sign-in* starts the CLI's own `claude auth login` on the operator
  host, which opens a browser there. The dashboard handles no account and
  no password; if the CLI prints a link instead, the panel shows it.
- *Disable* / *Enable* decide whether the pipeline may call models through
  Claude Code. Disabling stops a running pass at once. While disabled, a
  pass still looks up advisories and promotions still happen; only model
  calls stop. Other backends are not affected.
- The status shows signed in or not, and until when. It does not show the
  account's name, address or organisation.

The key is written to `.depend-shirudo/settings.json` on the operator host,
readable by that user only. The operator never sends it back: the
dashboard is told whether a key is set and its last four characters, and
the key does not appear in the log or in `/api/state`. It goes only to the
endpoint that was typed in. OpenAI-compatible servers differ in how they
take a JSON schema, so the backend tries structured output first, then
JSON mode, then plain text with the schema in the prompt, and remembers
which one the server accepted.

A change of base URL, including the path, clears the previous key. Supply
a replacement in the same save if needed. Credentials from `DEPEND_SHIRUDO_API_KEY`
or `OPENAI_API_KEY` are used only at `https://api.openai.com/v1` when no
saved key exists. Remove both variables from the operator environment if you
want to disable that fallback. The dashboard indicator describes stored keys.
Use HTTPS outside loopback. Credentials embedded in URLs and redirects
are rejected.

Click a upatch or an advisory to read the candidate, the red and blue
rounds, the oracle the model wrote, the upstream fix and the advisory.
`轉強制` and `撤回` promote or withdraw a upatch; `立即掃描` starts a pass now.
`npm run dev` in `dashboard/` serves it with hot reload against a running
operator.

**Help** (sidebar) opens a panel that explains everything on the
page, in the page's language: what depend-shirudo is, the eight steps, how to
read each panel, what every status and event means, how to add a service,
day-to-day operations, the limits, and the facts of this operator (its
address, where targets read the tree, the signing key's fingerprint, the
data directory, the model and the current limits).

**A replica's dependency chain.** Choose one reporting process and its
packages are shown as a tree: what the service depends on directly at the
top, what each of those pulls in beneath it. Each package carries how many
of its advisories are guarded on that replica and how many are not, and how
many more lie below it. Open a package to see each advisory: its id and
summary, the function a upatch would guard, the release that fixes it, and
where it stands on that replica (enforced here, observed here with how many
calls it refused, a upatch exists but is not loaded here and why, queued,
only an upgrade will do).

## Notices

Open Activity to inspect notices.

A notice is written when a upatch

| `event` | Meaning |
| --- | --- |
| `held` | would have refused a call, or failed on one, while observed. It waits for a person |
| `broken` | kept failing while observed and was taken out of a process |
| `refusing` | refused calls since it enforces: at the first, and at every tenfold after it |
| `faults` | failed by itself on calls since it enforces, too few to withdraw it |
| `failing` | was taken out of less than half of its processes for failing by itself |
| `withdrawn` | failed by itself in half of its processes or more, and was withdrawn from all |
| `copy` | (no upatch) the tree could not be copied to where targets read it |
| `untested` | went live by time alone, and its function had never been called |
| `key` | (no upatch) the signing key was replaced |

Under Settings, a webhook URL makes the operator also POST each one as JSON:
`source`, `id`, `at`, `event`, `text` (a whole message, which chat services
that take a `text` field show as it is), `upatch`, `target`, `fixes`, `facts`
(the counts). Nothing from a request is in it. The URL needs HTTPS outside
loopback, is treated like a password and is not shown again, only its host.
Redirects are not followed. A notice that is not taken is tried ten times
over about three hours, also after a restart; those written while no URL was
set are not sent later. Delivery is at least once: the receiver can drop
repeats by `id` and `at`.

## Model settings and cost

By default nothing limits a pass: every function it has to work on is built
at the same time (at most 64 at once), and it makes as many model calls as
that takes. What ends it early is the account's usage limit. Unfinished
work then waits for the next pass and nothing is recorded as failed.

Both can be limited in the dashboard's settings, or with `JOBS` and
`BUDGET`: how many functions are built at once, and how many model calls a
pass may make. A build that is still running when the budget is used up is
cut off and starts over next pass, so a budget is best set together with a
small number of jobs.

Measured on the demo with `claude-opus-5-5` at medium effort, through the
Claude Code CLI, one pass of 42 calls each:

| | Input tokens | Output tokens | Per call | Functions finished |
| --- | --- | --- | --- | --- |
| Whole source file and fix in every prompt | 1.52 M | 0.44 M | 36 k in, 10.5 k out | 3 |
| Excerpts, a shorter fix, no per-payload explanations, no black-box model round | 0.47 M | 0.33 M | 11 k in, 7.9 k out | 4 |

The two passes worked on different functions, so this is an indication, not
a controlled comparison. Output tokens, which cost five times as much as
input on this model, fell least: most of them are the model's reasoning.
One function costs between 8 and 20 calls when it converges. Triage is one
call per advisory and is cached.

## Working by hand

Everything a person does by hand is in the dashboard. Nothing needs a
command.

| Where | What |
| --- | --- |
| Overview or Scans | Scan now. |
| A upatch's row | Enforce it; withdraw it; observe it again after a hold. |
| Tools | Neighbour check: does any accepted upatch change another function's ordinary calls? Sandbox only. |
| Tools | Source triage report: which vulnerable functions do the applications that sent their source reach, and how. |
| Tools | Publish a upatch you wrote yourself. It passes the same gate as a model's and starts in observe mode; it was not forged and no red side attacked it. |
| Settings | The model service and its limits, the schedule, the lines a target needs, and starting over. |

The [HTTP interface](formats.md#the-operators-http-interface) checks the signed-in role on the server.
The Vite development proxy runs on `127.0.0.1:5173` and targets the local demo Operator on port 8782.

## Moving from an earlier lab build

1. Stop the previous process and preserve its private state offline. Start
   the preview with a fresh `DEPEND_SHIRUDO_OP_DATA` directory (mode 0700).
2. Verify the new public-key fingerprint out of band. Re-enroll only test
   services. Never copy the old unsigned option, admin token or signing key
   into a target. A missing or mismatched public key stops startup. Restore
   trusted material from a verified backup or provision a new signing identity.
   The operator refuses to sign an existing unverified tree on restart.
3. Review the model destination and re-enter the key. Unbound legacy keys and
   unconfirmed auto-promotion timers are ignored. A new data directory enforces
   after 15 minutes and 300 real calls of observation: choose that a person approves, and save,
   to review each upatch before promoting.
4. Keep source reporting off until you have checked what will be sent. Test
   on synthetic data, withdraw the guard and verify the original behavior.

### 從舊實驗版升級

先停用舊行程，將資料保留在私有備份。以新的 `DEPEND_SHIRUDO_OP_DATA`
啟動，使用管理員帳號和密碼登入管理介面。請分開保管管理權杖、回報權杖及私鑰。
透過可信通道核對新公鑰指紋後，再替測試服務配置 Target。不要沿用未簽章模式。
缺少可信公鑰、金鑰不符或既有發布資料未通過驗證時，請先停止部署並從可信備份還原。

重新確認模型端點並輸入金鑰。新的資料目錄預設至少觀察 15 分鐘並累積 300 次真實呼叫後自動轉強制，期間有「本來會擋」的呼叫則暫停；
選「不自動，由人批准」並儲存，就必須人工批准。先用合成資料驗證
觀察、批准和撤回，再決定是否啟用應用程式原始碼分享。
