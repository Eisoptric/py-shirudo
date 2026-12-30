# Source layout

The operator and the target share a format package. Each program separates its responsibilities.

| Layer | Holds | May import |
| --- | --- | --- |
| `domain/` | The program's own terms and rules. Calls no service, starts no process. | nothing but itself |
| `application/` | The use cases: what the program does, step by step. | `domain` |
| `infrastructure/` | Everything outside: databases, Docker, model services, files, signatures. | `domain` |
| `interface/` | How a person or another program uses it: commands, HTTP, the terminal board. | all of the above |

`application` uses `infrastructure` to do its work; nothing in `domain` or
`application` knows about a command line or HTTP. `tests/test_layers.py`
checks the layer boundaries and independence of the two programs.

```
spec/src/depend_shirudo_spec/         SHARED: depend-shirudo-spec (stdlib only; what operator and target agree on)
  tree.py                        the tree format: operations, selectors, modes
  gate.py                        what a upatch's source may contain
  versions.py                    version selectors
  trust.py  mldsa.py             who signed a tree: ML-DSA-87 verification
  oci.py                         reading a tree from a registry
  errors.py                      why a upatch or a tree is refused

target/src/depend_shirudo/            TARGET SIDE: depend-shirudo (stdlib only; what a service installs)
  boot.py                        the start-up hook: reads the environment, wires the layers, starts
  errors.py                      the shared errors by the name applications know, and the engine's own
  domain/
    breaker.py                   when a upatch that keeps failing is switched off
  application/
    engine.py                    bring the loaded upatches in line with the signed tree
  infrastructure/
    swap.py  resolve.py                 replace a function's code in the running interpreter
    source.py                           where a tree is read from: directory, HTTP
    state.py                            the epoch of the key list, over restarts
    report.py  inventory.py  appsource.py  identity.py  telemetry.py
                                        what the process tells the operator
  interface/
    cli.py                       inventory, install-pth, bundle, attach

op/src/depend_shirudo_op/             OPERATOR SIDE: depend-shirudo-op
  errors.py
  domain/
    advisory.py                  an advisory, a finding; merging those that name one function
    case.py                      a case, and what the forge may show of it to whom
    outcome.py                   what one call did, and how two calls compare
    judging.py                   whether a candidate holds: known payloads, the red side's
                                 findings, the neighbouring functions
    feedback.py                  what the blue side is told when its candidate fails
    ledger.py                    the best candidate so far, and what later ones broke or mended
    secrecy.py                   whether a text for the blue side gives a withheld input away
    toolbox.py                   the shared tools, and which role may use which
    language.py                  what the forge asks of a language (docs/languages.md)
    shape.py                     what the source of a upatch says about it, without running it
    oracle_check.py              whether an oracle a model wrote agrees with the upstream fix
    coverage.py                  what a upatch was tested against, and what it was not
    excerpt.py                   a long source file cut down to what matters about one function
    imports.py                   whether a module nobody imported yet can still be imported later
  application/
    scan.py                      one pass: new advisories -> triage -> build -> forge -> stage
    watch.py                     which advisories are new for an inventory
    triage.py                    can one function guard against this advisory, and which
    reach.py                     source triage: does an application reach the function at all
    builder.py                   install both releases; have an oracle written and validated
    forge.py                     the forge: scout, black box, white box, the exam; the neighbour checks
    keep_best.py                 the same steps, starting from the best candidate, without an exam
    tools.py                     the shared tools at work, each use written down
    originals.py                 what the unpatched function did, kept within a run
    publish.py                   a tree directory and everything that rewrites it
    promote.py                   observe -> enforce
    anomalies.py                 what is watched once a upatch enforces
    keyring.py                   the root key, the signing key, replacing it
    notices.py                   what people are told: written down, then sent
    audit.py                     the neighbour check and the source triage report, on request
    options.py                   everything a pass and the service are told, as one object
  infrastructure/
    osv.py                       the OSV advisory database
    webhook.py                   one POST to the URL notices go to
    upstream.py                  the upstream fix as a diff; installing a release in a container
    languages/                   one adapter per language; python.py is the only one
    models/                      base.py (messages, schemas, retry and stop rules),
                                 prompts/ (the system prompts, v1 and v2),
                                 anthropic_api.py, claude_code.py, openai_compat.py
    sandbox.py  harness.py       run payloads against a target, in a container
    compare.py                   the original and the upatch side by side, call by call
    reports.py                   what the targets reported, read back and put together
    installed.py                 the source of an installed release, read from disk
    signing.py  registry.py      ML-DSA-87 signing; pushing to an OCI registry
    json_files.py                the small files the pipeline keeps between passes
    example_oracle.py            an oracle the pipeline wrote, shown to the model as a form
  interface/
    cli.py                       the one command: start the service and open the dashboard
    service/                     the long-running operator
      operator.py                targets and their reports; the scan and promotion loops
      ingest.py                  reports that arrive as log lines
      settings.py                model settings; Claude Code sign-in, disable, enable
      views.py                   what the dashboard shows, one method per part of the screen
      http.py                    routes, start-up
    static/                      the built dashboard (generated)

dashboard/src/                   the React dashboard
  App.jsx  i18n.jsx  api.js  tones.js  styles.css
  components/                    one file per panel

demo/preview/                    offline signed price-policy demonstration
deploy/                          example deployment files and operating boundaries
scripts/                         allowlisted release and wheel validation
tests/
  target/                        the engine alone
  op/                            the forge and the pipeline alone
  integration/                   both sides together: publish, sign, load, report, serve
  support/  fixtures/            helpers and data
```

How they depend on each other:

- The operator and the target run on different machines and import nothing
  from each other. What they agree on (the tree, the gate, signatures) is
  `depend-shirudo-spec`, which both install.
- Two files of the operator run somewhere else: `harness.py` and `compare.py`, inside the
  sandbox container. A candidate has to be loaded the way a target would
  load it, so the sandbox mounts the target's engine next to the harness as
  files, and only there is it imported. The operator's own process never
  imports it; `depend-shirudo` is installed beside the operator for this alone.
