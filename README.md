# depend-shirudo · Dependency Chain Hotfix System

**v0.1.0 · Research Preview** · [繁體中文](README.zh-TW.md) · [Security](SECURITY.md) · [Release notes](CHANGELOG.md)

A Python dependency has a fix. Your next deployment is hours away. Can you put a narrow, reversible check in front of the affected function while you prepare the upgrade?

depend-shirudo is an Eisoptric research prototype for CPython. An operator signs a small, version-specific guard called an *upatch*. A running process verifies it, observes what the guard would refuse, and starts refusing once enough real calls have been observed (300 by default, over at least 15 minutes) or a person approves it. Existing references see the new behavior on their next call. A call already running finishes with the old code.

Use a disposable lab service with synthetic data. A guard runs with the application's privileges. Keep the signing key private and schedule the upstream upgrade.

Upgrading from pyshirudo? Follow the [migration guide](docs/operate.md#migrating-from-pyshirudo) to retain your signing keys and settings. Use `depend-shirudo` at the command line, `depend_shirudo` in Python and `DEPEND_SHIRUDO_` for environment variables.

## Try it in one process

Use Linux or macOS, CPython 3.10 or newer, OpenSSL with ML-DSA-87 support (3.5+), and Node.js 22.12+ with npm. The demonstration runs offline after installation and requires neither a model account nor Docker.

```sh
python3 -m venv .venv
. .venv/bin/activate
(cd dashboard && npm ci --ignore-scripts && npm run build)
python -m pip install ./spec ./target ./op
python demo/preview/hello.py
```

The script creates a temporary signing key. It keeps a reference to a synthetic price function and runs three signed revisions against the same process.

| Step | Quantity −1 | Quantity 3 |
| --- | --- | --- |
| Observe | Records a refusal and returns −5 | Returns 15 |
| Explicit approval | Raises `UpatchBlocked` | Returns 15 |
| Withdraw | Returns −5 again | Returns 15 |

The script approves its own synthetic example at once. A running operator, by default, makes a upatch enforce **after 300 real calls and at least 15 minutes in observe mode**; choose so in the settings and each one waits for a person. The example measures behavior, not the effectiveness of a real vulnerability fix.

For a runtime-only install, use `python -m pip install ./spec ./target`. The wheel installs a startup hook. Without a configured tree or operator the engine stays idle. See [target configuration](deploy/README.md).

## What runs where

| Component | Responsibility |
| --- | --- |
| [depend-shirudo-spec](spec/) | Shared formats, validation rules, signatures and transport policy |
| [depend-shirudo](target/) | Target inventory, verification, function replacement, observation and rollback |
| [depend-shirudo-op](op/) | Advisory matching, candidate checks, signing, publication and a local management API |
| [Dashboard](dashboard/) | English and Traditional Chinese controls for settings, promotion and withdrawal |

Start `depend-shirudo-op` on a dedicated local account. Open `http://127.0.0.1:8780` and sign in as `admin` using the [dashboard account settings](docs/operate.md#dashboard-accounts). Keep the separate report token on enrolled targets. The [operator guide](docs/operate.md) covers configuration and migration.

On macOS, the operator also creates a [Docker Desktop HTTPS endpoint](deploy/README.md#docker-desktop-on-macos). Rebuild the target image and recreate the container with the newly written `target.env`. In an evaluation, wait for the expected guard and payload to enforce before counting the process as protected.

A model can propose candidates using dependency source and advisory material. Application source sharing is optional and off by default. The generation workflow uses Docker, downloads dependencies and calls external services. Review [what leaves the machine](docs/security.md) before connecting a service or configuring credentials.

## Limits and evidence

The runtime targets eligible pure-Python functions. It cannot replace native code. Signature verification establishes who authorized a guard. It cannot establish that the guard makes the right decision. A guard that rejects valid work is held in observe mode if it would have refused a call during the observation period. If that traffic never showed the mistake, it enforces, and stays until a person withdraws it. Rollback protection uses process-local state and resets on restart.

Our [engineering article](https://eisoptric.com/posts/pyshirudo) describes an earlier, single-service experiment, including a second test round that caught four false positives. The study enabled application-source analysis. Its figures describe that experiment and do not benchmark this release.

This repository also publishes the research behind it:

- `demo/shop/`, the demonstration service, and `redteam/`, the HTTP evaluation suite.
- `experiments/`: the record of every run, from the first runs in November to the 2026-12-05 run the article describes. It holds the operator's advisories, cases, generated upatches, check results, signed trees and logs, and the red team's attack scripts, results and reports. `experiments/README.md` lists the runs.

Home-directory paths in the logs read `<repo>`. Signing keys and tokens are withheld. The public keys and signed trees remain, so signatures can still be checked. The run installed third-party packages, listed in `third_party_sites.json`; `python scripts/restore_sites.py` reinstalls them from PyPI. Screen recordings are not included. The distribution archive and wheels contain only the code; see [Build a release](docs/release.md).

The project was inspired by [Shirudo](https://github.com/shirudo-dev/shirudo). It is independent and uses its own formats and CPython runtime.

[Architecture](docs/layout.md) · [Pipeline](docs/pipeline.md) · [Formats](docs/formats.md) · [Contributing and tests](CONTRIBUTING.md) · [Build a release](docs/release.md)

[BSD 2-Clause](LICENSE). Bundled frontend components retain their [third-party notices](op/THIRD_PARTY_NOTICES.md).
