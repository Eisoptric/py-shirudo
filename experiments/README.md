# Experiment record

Every run of pyshirudo against the demo shop, as the operator and the red team left it. Nothing was re-run or edited, except for the changes listed under "What was changed".

| Folder | When | What it is |
| --- | --- | --- |
| `2026-11-25-early-runs/` | 2026-11-25 to 12-04 | The first runs against the shop. The operator's state covers 58 cases; its scan passes ran on 2026-11-28. The red team's report is from 2026-11-28 (29 packages, 93 advisories). Superseded by the full re-run. |
| `2026-12-01-synthetic/` | 2026-12-01 | One signed synthetic guard measured over loopback HTTP: observe, enforce, and 24 ordinary request pairs. `measure_synthetic.py` is the script that produced `synthetic-http-report.json`. |
| `2026-12-01-full-workflow/` | 2026-12-01 | The same synthetic policy driven through the operator's dashboard and the target's reporter: observe, promote, withdraw. |
| `2026-12-01-shop-workflow/`, `2026-12-01-shop-workflow-detailed/` | 2026-12-01 | A synthetic image-width policy on the Docker shop, with its image build log. |
| `2026-12-05-full-rerun/` | 2026-12-05 to 12-10 | The run the article and its figures describe. A clean start: 93 advisories, 23 upatches built and enabled, then the three red-team attacker levels. `operator-console.log` is the operator's console for the whole run. |

Each run folder that has them holds:

- `operator/`: the operator's working directory. `scan/` keeps advisories, triage, `passes.jsonl` (one line per scan pass), and one folder per case: the excerpt, the upstream fix, the oracle the model wrote, the generated upatch and its check report. `tree/` is the signed tree the target loaded; `keys/` and `trusted/` hold the public key that verifies it.
- `redteam/`: `report.json`, the attack surface, and one folder per attacker level (`external-black`, `external-insider`, `external-white`) with each attack script and its result.

## What was changed

- Home-directory paths read `<repo>` (the repository root) or `~`.
- Signing keys, the report token and `target.env` are withheld. The public keys remain, so tree signatures can still be checked.
- Third-party packages the runs installed (each case's `site/` and `site-fixed/`, the red team's `packages/`) are not stored. `third_party_sites.json` at the repository root lists them; `python scripts/restore_sites.py` puts them back from PyPI.
- In `2026-12-05-full-rerun/operator/`, the operator's older log files were dropped: they were identical to those in `2026-11-25-early-runs/operator/`.
- Screen recordings and the course report are not included.

Each case's `excerpt.py` and `fix.diff` quote the affected package and its upstream fix; they remain under that package's license. Advisory text is quoted from the public advisory databases.

Model outputs cannot be reproduced word for word. These files are the record of what the models produced in these runs.

Environment: macOS 27.2 on Apple silicon, Docker Desktop, operator and red team on CPython 3.15.2, the shop and the attack containers on `python:3.12-slim`, models through Claude Code (`claude-opus-5-5`; red team at medium effort).
