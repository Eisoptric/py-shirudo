# Changelog

## Unreleased

- Tell people. A upatch that is held, breaks, or refuses calls once it enforces makes a notice on the dashboard, and a POST to a webhook if one is set. Refusals make one at the first call and at every tenfold after it; they never withdraw a upatch, since an attacker could then switch it off by attacking.
- Enforce after enough real calls, not after a time. A upatch now enforces by itself once its function was called 300 times while observed, over all processes, and no sooner than 15 minutes; both are settings. Before, one that nobody had called enforced when the time was up, and so did one whose module was not even imported. Those now keep observing. Targets have to be updated to count calls; with an older one a person has to press Enforce. A upatch that failed by itself on a call is held like one that would have refused a call.
- Let no call fail in observe mode because a upatch does. A upatch with a mistake in it raised its `TypeError` or `ValueError` into the application while it was only supposed to watch. The caller now gets the original function's answer, with the arguments as they were passed, and the failure is counted. The circuit breaker now also counts failures other than programming errors, such as `ValueError`, unless they come from the original function or from a `raise` statement of the upatch.
- Count an attack that hangs or crashes the target. The forge judged an attack by what the call returned, so one that never came back was discarded as "not an exploit", and a upatch that left it open could be accepted. It now counts when the fixed release comes back from the same input in good time. A call that had left the target and was held up elsewhere is recorded as unsettled instead, because a later release may be quicker for another reason. In the run of 2026-12-05 this concerns one published upatch, `mail-parser-ghsa-r7w7-vpq8-c5vv`.
- Count a crash only when it happens again. A call that crashed is made up to three more times; if none of them crashes, the attack is recorded as unsettled instead of as a bypass. No published result rests on a crash, so none changes. The crashes that led to this came from the harness itself, which read the stack of a long call from another thread; it now asks the call for its own stack.
- Say when protection is only in part. A upatch now carries what it was tested against (`coverage`). An advisory that shares a function with others and has no exploit of its own ends as `not_covered` and is no longer listed as fixed. In the run of 2026-12-05 this concerns `GHSA-c6hw-5grf-ff96`. The dashboard counts an advisory as protected only where the upatch enforces and nothing is on record as untested; upatches from earlier versions have no such record and show as in part until they are built again.
- Test the way in that the application has. The route source triage finds is now given to the model that writes the test case and to both sides of the forge, and a route no exploit follows is recorded as a gap.
- Tell the author of a upatch which exception to refuse with. Where the fixed release makes the application see an exception, a upatch must do the same; when code around the target turns one exception into another, the author could not know which to raise, and for a withheld input was not even told which one was wanted. The forge now finds it by trying, without a model, and says so; it also tries whether the same exception does for every refusal, so that the author need not guess which withheld input asked for it, and says so in every round, also while other checks fail. In a rebuild of `GHSA-c6hw-5grf-ff96` six of ten candidates failed on this one point alone.
- Keep every round of the forge as it ends (`out/rounds.json` in the case). A run cut short by a model's quota used to leave nothing behind.
- Red team: do not take a stalled connection for a stalled service. A service given by address and published by a container on this machine is now reached at the container itself, because Docker Desktop's published ports stop answering under a flood. On any other way, a run during which connections were lost has no result. The three attacks of 2026-12-05 on `mail-parser-ghsa-r7w7-vpq8-c5vv` were reported as got through for this reason alone.
- Enforce after 15 minutes of observation by default. A upatch that some process runs in observe mode, with no load failure and no circuit-breaker trip reported, now starts refusing without a person. Leave "minutes in observe mode" empty to approve each one by hand.
- Hold a upatch that would have refused a call while it was observed. It no longer enforces by itself, because an attack and a false positive look the same from the operator. The dashboard shows the hold and the number of calls; a person enforces it, withdraws it, or observes it again, which sets those calls aside and starts the period over. An attack during the observation period now also delays enforcement until a person decides.
- Count the observation period from when a process first reports the upatch, not from when it was staged. A service that came up after the period had passed was not observed at all: its upatches enforced at the next check, about 20 seconds later. The period starts again once every process that had the upatch is gone, and on upgrade it starts anew for every upatch still observing.
- Keep what was saved. An operator whose settings were saved from the dashboard keeps its choice, and unconfirmed timers from earlier builds are still ignored.
- Red team: check each working attack against the dependency's fixed release. An attack that works on the unpatched copy is run once more, against a copy that differs only in having that dependency at the lowest release that fixes the advisory. One that works there as well does not show the advisory's vulnerability: the model is asked for another, and if none is found the advisory is reported as `also works on the fixed release` and counted neither as stopped nor as got through. The report gives the stopped rate twice, of every working attack and of the confirmed ones. The setting `fixed` (on by default) turns the check off; the first run builds one image per package and fixed release, kept as `pyshirudo-redteam-fixed`.

### 升級注意事項

本版預設至少觀察 15 分鐘並累積 300 次真實呼叫後自動轉強制。曾在管理介面儲存過設定的 Operator 沿用原本的選擇；從未儲存過設定的 Operator 升級後採用新預設，仍在觀察的 upatch 會從升級後服務第一次回報載入時重新計時，滿 15 分鐘且累積 300 次真實呼叫後轉為強制。從沒被呼叫的會一直觀察。Target 也要一起更新，舊版不回報呼叫次數。要維持人工批准，請在升級前把觀察時間留空並儲存。觀察期間只要有一次「本來會擋」的呼叫就會暫停，要由人選擇轉強制、撤回或重新觀察。觀察期間沒有出現的誤擋無法事先發現。

## v0.1.0 Research Preview

First public candidate for the CPython target, shared specification and local operator.

- Require a valid signing key, matching trusted public key and verification of an existing tree on restart.
- Separate local administration from reporting. Require a dashboard bearer token and bind to loopback.
- Add a loopback HTTPS endpoint for Docker Desktop and a process-level check for the expected guard ID, payload and enforcement mode. Rebuild old images and recreate containers with the new profile.
- Default to manual promotion. Ignore unconfirmed legacy timers and unbound model keys.
- Scope model credentials to the saved base URL, require HTTPS off loopback and reject redirects on sensitive requests.
- Omit command-line arguments and keep source files out of log reports.
- Include a signed offline demo, bilingual quick starts, a public file manifest and wheel validation.
- Publish the research alongside the code: the demo shop, the red team, and in `experiments/` the operator and red-team record of every run. Keys, tokens, recordings and third-party package copies are withheld; `scripts/restore_sites.py` reinstalls the packages.

### 升級注意事項

Docker Desktop 請更新 Target 與 spec，再用新版 Operator 產生的 `target.env` 重建容器。本版預設人工批准。請使用新的私有資料目錄，重新確認端點、金鑰與信任設定。舊版未綁定端點的金鑰、未確認的自動強制計時及未簽章啟動選項不會沿用。管理與回報使用不同權杖。詳見 [Operator 升級指南](docs/operate.md)。
