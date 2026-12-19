# Changelog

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
