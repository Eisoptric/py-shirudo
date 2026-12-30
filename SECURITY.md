# Security policy · 安全通報

**v0.1.0 Research Preview** is intended for isolated research. Use synthetic data and a dedicated account. Treat the signing key as authority to run code in every enrolled process. Plan the upstream upgrade even if the guard passes all checks.

For a suspected security issue, use GitHub's private vulnerability reporting if available. Otherwise email **hello@eisoptric.com** with the subject `depend-shirudo security` to arrange a private exchange. Include the affected version, platform, impact, and a minimal synthetic example. Omit live tokens, keys, customer data, private source, and raw reports. Do not post sensitive details in public issues. No response-time commitment is implied.

The current preview is the focus of fixes. Review [the trust model](docs/security.md) and [migration notes](docs/operate.md). If credentials may have been exposed, stop publication, revoke the credentials at their provider, replace affected local tokens with the operator stopped, and re-enroll targets. For a suspected signing-key compromise, remove trust in that key on every target and provision a clean environment before resuming.

## 繁體中文

請使用隔離研究環境與合成資料。簽章私鑰可授權程式在所有信任它的行程內執行。即使修補通過測試，也要安排正式升級。

發現安全問題時，請優先使用 GitHub 私密漏洞通報。若無此功能，請以 `depend-shirudo security` 為主旨寄至 **hello@eisoptric.com**，先約定私下交換方式。提供版本、平台、影響與最小合成案例即可。請勿附上金鑰、真實資料、私有原始碼或原始報告，亦請勿將敏感細節貼至公開議題。

若憑證疑似外洩，先停止發布，在服務供應端撤銷憑證，停機後更換本機權杖並重新設定 Target。若簽章私鑰疑似外洩，所有 Target 都必須撤除舊信任，並在乾淨環境重新佈建。
