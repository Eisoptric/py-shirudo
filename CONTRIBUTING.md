# Contributing to depend-shirudo

The Research Preview focuses on small, reversible changes in a disposable CPython lab. For security reports, follow [SECURITY.md](SECURITY.md). Use synthetic examples and remove credentials, raw logs and identifying information from issues, screenshots and pull requests.

## Local checks

Follow the [quick start](README.md#try-it-in-one-process) in a new virtual environment. Check the OpenSSL **command** on your PATH with `openssl list -signature-algorithms`. It must include ML-DSA-87. Use a separate working directory for operator data. The public test suite uses fixtures and local services. No live model account or API key is required.

```sh
python -m pip install pytest anthropic
python -m pytest -q -rs tests
python scripts/release.py
```

Two sandbox tests require a running Docker daemon with `python:3.12-slim` available. Pull the image before testing and inspect the skip summary. The separate CI isolation job covers these tests. Use the [release procedure](docs/release.md) to verify the installed packages after making changes to packaging or startup.

On a Mac with Docker Desktop, also run `python -m pytest -q -rs tests/integration/test_desktop.py`. Verify that both container cases ran. They use a temporary operator and a synthetic price function to check enforcement with reporting on and off. Linux hosted CI runs the TLS tests and skips those two Desktop-specific cases.

- Keep package boundaries intact. Place shared formats in `spec/`. The operator and target have separate runtimes.
- Include a regression test for each behavior change, including refusal paths and rollback where relevant.
- Update English and Traditional Chinese user-facing strings together. Check both languages in the dashboard.
- Keep new public paths in `scripts/public-files.txt`, one per line in sorted order. Review their contents before staging.
- Describe your test environment and skipped tests in the pull request. Submit only work you may distribute under the [BSD 2-Clause license](LICENSE).

## 繁體中文

請先依照[快速開始](README.zh-TW.md)建立隔離環境。確認命令列 OpenSSL 支援 ML-DSA-87，執行上方測試及公開檔案檢查。Docker 測試需要啟動服務並備妥 `python:3.12-slim`。測試使用合成資料，無須連接模型。

行為變更請補回歸測試，介面文字請同步更新中英文。加入新檔時逐一檢閱並更新公開清單，提交時註明測試環境及略過項目。請確認有權依本專案授權提交內容。安全問題請依[通報流程](SECURITY.md)私下聯絡。

### Optional browser check · 瀏覽器測試

After installing all three wheels in a disposable environment, run the following commands to check the dashboard in Chromium. The test runs a temporary loopback operator, checks both languages at four screen widths and makes no model calls. 請先安裝三個 wheel。測試使用暫存資料，檢查兩種語言、四種寬度、登入權限和預設觀察時間與重新整理功能。

```sh
python -m pip install playwright
python -m playwright install chromium
python scripts/check_dashboard.py
```
