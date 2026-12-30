# Preparing v0.1.0 Research Preview

The distribution contains one source archive and three matching wheels, built from the [file list](../scripts/public-files.txt) alone. The repository also tracks the published research record (see the README); it never goes into the archive or the wheels. Never push `private/`, a live operator data directory, or its keys and tokens.

## Build and inspect

Use a new virtual environment with CPython, Node.js, npm, OpenSSL with ML-DSA-87, Git and Gitleaks 8.30.1. Keep package indexes and credentials out of the working tree. Start from reviewed sources. Build tools run project code.

```sh
python -m pip install 'setuptools>=77.0.3' wheel
python scripts/release.py --out release/v0.1.0
cd release/v0.1.0
shasum -a 256 -c SHA256SUMS
```

Use a fresh output directory for every attempt. Only accept a build that exits successfully and produces the complete checksum file. The script validates the sorted [file list](../scripts/public-files.txt), relative links and licenses. It rejects links to other files and private paths. It copies the approved files into `depend-shirudo-0.1.0/`, scans the copy with Gitleaks, builds the dashboard in a separate temporary directory and checks the wheel contents. The archive includes frontend sources and a lockfile. The operator wheel includes compiled assets and notices. No step publishes artifacts.

Before the first push, review the extracted files, including fixture contents, names, contacts, license attribution and third-party rights. Stage only reviewed files. Run `python scripts/release.py --check-tracked` to verify that Git holds every listed file and nothing else but the research record. Enable private security reporting and confirm the contact mailbox. Review CI results before tagging. Keep CI read-only. No publishing credentials are needed.

## Test from the bundle

From the directory containing SHA256SUMS, use a new virtual environment and a new directory for extraction.

```sh
python -m pip install --no-index wheels/*.whl
python -m pip check
mkdir check
tar -xzf depend-shirudo-0.1.0.tar.gz -C check
cd check/depend-shirudo-0.1.0
python demo/preview/hello.py
python -m pip install pytest anthropic
python -m pytest -q -rs tests
```

Check the [contributor notes](../CONTRIBUTING.md) for Docker prerequisites. Run the operator with an empty data directory. Confirm that a report token cannot open the dashboard, the admin token works and reloading locks the session. Verify that no sensitive material is in the source or wheels. A checksum can detect changes only when compared with a trusted copy. It does not authenticate the publisher.

## 繁體中文

使用乾淨環境和新的輸出路徑執行上方建置指令。只有在腳本成功結束、四個檔案的 SHA-256 全部吻合並通過安裝測試後，才採用該次輸出。請逐項確認公開清單、授權、通報信箱與測試資料。用解壓縮後的乾淨原始碼建立全新的 Git 倉庫，加入檔案後執行 `python scripts/release.py --check-tracked`。請勿推送研究工作目錄或其歷史。CI 僅檢查，不會自動上傳或公開。
