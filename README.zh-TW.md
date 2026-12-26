# pyshirudo

**v0.1.0 · 研究預覽版** · [English](README.md) · [安全通報](SECURITY.md) · [更新紀錄](CHANGELOG.md)

套件已經釋出修正版，但服務要到今晚才能部署。這段時間，能不能先替執行中的 Python 函式加上一道可以撤回的檢查？

pyshirudo 是 Eisoptric 的 CPython 研究專案。Operator 為特定版本的函式簽署小型修補程式，稱為 upatch。Target 在服務行程內驗證簽章，先記錄可能拒絕的呼叫，累積足夠的真實呼叫（預設 300 次，且至少 15 分鐘）或經人確認後開始攔截。已經取得的函式參照在下次呼叫時套用新行為，執行中的呼叫會走完舊程式。

請先在可拋棄的隔離環境使用合成資料。修補程式具有應用程式的權限，請妥善保管私鑰，並安排正式升級。

## 在一個行程內試跑

使用 Linux 或 macOS、CPython 3.10 以上、支援 ML-DSA-87 的 OpenSSL 3.5 以上版本、Node.js 22.12 以上和 npm。安裝完成後，示範可離線執行，不需要 Docker 或模型帳號。

```sh
python3 -m venv .venv
. .venv/bin/activate
(cd dashboard && npm ci --ignore-scripts && npm run build)
python -m pip install ./spec ./target ./op
python demo/preview/hello.py
```

示範會產生暫時金鑰，保留同一個價格函式的參照，依序載入三版簽章資料。

| 階段 | 數量 −1 | 數量 3 |
| --- | --- | --- |
| 觀察 | 記錄一次可能的拒絕，仍回傳 −5 | 回傳 15 |
| 明確批准 | 拋出 `UpatchBlocked` | 回傳 15 |
| 撤回 | 恢復回傳 −5 | 回傳 15 |

示範腳本會立即批准自己的合成案例。正式啟動 Operator 時，**預設至少觀察 15 分鐘並累積 300 次真實呼叫後，才自動轉為強制執行**；條件可在設定中改成只看時間、只看次數或由人工確認。如只需要執行端，可使用 `python -m pip install ./spec ./target`。wheel 包含啟動鉤子，沒有配置來源時引擎會保持停用。

## 系統組成

| 元件 | 用途 |
| --- | --- |
| [pyshirudo-spec](spec/) | 共用格式、驗證規則、簽章和傳輸政策 |
| [pyshirudo](target/) | 盤點套件、驗證、替換函式、觀察和還原 |
| [pyshirudo-op](op/) | 公告比對、候選修補測試、簽署、發布和本機管理 API |
| [Dashboard](dashboard/) | 繁中、英文管理介面，提供設定、批准和撤回 |

以專用的本機帳號啟動 `pyshirudo-op`，開啟 `http://127.0.0.1:8780`，貼上 `.pyshirudo/admin_token` 的內容登入。Target 使用獨立的回報權杖。升級時請重新核對端點、金鑰與自動強制設定。

在 macOS 上，Operator 也會建立 [Docker Desktop 專用 HTTPS 入口](deploy/README.md#docker-desktop-與驗收)。請重建 Target 映像，再用新產生的 `target.env` 重新建立容器。實驗時要核對指定修補的 ID、內容摘要與強制模式，確認生效後才計入受保護組。

模型可根據公開依賴套件原始碼及公告提出候選修補。應用程式原始碼分享預設關閉。完整流程需要 Docker，會下載依賴並呼叫外部服務。請先閱讀[資料與信任邊界](docs/security.md)。

## 能力邊界與實驗

執行端僅支援符合條件的純 Python 函式，無法替換原生擴充程式。簽章可以驗證授權來源，無法保證修補不會誤擋；觀察期間只要有一次「本來會擋」的呼叫，就會暫停自動強制，等人判斷；觀察期間沒遇到的誤擋仍會在強制後發生，需由人撤回。防止退回舊版本的狀態只保留在行程記憶體，重啟後會重設。

[工程文章](https://eisoptric.com/zh/posts/pyshirudo)記錄先前在單一示範服務的實驗，包括第二輪測試如何發現四次誤擋。當時啟用了應用程式原始碼分析。文內數字僅適用於該次實驗。

本儲存庫也公開背後的研究資料：

- `demo/shop/` 示範服務與 `redteam/` HTTP 評測套件。
- `experiments/`：歷次實驗的完整紀錄，從 11 月最早的幾輪到文章所寫的 2026-12-05 那一輪。內容包括 Operator 的公告、案例、產生的 upatch、驗收結果、簽章資料與日誌，以及紅隊的攻擊腳本、結果與報告。各輪說明見 `experiments/README.md`。

日誌中的家目錄路徑已改為 `<repo>`。簽章私鑰與權杖不公開，但保留公鑰與簽章資料，仍可驗證簽章。當時安裝的第三方套件列在 `third_party_sites.json`，可用 `python scripts/restore_sites.py` 從 PyPI 裝回。螢幕錄影不在公開範圍內。發布用的原始碼封存與 wheel 只含程式，詳見[發布](docs/release.md)。

本專案受 [Shirudo](https://github.com/shirudo-dev/shirudo) 啟發，獨立開發自己的格式與 CPython 執行端。

[架構](docs/layout.md) · [Operator 設定](docs/operate.md) · [Target 設定](deploy/README.md) · [流程](docs/pipeline.md) · [格式](docs/formats.md) · [測試與貢獻](CONTRIBUTING.md) · [發布](docs/release.md)

採用 [BSD 2-Clause](LICENSE) 授權，前端套件保留[第三方授權聲明](op/THIRD_PARTY_NOTICES.md)。
