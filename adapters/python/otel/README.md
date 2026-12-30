# OpenTelemetry Demo 2.2.0 推薦服務

這個範例在明確註冊的 `ListRecommendations` RPC 入口執行檢查。它使用原版映像裡的服務、推薦邏輯、protobuf 類型與 gRPC 用戶端，不需要修改原始碼或啟用完整 Compose。

## 隔離驗收

請先備妥本機 `ghcr.io/open-telemetry/demo:2.2.0-recommendation` 映像與 Docker。從儲存庫根目錄執行 `adapters/python/otel/run.sh`。腳本使用唯讀掛載和暫存目錄、非 root 帳號與 `--network none`，不會下載映像。

此測試在同一程序內以 Unix socket 呼叫 gRPC。商品資料源由記憶體中的固定目錄提供，未啟動外部遙測、旗標服務或模型。程序只註冊一次 RPC，依序測試原始行為、觀察、規則 A、規則 B 和撤回。切換時保留一筆尚未完成的 A 呼叫，在 B 生效後才讓它完成。

| 預期結果 | 次數 |
|---|---:|
| gRPC 呼叫 | 7 |
| 取得原始推薦結果 | 5 |
| 呼叫固定商品目錄 | 5 |
| 觀察時原本會拒絕，實際照常取得結果 | 1 |
| 強制拒絕且未呼叫目錄 | 2 |

上表涵蓋原本的 R1 測試。接著同一個 gRPC 用戶端再呼叫 3 次，驗證 M1 方法替換。觀察期間回傳原始推薦，換版後直接使用本機測試實作，撤回後重新走原商品目錄。測試會檢查換版期間目錄呼叫數沒有增加，且程序 ID 維持不變。

這組數字只衡量合成輸入的呼叫語意。測試使用程序內的型別化快照，不會讀取或生成簽章，也不會給正在運行的 Demo 註冊新入口。測試另確認缺少可驗證的初始資料時，正式註冊函式會拒絕啟用。

## 在經核准的建置中明確註冊

將 `recommendation_guard.py` 與對應的執行端、共用格式套件一併帶入應用建置。在建立 gRPC server 和原始服務物件後，以以下註冊取代該 RPC 原本的註冊。健康檢查仍綁定原始服務。所有信任與綁定參數由本機部署提供。

```python
from recommendation_guard import register_verified

feed = register_verified(
    server, service, verifier=provisioned_verifier, build_sha256=approved_build_digest,
    state_dir=private_checkpoint_directory, source=readonly_envelope_file,
    on_decision=record_decision,
)
```

在既有的更新迴圈呼叫 `feed.refresh(readonly_envelope_file)`。首次註冊前需要有效的已驗證快照或可重新驗證的本機紀錄。綁定範圍為 `recommendation`、`cpython`、`oteldemo.RecommendationService:ListRecommendations` 與該應用的建置摘要。

檢查使用服務原有的商品 ID 串接語意，保留原請求與 context，拒絕時回傳 gRPC `INVALID_ARGUMENT`。本入口不涵蓋直接呼叫內部函式的路徑。完整流程仍需在獲准的環境測試簽章分發、真實目錄服務、旗標及追蹤相容性。

[Python 執行端與持久化規則](../README.md) · [上游固定版推薦服務](https://github.com/open-telemetry/opentelemetry-demo/blob/2.2.0/src/recommendation/recommendation_server.py)
