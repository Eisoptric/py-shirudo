# Python 3.10+ 程序內熱替換

這個轉接器使用明確註冊的函式入口。每筆呼叫先保留一份不可變快照，執行中的請求可以用原版完成，下一筆則使用換版後的快照。原函式和事件回呼都在鎖外執行。入口以外的呼叫路徑不在涵蓋範圍內。

## 接到應用程式

`GuardFeed` 將一個新的 `GuardSlot` 綁到特定服務、執行環境、建置摘要與函式位置。這四個值和驗證器必須由可信任的本機部署設定提供。範例使用 OpenTelemetry Demo 的服務名稱 `recommendation`。目標名稱採用測試用的商品標籤入口。

```python
from depend_shirudo.application.guard_feed import GuardFeed
from depend_shirudo.domain.guard_slot import GuardSlot


def register(verifier, build_sha256, state_dir, record, original):
    slot = GuardSlot(on_decision=record)
    feed = GuardFeed(
        slot, verifier, service="recommendation", runtime="cpython",
        build_sha256=build_sha256, target="catalog.label", state_dir=state_dir,
    )

    def label(value):
        return slot.call(value, original, value)

    return feed, label
```

- 呼叫端以 `feed.refresh(path_to_envelope_file)` 讀取本機唯讀掛載中的一般檔案。檔案不存在或內容與前次接受的資料完全相同時回傳 `None`。這個方法不啟動背景工作，請由既有的更新迴圈定期呼叫。
- `feed.apply(envelope_bytes)` 每次都要求世代前進。兩個方法成功時都回傳 `VerifiedUpdate`，可用其 `generation` 和 `payload_sha256` 回報實際套用版本。
- v2 封包為 UTF-8 JSON，`manifest`、`signature`、`payload` 三個欄位分別裝入標準 Base64。共用格式層會驗證原始清單位元組、綁定範圍、內容摘要和世代。驗證器必須依部署的信任政策執行，無效簽章須丟出例外。此程式沒有簽署、發佈或自動晉升權限。
- 狀態目錄須由該實例的該接點獨用，位於受信任、可寫且跨重啟保留的本機儲存區，與唯讀掛載分開。Linux 和 macOS 使用檔案鎖和原子替換。重新啟動會再次驗證 `guard-r1.json`。若驗證失敗，請讓初始化失敗並調查，勿用空狀態取代。省略 `state_dir` 則只有程序存活期間的世代記憶。
- 已綁定的入口不允許直接呼叫 `slot.apply`。更新失敗時保留前一版，應由更新迴圈將失敗回報給 Operator。撤回需要較高世代的 `off` 封包，切勿以刪除檔案代替撤回。
- `slot.call(label, original, *args, **kwargs)` 的第一個值供檢查，原函式只收到後面明確提供的參數。使用 `await slot.acall(...)` 呼叫非同步原函式，保留快照的時點為取得 awaitable 時。多步操作可先取 `slot.pin()`，再使用同一份快照的 `call` 或 `acall`。
- `record` 收到的 `Decision` 僅包含世代、模式和決策。觀察命中時回報 `would_block` 並照常執行原函式。強制命中時丟出 `GuardBlocked`，可讀取其 `event`。回報失敗不會重試原函式。

## 離線測試

在儲存庫根目錄執行下列指令。標準輸入的 R1 測試程式只使用獨立記憶體中的測試入口，詳見 [共通規格](../CONTRACT.md)。驗證流程的測試使用替身，不讀取真實金鑰。

```sh
python3 -BIS -m unittest discover -s adapters/python
adapters/python/run.sh <<'EOF'
APPLY 1 observe 4 Test
BEGIN old Test
APPLY 2 enforce 4 Test
END old
CALL Test
APPLY 3 off 0 -
CALL Test
QUIT
EOF
```

預期三次結果依序為 `RESULT 1 would_block 1`、`RESULT 2 blocked 0`、`RESULT 3 pass 1`。這些測試涵蓋執行端與資料交接，尚需在具體服務中註冊入口並驗證業務請求的呼叫路徑。
