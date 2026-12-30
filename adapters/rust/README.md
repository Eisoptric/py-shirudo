# Rust 程序內修補入口

`src/lib.rs` 只依賴標準函式庫，可用 Cargo 本機路徑相依引入 `depend-shirudo-slot`。在運費服務的原始碼註冊固定入口需要首次建置，接入後即可在同一程序替換規則實例。本目錄只提供執行端與隔離測試，尚未把它編入 OpenTelemetry 的 `shipping` 映像。

每個接點保存一個長存的 `Slot`。入口取得 `Arc<Snapshot>` 後就釋放讀鎖，非同步工作可保留快照直到完成。下例保留原函式的錯誤型別，並讓呼叫者分辨明確拒絕。

```rust
use depend_shirudo_slot::{Blocked, Slot};

fn route<E>(slot: &Slot, label: &str, quote: impl FnOnce() -> Result<u64, E>)
    -> Result<Result<u64, E>, Blocked>
{
    let pin = slot.pin();
    let verdict = pin.check(label);
    // 回報只需 generation 和 decision。
    verdict.invoke(quote)
}
```

`observe` 命中時回報 `WouldBlock` 並執行原函式一次。`enforce` 命中時外層回傳 `Err(Blocked)`，原函式不執行。若原函式是 async，先以 `verdict.invoke(|| quote_async())?` 取得 future，再於同一個 pin 的作用域內 await。

主機完成簽章、服務範圍、建置與世代驗證後，才能把已核准欄位交給 `Slot::replace`。無效或過期的版本保留原快照。撤回使用更高世代及 `Mode::Off, 0, "-"`。程序重啟後的世代保存和載入由主機負責。

- `./test.sh` 使用 rustc 執行單元測試，包含並行更新、在途呼叫及回傳參照與錯誤。
- `./run.sh` 編譯並啟動 [R1 標準輸入測試程式](../CONTRACT.md)。只供本機合成資料驗證，請勿接入正式控制通道。可用 `RUSTC` 指定編譯器。
