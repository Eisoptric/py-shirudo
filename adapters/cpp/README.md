# C++17 程序內修補入口

`guard.hpp` 只依賴 C++17 標準函式庫。可在匯率服務的原始碼中預先註冊明確的函式入口。第一次接入需要重新建置，後續在同一程序以較高世代替換規則快照。這個目錄只提供執行端與隔離測試，尚未把它編入 OpenTelemetry 的 `currency` 映像。

每個接點持有一個長存的 `Slot`，每筆呼叫保存自己的 `Pin`。短鎖只涵蓋取得或交換不可變快照，執行原函式時不持鎖。下例以整數結果示範。若呼叫跨越非同步邊界，請將 `pin` 按值保留到工作完成。

```cpp
#include "guard.hpp"

depend_shirudo::Slot currency_label;

int route(std::string_view label, int (*original)(std::string_view)) {
    const auto pin = currency_label.pin();
    const auto verdict = pin->check(label);
    // 回報只需 generation 和 decision。
    return verdict.invoke(original, label);
}
```

`observe` 會留下 `would_block` 決策並原樣執行原函式一次。`enforce` 命中時丟出 `depend_shirudo::Blocked`，服務邊界應將它映射成應用程式約定的拒絕回應。其他例外原樣傳出。標籤必須是有效 UTF-8。

主機完成簽章、服務範圍、建置與世代驗證後，才能把已核准欄位交給 `Slot::replace`。失敗回傳 `false` 並保留現役快照。撤回使用更高世代及 `Mode::off, 0, "-"`。程序重啟後的世代保存和載入由主機負責。

- `./test.sh` 編譯並執行單元測試，包含並行更新、在途呼叫及回傳參照與例外。
- `./run.sh` 編譯並啟動 [R1 標準輸入測試程式](../CONTRACT.md)。只供本機合成資料驗證，請勿接入正式控制通道。可用 `CXX` 指定編譯器。
