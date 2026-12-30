# 跨語言底層方法替換 M1

M1 讓應用在同一個程序中更換已註冊方法的實作。原本持有穩定入口的呼叫端可以沿用同一個參照。執行中的呼叫使用進入時取得的實作，下一次呼叫才看到新版。

## 先確認能換哪一層

在真正執行業務邏輯的位置接入。例如計價流程為 `total → unit → 計價實作`，把 `unit` 的方法本體接上切換點後，直接呼叫 `unit`、或經由 `total` 呼叫，都能切換。直接持有原始私有函式或呼叫未接入的第三方方法，仍會走原始程式。編譯型語言須先把切換點及替代實作編入服務。新實作超出本機表格時需要新建置。各程序、工作執行緒或副本須依其記憶體邊界接入。

和 CPython v1 的函式程式碼替換分開使用。M1 只接受已建置的本機方法索引，沒有遠端程式碼、任意位址、動態載入器或類別名稱。各實作必須維持相同的參數、回傳型別、非同步語意及錯誤合約。動態語言的型別與業務相容性仍需由服務測試確認。

| 語言 | 切換方式 | 實作與可執行範例 |
| --- | --- | --- |
| Python | 類別描述器保留既有綁定，進入時取得實作，支援協程 | [MethodSlot](../target/src/depend_shirudo/domain/method_slot.py) · [推薦服務](python/otel/offline.py) |
| JavaScript、TypeScript | 穩定的 `entry` 保留接收者、參數、Promise 與例外 | [Node](node/method.cjs) · [型別宣告](node/method.d.cts) · [TypeScript](node/method-example.mts) |
| Java、Kotlin | JVM 的 `VolatileCallSite` 切換同型別 `MethodHandle` 目標，呼叫端保留 `dynamicInvoker` | [JVM](jvm/src/dev/dependshirudo/runtime/MethodSlot.java) · [Kotlin](jvm/examples/MethodPrice.kt) |
| C# | 使用 `Interlocked.CompareExchange` 切換不可變委派快照 | [.NET](dotnet/Runtime/MethodSlot.cs) · [範例](dotnet/Fixture/Program.cs) |
| Go | 泛型函式表與原子指標，方法入口呼叫 `Pin().Body` | [Go](go/method.go) · [範例](go/cmd/conformance/main.go) |
| C++ | 以 C++17 原子操作切換共享快照，方法簽名由模板限制 | [C++](cpp/method.hpp) · [範例](cpp/fixture.cpp) |
| Rust | 讀寫鎖內複製函式指標，離開鎖才呼叫 | [Rust](rust/src/method.rs) · [範例](rust/fixture.rs) |
| Ruby | 以互斥鎖切換不可變的可呼叫物件，保留關鍵字與區塊 | [Ruby](ruby/method_slot.rb) · [範例](ruby/fixture.rb) |
| PHP | 每個常駐 worker 各自持有閉包表與唯讀快照。需要參照傳遞的函式應用原簽名呼叫已固定的閉包 | [PHP](php/MethodSlot.php) · [範例](php/fixture.php) |
| Elixir | 每個 BEAM slot 由 Agent 序列化更新，呼叫端取出同元數函式後執行 | [Elixir](beam/lib/method_slot.ex) · [範例](beam/conformance.exs) |

## 單一 Operator 和版本生命週期

1. 在服務建置中固定原版為 0，替代實作為 1 到 65535。以服務、runtime、build_sha256 和 target 綁定同一份表格，索引或程式內容變動就產生新建置。每個服務目前有一個 v2 目標。原有 R1 綁定仍只接受 R1。
2. M1 綁定另設 `format` 為 `depend-shirudo.method-m1`。使用 [共用格式](../spec/src/depend_shirudo_spec/adapter.py) 的 `method_bytes(variant, previous)` 和 `manifest_bytes(..., format=METHOD_FORMAT)` 準備資料。這些函式只序列化，不會自動簽章。發布仍走[原有 Operator](README.md#v2-單一-operator-介面)及已核准的簽章封包。
3. `observe` 的 `variant` 是待觀察的方法，`previous` 必須等於目前有效的方法。新副本也以這個已核准的舊版提供服務。避免為了觀察而重做一筆有副作用的業務操作。Python 的 `observe(variant, *args, **kwargs)` 必須同步、唯讀且明確回傳布林值。未提供、發生例外或結果不相容都會暫停自動啟用。這種檢查不保證候選方法和原版完全等價。
4. `enforce` 須有同一份內容、下一世代的獨立核准封包。原 Operator 仍要求 300 次真實呼叫、至少 900 秒、回報連續且無異常。已註冊的本機實作在提交時原子切換。若要回到先前的替代實作，須再走新世代的觀察與啟用。
5. `off` 使用新世代和 `method_bytes(0)` 撤回。回復原始方法不會改寫已在執行中的呼叫，也不能回復已發生的外部副作用。

## 接收端

Python 可將 `MethodSlot` 傳入 [GuardClient](../target/src/depend_shirudo/application/guard_client.py) 的 `method_slot`。先建構並綁定，再把入口交給業務服務。部署時為每個目標使用獨立的持久化目錄。下例展示切換點位置，尚未接收正式封包。

```python
from depend_shirudo.domain.method_slot import MethodSlot

class Cart:
    def base(self, cents):
        return cents

    def corrected(self, cents):
        return max(0, cents)

    unit = MethodSlot(base, corrected, observe=lambda variant, cart, cents: type(cents) is int)

    def total(self, cents):
        return self.unit(cents)

cart = Cart()
total = cart.total
assert total(7) == 7
```

其他執行端可用同一接收套件的 [NativeMethodPort](../target/src/depend_shirudo/application/method_port.py) 對接本機服務。服務擁有本機整合方式，需提供兩個可信任的回呼，並以 `method_slot=port` 建立同一個 GuardClient。這是目標端的同步工作，無需第二個 Operator。

- `install(update)` 只接收經驗證的選擇資料，把 `generation, mode, variant, previous` 交給該服務的本機方法表。在本機程序內完成，或走服務自行保護的本機通道。
- `snapshot()` 從執行中的方法表取得實際世代、模式、候選索引、有效索引，並提供按世代計數的呼叫、相容性失敗與故障數。回傳 `MethodReceipt`。版本不符就不確認安裝。服務重啟時須重建對應的接收端與 boot ID。
- 在既有定時工作呼叫 `sync()`。預設是合成流量。只有在整合真實業務方法與觀察證據之後才可以回報真實流量。測試程式中的行協定限隔離環境使用。

## 驗收

- [本機演練](rehearse.py) 在同一批程序驗收 R1 和 M1。每個執行端 44 項 R1 檢查及 35 項方法檢查。方法測試驗證 7 → 14 → 21 → 14 → 7、在途呼叫、無效選擇、世代回退及副本加入。管理面板將隔離驗收和服務安裝分開顯示。
- [跨語言聯測](../tests/integration/test_method_runtimes.py) 用單一暫存 Operator 和十個獨立測試程序，使用模擬時鐘及驗證替身，驗證選擇資料、候選跟有效版本、門檻和撤回。
- [Python HTTP 聯測](../tests/integration/test_adapter_http.py) 驗證真正的 loopback HTTP、綁定方法與重啟。另有 [Python 推薦服務](python/otel/README.md) 和 [Node 付款處理函式](node/otel/README.md) 實際映像內的隔離驗收。這些結果不能當成營運中服務的發布紀錄。

從專案根目錄執行，需先備妥各語言 SDK 或本機快取映像。

```sh
python3 adapters/rehearse.py --output /tmp/methods.json
DEPEND_SHIRUDO_TEST_METHODS=1 python3 -m pytest -q tests/integration/test_method_runtimes.py
python3 -m pytest -q tests/target/test_method_slot.py tests/integration/test_adapter_http.py
```
