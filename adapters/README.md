# depend-shirudo 執行端轉接器

OpenTelemetry Demo 2.2.0 的 17 個服務及工具共用現有的 `depend-shirudo-op`。每種執行環境提供可嵌入的檢查入口，管理面板的「跨語言轉接器」頁面分別顯示服務回報、隔離測試結果和有效版本。沒有第二個常駐 Operator。

本機 Demo 的[套件清單轉送器](otel/README.md)另提供 14 個服務和工具的 v2 容器回報，與原有的三個 Python 程序內服務並列顯示。容器清單不提供業務呼叫次數或修補啟用證據。

## 底層方法替換

十組執行端提供 [M1 方法替換](METHODS.md)。應用在建置或啟動時把原方法與候選實作註冊在同一個位置。換版時，同一個呼叫端下一次進入該方法就會取得新實作。已進入的呼叫繼續使用原本的版本。原有的 R1 仍用來檢查呼叫條件，兩種格式分別驗證。

## 目前能驗證的範圍

| 執行端 | 對應服務 | 接入方式 |
|---|---|---|
| [Python](python/README.md) | recommendation、product-reviews、llm、load-generator | 固定入口、同步及非同步呼叫、經過驗證的 v2 更新 |
| [Node.js](node/README.md) | payment、frontend 伺服器端 | JavaScript 穩定函式參照、TypeScript 型別、Promise 與 callback |
| [JVM](jvm/README.md) | ad、fraud-detection | Java 17 相容入口，Kotlin 共用 JVM 實作 |
| [.NET](dotnet/README.md) | cart、accounting | C# 不可變快照與委派 |
| [Ruby](ruby/README.md) | email | 短鎖交換快照 |
| [PHP](php/README.md) | quote | 長駐單執行緒事件迴圈 |
| [Go](go/README.md) | product-catalog、checkout | 原子指標與固定 unary 入口 |
| [C++](cpp/README.md) | currency | C++17 共享快照 |
| [Rust](rust/README.md) | shipping | Arc 快照 |
| [BEAM](beam/README.md) | flagd-ui | Elixir 受監督的規則表 |

首次整合時，應用程式必須明確註冊需要保護的入口。後續交替使用不同的 R1 修補實例，呼叫進入時固定一個不可變快照，完成前保留該版本。R1 的第一個可攜規則依字串的 UTF-8 位元組上限和指定前綴決定是否拒絕。規則不含可執行程式碼。移除一份修補也要使用更高世代，並留下明確的 off 記錄。

隔離測試確認的是已註冊入口的換版行為。它不證明未接入的第三方函式、瀏覽器端程式或正在營運的服務已受保護。原先 Python v1 的函式熱替換與簽章清單繼續使用原本格式。其他語言的 R1 函式庫本身不負責簽章信任，正式接入前仍需可信的驗證與回報整合。

## 重現隔離演練

從儲存庫根目錄執行。所有輸入都是內建的合成字串。每個執行端只啟動一次，整批演練結束時關閉。若環境缺少特定工具，該列會保留未通過狀態。

```sh
python3 adapters/rehearse.py --runtimes python,node,jvm --output /tmp/three-runtimes.json
python3 adapters/rehearse.py --output /tmp/ten-runtimes.json
```

每個執行端的 README 說明本機編譯器或預先備妥的 Docker 映像。從原始碼執行的 Operator 可明確設定 `DEPEND_SHIRUDO_ADAPTER_LAB=1` 開啟管理員專用的「執行隔離演練」按鈕。這個選項預設關閉。只應在可信任的本機原始碼工作區啟用。請求不能指定程式、路徑、規則或主機。輪詢既有的 `/api/state` 即可取得結果。只有 wheel 的環境仍能讀取面板，但不執行外部原始碼樹的測試工具。

另有三個使用本機既有官方映像的隔離接點測試，不會接觸運行中的展示服務。請先閱讀各自的說明。

- [推薦服務](python/otel/README.md) 在隔離 Python 程序內使用原 gRPC handler 和本機商品目錄替身。
- [付款服務](node/otel/README.md) 測試原 Node.js 處理函式。付款提供者是替身，沒有真實交易。
- [廣告服務](jvm/otel/README.md) 使用原廣告服務和受控的 gRPC 呼叫端。檢查只在呼叫端生效，尚未覆蓋伺服器內部方法。

## v2 單一 Operator 介面

每個服務在 `<data>/adapter-v2/enrollments/<service>.json` 有一個本機核准的綁定。包含 `build_sha256`、`target`、`report_token_sha256`。最後一項是獨立高熵服務權杖的摘要。服務名稱用登錄表內的短名。既有 v1 管理與回報權杖不應用作 v2 服務權杖。每個服務限一個已註冊目標。預設使用 R1，使用 M1 時須明確指定 `"format": "depend-shirudo.method-m1"`。此預覽版不自動產生憑證或匯入既有私鑰。

- 受信任的公開驗證金鑰由管理者獨立配置在 `adapter-v2/trusted/`。目前 v2 接受與 Python 驗證器相容、嚴格檢查版本及用途的封包。原 Java 原型的混合簽章不會被自動轉換。
- 管理端的 `POST /api/adapters/feeds/<service>` 接受預先核准的簽章封包。封包包含三個嚴格 Base64 欄位 `manifest`、`signature`、`payload`。小型 R1 內容直接隨封包送出。管理 API 沿用面板權限檢查。
- 執行端用獨立服務權杖讀取 `GET /v2/feeds/<service>/manifest`，在安裝前仍須驗證原始清單、簽章、內容摘要、建置、目標、執行環境和世代。沒有新內容時繼續使用本機最後可用版本。Python 的 [GuardClient](../target/src/depend_shirudo/application/guard_client.py) 提供同步方法，請在定時工作呼叫，避免放進業務請求路徑。
- `POST /v2/reports` 用獨立的服務權杖和 `X-Depend-Service` 標示服務。回報依實例、啟動 ID、序號去重。套件以生態系、名稱與版本區別。測試資料與真實觀察資料分開保存。尚無發布時使用世代 0、off 和 64 個零組成的摘要。傳輸格式見 [回報程式](../op/src/depend_shirudo_op/application/adapter_reports.py)。
- 觀察和停用可以直接接收已核准的新版本。強制執行需要另一份已簽章的相同內容、下一世代，且前一版正在觀察。未達門檻時只能等待。既有 Operator 的定期工作會重查至少 300 次真實呼叫、至少 900 秒、有效副本與無暫停原因。沒有已核准的強制版就不會自行產生一份。
- `feeds/` 和 `reports/` 與舊版資料分開。發布批次在各程序逐步生效，不能假設所有容器同時切換。保護範圍以實際回報的綁定為準。

[本機端到端測試](../tests/integration/test_adapter_http.py) 使用暫存的回報資料、可控時鐘與驗證替身，涵蓋觀察、待啟用、撤回、重啟及失聯情況。沒有使用正式簽章金鑰。
