# OpenTelemetry Demo 2.2.0 多語言套件回報

這是本機 Demo 的容器套件清單轉送器。既有三個 Python 服務仍使用程序內回報。其餘 14 個應用服務和工具由同一個主機轉送程式經 `/v2/reports` 提交清單。這些資料只用於顯示容器是否在執行、套件來源與版本。回報本身不表示應用程式健康、模組已被呼叫或已套用修補。

## 清單來源與範圍

| 服務 | 清單來源 |
|---|---|
| payment、frontend | 容器中 node_modules 的 package.json，含巢狀相依版本 |
| ad、fraud-detection | 應用程式 JAR 與可讀到的 Maven 資料。合併封裝可能遺失來源資訊 |
| accounting、cart | 發布時的 .deps.json，含單檔程式內嵌的清單 |
| email、quote | RubyGems 安裝清單與 Composer installed.json |
| checkout、product-catalog | Go 執行檔的模組建置資訊 |
| currency | Alpine 已安裝的系統套件，未涵蓋全部 C++ 函式庫 |
| shipping | 固定版本的 Cargo.lock 與執行檔保留的套件路徑交集，會低估實際連結數量 |
| flagd-ui | BEAM 發布目錄內含 .app 的應用程式 |
| load-generator | Python 安裝清單。名稱格式與既有 Python 端一致，不啟動負載 |

資料以生態系、套件名稱與版本合併。套件清單包含不同版本及系統套件，不表示服務實際載入的模組數。其他 11 個基礎設施容器不在本機的應用服務目錄。

容器內的 [M1 健康回報](health/README.md) 另有獨立的服務身分、方法與簽章範圍。套件清單不會計入 M1 的啟用門檻。

## 本機使用

照常使用 Demo 的啟動與停止檔。轉送器在主機執行，不會將 Docker socket 或回報權杖掛入容器。每次轉送會檢查 Compose 專案、服務、容器名稱、映像 ID 和執行狀態。每批完成後等待 15 秒。停止或暫停的容器不再送出回報，距最後回報 60 秒後面板標示離線，合併清單排除其資料。

首次建立清單需使用專案虛擬環境的 Python 3.11 以上版本。從儲存庫根目錄執行以下指令，三個參數依序為本機 Demo 目錄、同一個 Operator 的實驗目錄與本機 OpenTelemetry Demo Git 目錄。後者需已取得 `inventory.py` 指定提交的 Cargo.lock。準備完成後，由 Demo 的 `relay.py` 在獨立執行緒呼叫 `heartbeat.run(base, listener, shutdown)`。其中 listener 檢查本機面板程序與連接埠，shutdown 是轉送器的停止事件。

```sh
.venv/bin/python -B adapters/otel/prepare.py "$DEMO" "$LAB" "$OTEL_SOURCE"
.venv/bin/python -B -m pytest -q adapters/otel/test_inventory.py
```

`prepare.py` 只建立缺少的綁定，不會覆寫既有服務的授權。清單按映像 ID 保存於本機私有目錄 `inventory-v2/`，該目錄含服務專用權杖，不可提交或打包。相同映像重啟沿用清單。若更換映像，原綁定會停止回報，需重新確認來源和綁定。容器執行期間臨時安裝的套件不會由心跳自動重讀。

`inventory-status.json` 僅包含最近一次轉送時間、各服務項目數或錯誤類型。v2 回報一律使用第 0 代、停用模式與零次呼叫，獨立於原有 Python 公告比對、簽章清單與自動啟用判斷。
