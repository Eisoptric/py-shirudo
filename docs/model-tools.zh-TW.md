# 模型共用工具庫

共用工具庫提供四種檢查結果、六種延伸摘要，以及選用的 [R1 形式化驗證](#r1-形式化驗證)。**Operator 負責執行檢查、決定可見資料和判定結果。** 同一案例內可以在執行前辨認重複提案，在執行後只交付需要的摘要。切換供應商或語言轉接器時，資料的意義保持一致。

目前已完成[唯讀介面](../op/src/depend_shirudo_op/application/model_tools.py)和[離線測試](../tests/op/test_model_tools.py)。正式流程、提示詞和模型呼叫次數維持原狀。以下接線方式供後續整合使用。

## 資料怎麼走

1. 同一個 Operator 的工作流程選定案例、候選修補、語言轉接器和角色。每個案例的每次執行各建一個 `ModelToolRun`，傳入當次的 `Vault` 和輪次上限。瀏覽器帳號無法指定模型角色。
2. 需要預覽時呼叫 `preview()`，確認提案和範例是否出現過。[現有工具](../op/src/depend_shirudo_op/application/tools.py)仍在原定步驟完成檢查，沿用原本的權限、執行限制與紀錄。
3. 每份提案只呼叫一次 `record()`，傳入同一候選的藍隊結果。回傳的 `ModelTools` 快照可以重複讀取。只需原本四種結果時，可以繼續直接建立 `ModelTools`。
4. 模型後端取得摘要後負責傳輸。候選修補是否合格、是否可以啟用，仍由原有的程式檢查決定。讀取摘要沒有簽章、發布或變更設定的能力。

## 四種檢查結果

| 工具 | 模型讀到的內容 | 解讀限制 |
| --- | --- | --- |
| `check_patch` | 結構檢查是否通過。通過時附 `refuse_or_original` 或 `compare` | 通過只代表符合結構規則。省略原始碼、原因與自由文字 |
| `run_inputs` | 作者自己的範例序號，以及修改前後的結果類別 | 最多 10 筆。沒有輸入值、例外名稱或判分。空清單表示沒有可用觀測 |
| `compare_calls` | 公開正常案例的呼叫比對筆數 | 單位是呼叫。分開保留不同、拒絕、未完成、未到達等類別，空物件無法證明相同 |
| `history` | 先前候選修補總數 | 不帶回原始紀錄或測試內容 |

缺少的工具不會出現在目錄或摘要。收到未知欄位類別、負數筆數或無法辨識的結果格式時，建立摘要會拋出 `InvalidResult`。不要用零值取代失敗的檢查。

## 六種延伸摘要

| 工具 | 何時可讀 | 能回答的問題 |
| --- | --- | --- |
| `candidate_reuse` | 預覽、記錄 | 完全相同的修補先前提交幾次，首次和最近一次在哪一輪 |
| `input_reuse` | 提供作者自選範例時 | 哪些範例是新的、同一候選用過、別的候選用過，或同一批重複 |
| `round_progress` | 預覽、記錄 | 目前輪次、後面還有幾輪、先前提交數及不同候選數 |
| `check_status` | 記錄後 | 四種結果哪些未提供、哪些是空的、哪些有資料。結構檢查被拒絕也算有資料 |
| `outcome_changes` | 有 `run_inputs` 時 | 哪些範例的結果類別改變、相同或無法判斷。兩次都正常回傳仍可能回傳不同值 |
| `comparison_summary` | 有 `compare_calls` 時 | 多少呼叫可判定、其中多少改變或被拒絕，以及無法判定的呼叫數。未到達目標的範例另計 |

[重複判斷](../op/src/depend_shirudo_op/domain/model_summaries.py)只在單次執行的記憶體中保留提案與範例的摘要值和計數。修補以完整文字比對，空白不同就算不同。範例沿用專案的 JSON 比對方式，物件欄位順序不影響結果，陣列順序會影響結果。輸出只列序號和統計，不交付摘要值或原文。

同批重複優先標記，其次是相同候選用過，再其次是其他候選用過。**曾提交只代表出現過。** 先前檢查可能未完成，別的候選也可能需要相同範例作對照。工具不會跳過複驗或沿用舊判決。

### 預覽下一輪，只取必要資訊

```python
from depend_shirudo_op.application.model_tools import ModelToolRun
from depend_shirudo_op.domain import toolbox
from depend_shirudo_op.domain.secrecy import Vault

run = ModelToolRun(role=toolbox.BLUE, vault=Vault(), round_limit=10)
run.record(number=1, source="A", own_inputs=[{"size": 1}], results={})
run.record(number=2, source="B", own_inputs=[{"size": 2}], results={})

next_round = dict(number=3, source="A", own_inputs=[
    {"size": 1}, {"size": 2}, {"size": 3}, {"size": 3},
])
preview = run.preview(**next_round)
selected = preview.for_prompt(["candidate_reuse", "input_reuse", "candidate_reuse"])
assert list(selected["results"]) == ["candidate_reuse", "input_reuse"]
assert selected["results"]["candidate_reuse"]["first_round"] == 1
assert selected["results"]["input_reuse"] == {
    "new": [3], "same_candidate": [1], "other_candidate": [2], "within_batch": [4],
}
snapshot = run.record(**next_round, results={"compare_calls": {"same": 3}})
assert snapshot.read("comparison_summary", {})["results"]["comparison_summary"]["conclusive_calls"] == 3
```

`preview()` 可重複使用，不增加提交數。輪次從 1 起算，允許跳號。重複提交相同輪次、超出上限、結果格式不符會拋出 `InvalidResult`，不寫入歷史。跨案例、語言轉接器、套件版本或另一次執行時須重建 `ModelToolRun`。

## R1 形式化驗證

換版前可以用 `formal_verification` 回答「這份規則會改變哪些行為？」。例如從停用切到觀察，某些輸入會多出一筆「原本會拒絕」的紀錄，但原函式照常執行。這時決策不同，呼叫行為仍相同。

Operator 先固定一份可公開的基準規則、基準模式與候選模式。只有這種執行才會在 `preview()` 和 `record()` 加入驗證結果。兩個步驟各自讀取當次候選原文，模型無法指定基準、覆寫結論或要求啟用。

| 性質 | 對所有有效 UTF-8 字串的要求 |
| --- | --- |
| `same_decisions` | 兩份規則的決策完全相同，區分放行、觀察到符合條件、拒絕 |
| `same_original_calls` | 每筆輸入在兩份規則下呼叫原函式的次數相同，皆為 0 或皆為 1 |
| `preserves_original_calls` | 基準會呼叫原函式的每筆輸入，候選仍會呼叫。此項允許候選額外放行 |

每項性質分開回報。`proved` 表示在 R1 規則語意內對全部輸入成立。`counterexample` 表示至少一類輸入不符合，`differences` 只列出前後決策。`unknown` 表示候選格式不支援或無法解析，驗證沒有完成。無效的基準或模式會在建立合約時報錯。

```python
from depend_shirudo_op.application.model_tools import ModelToolRun
from depend_shirudo_op.domain import toolbox
from depend_shirudo_op.domain.r1_verification import R1Contract
from depend_shirudo_op.domain.secrecy import Vault
from depend_shirudo_spec.adapter import policy_bytes

contract = R1Contract(reference_mode="off", reference_payload=policy_bytes(0, "-"),
                      candidate_mode="observe")
run = ModelToolRun(role=toolbox.BLUE, vault=Vault(), round_limit=10, r1_contract=contract)
snapshot = run.preview(number=1, source=policy_bytes(64, "Demo").decode("utf-8"))
proof = snapshot.read("formal_verification", {})["results"]["formal_verification"]
assert proof["properties"] == {
    "same_decisions": "counterexample",
    "same_original_calls": "proved",
    "preserves_original_calls": "proved",
}
```

### 為什麼能涵蓋全部輸入

[R1 規格](../adapters/CONTRACT.md)的決策只取決於模式、是否符合區分大小寫的 ASCII 前綴，以及 UTF-8 位元組數是否超過上限。[驗證器](../op/src/depend_shirudo_op/domain/r1_verification.py)將字串分成有限個行為完全相同的類別。

1. 同一字串符合的兩個前綴必定有包含關係。只要知道最長符合的前綴，就知道兩份規則各自是否符合。加上兩者都不符合，至多三種情形。
2. 固定最長前綴後，最短可行長度為該前綴的位元組數。補上非字母的單位元組字元，就能實現任何更長的長度，同時維持該前綴分類。
3. 只有在跨過任一規則的上限時，長度條件才會改變。從最短可行長度開始，最多三段，最後一段沒有長度上界。因此比較至多九個非空類別就足夠。回傳的 `classes_checked` 是類別數。

**證明範圍只涵蓋兩份 R1 規則。** 這三項性質不代表修補有效、原函式回傳值相同、執行端實作正確或可以上線。刻意調整規則可能預期會有差異。任意 Python 程式、錯誤編碼、並行換版及部署流程均在範圍外。驗證不會更動現有簽章、觀察或自動啟用條件。

[交叉檢查](../tests/op/test_r1_verification.py)使用獨立的 Python 轉接器記錄實際決策和呼叫次數，對照 25 份小型規則的 625 組有序配對，另測試重疊前綴、空字串、中文、多位元組字元與長度邊界。這項測試用來檢查驗證器實作，完整性來自上面的分類論證。

## 兩種讀法，共用一份資料

以下是離線範例。實際接線時使用這次執行中的 `Vault` 及已通過角色檢查的結果。不可從模型傳來的 JSON 建立快照。

```python
from depend_shirudo_op.application.model_tools import ModelTools
from depend_shirudo_op.domain import toolbox
from depend_shirudo_op.domain.secrecy import Vault

view = ModelTools(
    role=toolbox.BLUE,
    vault=Vault(),
    results={
        toolbox.CHECK_PATCH: {"accepted": True, "form": {"form": "compare"}},
        toolbox.COMPARE_CALLS: {"same": 12, "different": 1, "unfinished": 2},
    },
)
facts = view.for_prompt()
catalog = view.catalog()
one = view.read("compare_calls", {})
assert one["results"]["compare_calls"] == facts["results"]["compare_calls"]
```

**先採用一次附上摘要的方式。** OpenAI 相容端點、Anthropic API 和 Claude Code 都可在同一處組裝藍隊訊息時帶入 `for_prompt(names)`。工具名稱重複時只保留第一次，指定不可用的名稱會拒絕整批。省略名稱會傳回快照內所有資料。每份資料都有 `version` 和 `results`。用這種方式不需要增加一輪模型請求，仍應量測增加的輸入 token。

**按名稱讀取留給後續實驗。** `catalog()` 提供工具名稱、說明和參數格式。`read(name, {})` 只能取回已存在的摘要，即使名稱是 `run_inputs` 也不會執行程式。模型不能指定角色、路徑、命令、案例、修補或輸入。讀取缺少的工具或傳入額外參數都會被拒絕。尚未啟用供應商原生工具呼叫。

## 權限與驗收

- 首版只開放藍隊摘要。沿用 [角色權限](../op/src/depend_shirudo_op/domain/toolbox.py)，建立與交付時都檢查。原始資料先經 [Vault](../op/src/depend_shirudo_op/domain/secrecy.py) 檢查，輸出前再次檢查，遇到保留資料就停止交付。短字串主要靠欄位白名單與來源隔離保護。
- 原始工具的執行紀錄和摘要讀取分開計數。可傳入 `note` 接收交付時間、角色、讀取方式、工具名稱、成功與否及耗時。拒絕的請求不回寫原始參數。預設不另外寫檔。
- 加入語言時，轉接器只需提供相同語意的結果。新增結果類別要先加測試，修改既有欄位意義要更新版本。服務回報已連線或提供套件清單，仍不足以證明該語言能執行修補檢查。
- 下一步先用固定的模擬回覆，比對三個後端收到的摘要、缺資料行為和請求次數。接上正式模型前另行確認用量。若日後開放模型自行選取摘要，必須先由 Operator 限制讀取次數及後續模型請求，並保留停用開關。

從專案根目錄執行 `python -m pytest -q tests/op/test_model_tools.py tests/op/test_r1_verification.py` 即可離線驗收。測試不需模型、金鑰或執行服務。
