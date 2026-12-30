// Research evidence is scoped to its original experiment, never to the live deployment.
export const research = {
  zh: {
    title: "原 Python 示範商店",
    scope: "歷史實驗 · 2026 年 12 月",
    intro:
      "三個比例來自同一套舊商店。分母是攻擊次數，同一個漏洞可能被測試多次。這些數字只適用於當時的服務與測試樣本。",
    columns: ["統計範圍", "攔截次數／總次數", "攔截率"],
    rows: ["有對應修補", "經上游修正版確認", "全部可重現"],
    note: "判定攔截成功，必須同時看到攻擊失敗和修補拒絕紀錄。單純逾時、服務失聯或程式出錯都不足以證明成功。",
    notes: [
      [
        "為什麼要看三個比例？",
        "88% 回答有修補時的表現。59% 把經修正版確認、但可能沒有修補的案例也算進去。46% 涵蓋全部可重現的測試。範圍不同，三個比例不能相加或取平均。",
      ],
      [
        "為什麼舊紀錄有 26/54？",
        "12 月 5 日的紀錄使用較早的計算方式。加入「必須有修補拒絕紀錄」這項條件後，全部可重現的攻擊中有 25 次符合。",
      ],
      [
        "效能測試怎麼做？",
        "12 月 23 日在原商店比較相同映像的兩個副本，每個副本每輪統計 26,460 個 HTTP 請求。兩輪暖機後，P95 延遲分別增加 1.1% 和 0.1%，兩輪差異的 95% 信賴區間都包含零。",
      ],
      [
        "這能代表線上效能嗎？",
        "測試使用舊執行端 0.0.1、單一用戶端依序發送請求，防護組載入 19 份修補。這個測量無法推估高併發吞吐量、今天的 OpenTelemetry 商店或其他語言的成本。",
      ],
      [
        "現在的展示能證明什麼？",
        "服務回報可確認程序已接入。隔離演練可確認註冊入口的換版行為。實際服務還需要獨立的部署與正常流量證據，才能評估該服務的效果。",
      ],
    ],
    source: "資料依據為原商店 12 月 5 日重跑紀錄、12 月 23 日延遲對照實驗及 12 月 29 日交接時確認的攔截定義。",
  },
  en: {
    title: "Original Python demo shop",
    scope: "Historical study · December 2026",
    intro:
      "All three percentages refer to the original shop. The denominators count attempts. A single vulnerability may be tested more than once. These results apply only to the service and samples tested at the time.",
    columns: ["Scope", "Blocked / attempts", "Rate"],
    rows: ["Matching patch available", "Confirmed on the upstream fix", "All reproducible attempts"],
    note: "An attempt counts as blocked only if it failed and the patch recorded a refusal. A timeout, an unavailable service or an error alone is insufficient.",
    notes: [
      [
        "Why report three rates?",
        "88% measures attempts with a matching patch. 59% includes all attempts confirmed on the fixed version, even without coverage. 46% covers all reproducible attempts. These groups overlap and their percentages cannot be added or averaged.",
      ],
      [
        "Why do older records say 26/54?",
        "The December 5 log used an earlier definition. Requiring a recorded patch refusal leaves 25 qualifying results among the 54 reproducible attempts.",
      ],
      [
        "How was performance measured?",
        "On December 23, two replicas of the same shop image were compared using 26,460 HTTP requests per replica per run. After warm-up, P95 latency increased by 1.1% and 0.1% in the two runs. Both 95% confidence intervals for the difference included zero.",
      ],
      [
        "Can I apply those results to production?",
        "The test used runtime 0.0.1, one sequential client and 19 loaded patches. It does not establish concurrent throughput or latency for the current OpenTelemetry shop or other languages.",
      ],
      [
        "What does the current demo establish?",
        "Reports confirm that processes are connected. Isolated checks demonstrate changes at registered boundaries. A live deployment and normal application traffic need separate evidence for each service.",
      ],
    ],
    source:
      "Sources include the December 5 shop rerun, the December 23 latency experiment and the December 29 handoff definition of a block.",
  },
};

export const measures = [
  [22, 25, "88%"],
  [22, 37, "59%"],
  [25, 54, "46%"],
];

export const topics = [
  {
    id: "basics",
    zh: "快速認識",
    en: "Getting started",
    entries: [
      {
        id: "purpose",
        terms: "upatch hotfix 依賴鏈 熱修復 熱替換 漏洞 使用情境",
        zh: [
          "Dependa Shirudo 解決什麼問題？",
          "當服務依賴的套件出現漏洞，團隊可能還需要時間測試升級。Dependa Shirudo 可以先在支援的函式入口加上小型檢查，稱為 upatch，暫時攔下符合規則的呼叫。完成正式升級後，再撤回這份修補。",
        ],
        en: [
          "What problem does Dependa Shirudo solve?",
          "When a dependency has a known issue, teams often need time to test an upgrade. A small check called an upatch can temporarily reject matching calls at a supported function boundary. Withdraw it after validating the official upgrade.",
        ],
        guide: "flow",
      },
      {
        id: "example",
        terms: "範例 案例 具體 例子 商品 數量 負數 示範 example quantity",
        zh: [
          "能用一筆訂單解釋觀察、強制和撤回嗎？",
          "假設舊的計價函式會接受負數數量。觀察時，修補記下這筆呼叫原本會被拒絕，仍交給原函式。強制時，負數在進入原函式前就被拒絕，正常數量照常計價。撤回完成後，新呼叫回到原來的邏輯。這是教學範例。",
        ],
        en: [
          "How would a patch change a sample order?",
          "Suppose a legacy price function accepts negative quantities. Observation records a would-be refusal and lets the original function run. Enforcement rejects negative quantities before the function runs, while regular orders are priced as usual. After withdrawal, new calls resume the original behavior. This is a teaching example.",
        ],
        guide: "start",
      },
      {
        id: "compared",
        terms: "差異 特色 創新 優勢 防火牆 WAF SCA Dependabot OSV",
        zh: [
          "和套件掃描、WAF 或直接升級有什麼不同？",
          "掃描找出與公告相符的套件版本，WAF 通常檢查進入網站的請求。熱修補在服務內的指定函式生效，也能涵蓋經過該入口的背景工作。沒有經過該入口的路徑仍需其他防護，正式升級仍是長期解法。",
        ],
        en: [
          "How does it compare with scanning, a WAF or upgrading?",
          "A scanner matches package versions to advisories. A WAF typically checks web requests. A runtime patch acts at a specific function, including background jobs that pass through it. Other paths need separate protection, and upgrading remains the long-term fix.",
        ],
      },
      {
        id: "restart",
        terms: "零停機 中斷 重開 部署 __code__ PID A B",
        zh: [
          "真的不用重啟嗎？進行中的請求怎麼辦？",
          "首次安裝執行端可能要重建映像或重啟一次。接入後，受支援的 CPython 函式可替換程式碼，其他執行端可在預先註冊的入口換掉檢查邏輯。已進入的呼叫沿用原版本，之後的新呼叫才用新版。驗收時會比對程序識別與切換前後的結果。",
        ],
        en: [
          "Does a hot swap require a restart?",
          "Initial setup can require a rebuild or restart. Thereafter, supported CPython functions can replace their code, while other runtimes can swap a check at a registered entry point. In-flight calls retain the old revision. Tests compare process identity and results on both sides of the switch.",
        ],
      },
      {
        id: "operator",
        terms: "集中式 架構 控制面 單點故障 當機 斷線 agent target",
        zh: [
          "為什麼只要一個 Operator？它離線會怎樣？",
          "Operator 集中管理發布、觀察與撤回。每個服務的執行端在本機做決策，不必為每筆請求連回 Operator。失聯時，仍在執行的程序保留最近可用的版本，新版本和撤回可能延遲。重新啟動後能否還原，取決於執行端和本機保存的狀態。",
        ],
        en: [
          "Why one Operator, and what if it goes offline?",
          "The Operator coordinates releases, observation and withdrawal. Each service checks calls locally. Running processes retain their last usable revision during an outage, so new updates and withdrawals can be delayed. Recovery after restart depends on the runtime and its saved state.",
        ],
      },
      {
        id: "support",
        terms:
          "跨語言 Java Kotlin Python Rust Go C++ C# PHP Ruby Elixir JavaScript TypeScript Node.js JVM .NET CPython BEAM 12 10 17 440",
        zh: [
          "支援 12 種語言，代表都能直接上線嗎？",
          "OpenTelemetry Demo 2.2.0 的 17 個應用與工具涵蓋 12 種語言，共用 10 組執行端。隔離演練用合成資料驗證換版與撤回。真正接入還要註冊業務入口、驗證發布內容並收到副本回報。Go、C++、Rust 等編譯型服務需要預埋入口。",
        ],
        en: [
          "Are all 12 languages ready for live use?",
          "OpenTelemetry Demo 2.2.0 maps 17 applications and tools to 12 languages and 10 runtime families. Isolated checks use synthetic inputs. Live use requires a registered application boundary, a verified release and replica reports. Compiled services such as Go, C++ and Rust need prepared entry points.",
        ],
        route: "adapters",
      },
    ],
  },
  {
    id: "trust",
    zh: "安全與可靠性",
    en: "Safety and reliability",
    entries: [
      {
        id: "ai",
        terms: "AI LLM 幻覺 模型 藍隊 紅隊 驗證 生成",
        zh: [
          "AI 寫錯修補怎麼辦？",
          "模型可以提出候選修補。Python 流程會檢查格式、在隔離環境執行範例、比對正常輸入與上游修正版，並保留部分測試資料，不讓提案端看到。通過測試仍可能漏掉邊界情況，因此發布後還要觀察、監控和保留撤回能力。",
        ],
        en: [
          "What if the AI proposes the wrong patch?",
          "Models can propose candidates. The Python pipeline checks the format, runs isolated examples, compares normal behavior and the upstream fix, and withholds some inputs from the proposer. Tests can miss edge cases, so observation, monitoring and withdrawal are still necessary.",
        ],
        guide: "flow",
      },
      {
        id: "threshold",
        terms: "300 15 900s 轉強制 觀察 誤擋 自動啟用 統計",
        zh: [
          "為什麼要 300 次真實呼叫和 15 分鐘？",
          "次數門檻讓低流量函式有實際樣本，時間門檻避免短暫尖峰讓修補立刻上線。預設兩者都要達標，從副本回報該版正在觀察起算。這是操作門檻，無法保證樣本涵蓋所有情況。v2 不把隔離演練、其他服務或舊版本的呼叫混進來。",
        ],
        en: [
          "Why 300 real calls and 15 minutes?",
          "The call threshold requires actual samples even for low traffic. The time threshold prevents a short burst from immediately promoting a patch. By default both apply from the first matching observation report. These limits cannot guarantee representative traffic. V2 separates synthetic, cross-service and past-revision counts.",
        ],
        tab: "about",
      },
      {
        id: "rollback",
        terms: "誤判 熔斷 故障 停用 暫停 退回 回滾 rollback",
        zh: [
          "遇到誤擋或修補出錯，如何恢復？",
          "觀察中若出現一次預計拒絕或修補故障，就會暫停自動啟用。先核對事件和副本，再決定重新觀察或撤回。撤回會發布較新的狀態，副本收到後才會切換。已發生的外部副作用不會自動復原。舊版 Python 修補若直接改寫回傳值，觀察模式也可能漏記，仍須比對正常呼叫的結果。",
        ],
        en: [
          "What happens after a false positive or a fault?",
          "A would-be refusal or patch fault during observation puts automatic promotion on hold. Review the events and replicas before restarting observation or withdrawing. Withdrawal publishes a newer state and takes effect as each replica receives it. Past external side effects are not undone. Older Python patches can silently change a return value even in observation, so compare normal outputs too.",
        ],
        route: "activity",
      },
      {
        id: "signature",
        terms: "信任 簽名 金鑰 雜湊 ML-DSA-87 SHA-256 防竄改",
        zh: [
          "服務怎麼知道收到的是核准的版本？",
          "執行端使用預先信任的公開金鑰驗證清單簽章，再核對修補內容摘要與適用條件。v2 另核對服務、執行環境、建置摘要、目標及世代。簽章能確認來源和完整性，不能保證修補邏輯正確。",
        ],
        en: [
          "How does a service verify an approved revision?",
          "A runtime verifies a signed manifest with preconfigured public keys, then checks the content digest and applicability. V2 also checks the service, runtime, build digest, target and generation. A signature establishes origin and integrity but cannot prove the logic correct.",
        ],
      },
      {
        id: "threat",
        terms: "供應鏈 惡意套件 未知漏洞 零日 0day 惡意依賴 supply chain zero day",
        zh: [
          "能防止惡意套件或未知漏洞嗎？",
          "這套流程針對已知問題與可定位的呼叫入口。若套件安裝時就執行惡意行為，或程式已取得程序內的控制權，入口檢查無法提供完整隔離。仍需搭配依賴審查、權限隔離與正式更新。",
        ],
        en: [
          "Does this cover malicious packages or unknown flaws?",
          "The workflow targets known issues at identifiable call boundaries. Entry checks cannot isolate installation-time behavior or code that already controls the process. Dependency review, isolation and official updates remain necessary.",
        ],
        guide: "limits",
      },
      {
        id: "privacy",
        terms: "私隱 隱私 原始碼 外送 機密 密碼 API token 資料 金鑰",
        zh: [
          "哪些資料會離開服務？",
          "一般回報包含服務識別、套件版本、已載入模組與修補狀態。Python 應用程式原始碼回傳預設關閉。外部公告查詢會送出套件識別資料，啟用外部模型後也會送出該步驟所需的分析內容。請先確認資料政策，勿在展示時公開管理權杖或完整連線設定。",
        ],
        en: [
          "What information leaves a service?",
          "Reports contain service identity, package versions, imported modules and patch state. Python application source reporting is off by default. External advisory lookups transmit package identifiers. Enabled model providers receive analysis context. Review data policies and keep tokens and full connection settings private during a demo.",
        ],
      },
    ],
  },
  {
    id: "evidence",
    zh: "展示與成效",
    en: "Demo and evidence",
    entries: [
      {
        id: "rates",
        terms: "實驗 攔截率 88% 59% 46% 22/25 22/37 25/54 26/54 分母 效果 成功率",
        zh: [
          "88%、59%、46% 分別代表什麼？",
          "這三個比例來自原 Python 示範商店，各自採用不同範圍的攻擊次數。只有攻擊失敗，而且修補確實留下拒絕紀錄，才算攔截。OpenTelemetry 的接入和換版演練另行驗收。",
        ],
        en: [
          "What do 88%, 59% and 46% represent?",
          "These rates refer to different sets of attempts on the original Python demo shop. A block requires both a failed attempt and a recorded refusal. The OpenTelemetry deployment and hot-swap checks are assessed separately.",
        ],
        tab: "study",
      },
      {
        id: "latency",
        terms: "效能 延遲 overhead latency P50 P95 P99 throughput 速度 壓力",
        zh: [
          "熱修補會拖慢服務嗎？",
          "每次進入受保護的函式都會多做檢查。原商店兩輪暖機測試的 P95 延遲分別增加 1.1% 和 0.1%，差異都在測量不確定性內。高併發、不同修補和其他語言需要另外量測。",
        ],
        en: [
          "How much latency does a patch add?",
          "A guarded call performs an extra check. In two warmed-up runs on the original shop, P95 latency increased by 1.1% and 0.1%, within measurement uncertainty. Other workloads, runtimes and concurrency levels require separate benchmarks.",
        ],
        tab: "study",
      },
      {
        id: "proof",
        terms: "440 44 10 12 17 熱換 實測 PID 不重啟 進程 跨語言 同程序 rehearsal proof",
        zh: [
          "440 項演練檢查證明了什麼？",
          "2026 年 12 月 30 日的隔離演練中，10 組執行端各完成 44 個協定步驟。每組沿用同一個測試程序，讓舊呼叫保留 A，新呼叫改用 B，再恢復 A 並撤回。這 440 步只驗證已註冊入口的換版行為。正式服務仍要核對容器 ID、程序啟動識別、修補摘要與實際呼叫結果。",
        ],
        en: [
          "What do the 440 rehearsal checks establish?",
          "On December 30, 2026, ten isolated runtime families each completed 44 protocol steps. Each fixture kept its process running while old calls retained A, new calls used B, then A was restored and withdrawn. These checks cover registered boundaries. A live service also needs matching container and process identities, revision digests and real call results.",
        ],
        route: "adapters",
      },
      {
        id: "replicas",
        terms: "3 個服務 4 個程序 28 個容器 副本 OpenTelemetry Demo 範圍 Python 付款 廣告",
        zh: [
          "為什麼 3 個服務會有 4 筆回報？",
          "面板按服務分組，再列出每個回報程序。OpenTelemetry Demo 首次接入時，推薦和評論各有 1 個 Python 程序，模擬摘要服務有 2 個。整套商店雖然啟動了 28 個容器，只有接上執行端的程序會出現在回報清單。即時數量請看「目前環境」。",
        ],
        en: [
          "Why are there four reports from three services?",
          "The dashboard groups reporting processes by service. At onboarding, recommendation and reviews each reported one Python process, and the simulated summary service reported two. The shop ran 28 containers. Only connected processes appear here. Current environment shows live counts.",
        ],
        route: "services",
      },
      {
        id: "coverage",
        terms: "0 份 已接入 版本 涵蓋率 覆蓋率 適用性 OSV 漏洞數 副本",
        zh: [
          "有公告、有服務回報，為什麼修補數還是 0？",
          "公告表示某個套件版本符合資料庫紀錄。服務回報表示程序已連線。只有修補適用於該建置、完成發布並由執行端確認載入，才有實際套用的證據。仍要看模式與呼叫紀錄，才能判斷是否真的攔截。",
        ],
        en: [
          "Why are services and advisories visible but zero patches loaded?",
          "A matching package version can have an advisory. A report shows that a process is connected. Applying a patch requires a matching build, a publication and a confirmed installation. Mode and call records determine whether a refusal actually occurred.",
        ],
        route: "services",
      },
      {
        id: "cost",
        terms: "Scan 掃描 AI token 費用 額度 成本 計費 Claude 自動排程",
        zh: [
          "按「立即掃描」會用掉 AI 額度嗎？",
          "取決於模型設定。Claude Code 停用且為目前提供者時，這輪會查詢公告並跳過模型步驟。啟用模型後，分流與候選修補可能產生費用。這個本機展示首次手動掃描後會依設定間隔繼續執行，請留意總覽上的下一輪時間。",
        ],
        en: [
          "Does Scan now use model credits?",
          "It depends on the selected provider. If Claude Code is selected and disabled, a pass checks advisories and skips model steps. Enabled triage and generation can incur charges. This demo schedules further passes after the first manual scan. Check the overview for the next run.",
        ],
        route: "settings",
      },
      {
        id: "offline",
        terms: "紅隊驗證 自動停止 演練 報告 攻擊 黑洞 隔離 模擬",
        zh: [
          "紅隊驗證頁會對真實主機發出請求嗎？",
          "這一頁只播放內建的模擬回應。失去回應時會自動停止，並在瀏覽器產生報告。報告可以展示操作流程，無法用來衡量實際防護效果。跨語言隔離演練也不會部署正式修補。",
        ],
        en: [
          "Does the Red team page contact a real host?",
          "It replays built-in responses, stops on a missing response and produces a report in the browser. The report demonstrates the workflow only. Isolated adapter checks also leave live deployments unchanged.",
        ],
      },
      {
        id: "limits",
        terms: "生產環境 production 邊界 限制 失敗 風險 原生 C 擴充 零日",
        zh: [
          "什麼情況下不能靠熱修補？",
          "未接入的呼叫路徑、未支援的原生函式、需要改變資料結構或整個協定的問題，都可能超出修補能力。這是研究預覽版。部署前仍需獨立審查、正常流量測試和復原計畫，並安排正式升級。",
        ],
        en: [
          "Where does hot patching fall short?",
          "Unregistered call paths, unsupported native functions and changes to data structures or protocols can be outside its scope. This is a research preview. A deployment still needs review, representative traffic, a recovery plan and a scheduled upgrade.",
        ],
        guide: "limits",
      },
    ],
  },
];
