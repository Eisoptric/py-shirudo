"""OpenTelemetry Demo 2.2.0 application and tool bindings. Never infer live capability from a row."""

# name, display label, language, runtime, role, rollout stage
SERVICES = (
    ("recommendation", "推薦", "Python", "cpython", "application", 0),
    ("product-reviews", "評論", "Python", "cpython", "application", 0),
    ("llm", "預存摘要", "Python", "cpython", "application", 0),
    ("payment", "付款", "JavaScript", "node", "application", 1),
    ("ad", "廣告", "Java", "jvm", "application", 1),
    ("fraud-detection", "交易事件處理", "Kotlin", "jvm", "application", 2),
    ("frontend", "商店伺服器", "TypeScript", "node", "application", 2),
    ("cart", "購物車", "C#", "dotnet", "application", 2),
    ("accounting", "會計事件", "C#", "dotnet", "application", 2),
    ("email", "寄信", "Ruby", "ruby", "application", 3),
    ("quote", "報價", "PHP", "php", "application", 3),
    ("product-catalog", "商品目錄", "Go", "go", "application", 4),
    ("checkout", "結帳", "Go", "go", "application", 4),
    ("currency", "匯率", "C++", "cpp", "application", 4),
    ("shipping", "運費", "Rust", "rust", "application", 4),
    ("load-generator", "流量工具", "Python", "cpython", "tool", 5),
    ("flagd-ui", "旗標管理", "Elixir", "beam", "tool", 5),
)
RUNTIME = {row[0]: row[3] for row in SERVICES}

# A separate Go reporter inside each container. These bindings never attest
# to the service runtime or to the business methods listed above.
HEALTH_TARGET = "container.health.memory_report"
HEALTH = {"health-" + service: "go" for service in RUNTIME}

