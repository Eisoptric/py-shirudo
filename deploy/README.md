# Target installation and trust

Start with a disposable CPython process. Run the [signed demo](../README.md) first. The software is a research preview. Keep a separate upgrade and restart plan.

## A local service

Install both packages in the service environment from a clean checkout.

```sh
python -m pip install ./spec ./target
```

A normal wheel installs `depend_shirudo.pth` to load the boot module. Editable installs do not install that hook. You can instead use `depend-shirudo bundle --out ./runtime` in a new directory and mount that directory read-only on `PYTHONPATH`. It includes the runtime, the spec, startup integration and the license.

The operator writes a private `target.env` for local clients and enrolled Docker Desktop containers. Inject the values through the lab's secret manager. Verify the public key independently. Do not copy the operator directory or its private signing key. The management token stays on the operator host.

| Variable | Scope |
| --- | --- |
| `DEPEND_SHIRUDO_KEYS` or `DEPEND_SHIRUDO_KEYS_DIR` | Base64 raw public keys or a trusted directory containing *.pub files. Without keys, no tree is accepted. |
| `DEPEND_SHIRUDO_OP_URL` | Direct reports and default tree location. Use the generated loopback address only on the same host. |
| `DEPEND_SHIRUDO_DOCKER_OP_URL` and `DEPEND_SHIRUDO_DOCKER_CERT` | Generated together for the HTTPS listener on Docker Desktop. The second value contains the public TLS leaf in base64 DER. |
| `DEPEND_SHIRUDO_TREE_DIR` or `DEPEND_SHIRUDO_TREE_URL` | Select a local directory or a separate signed-tree service. Use one source. |
| `DEPEND_SHIRUDO_KEYS_EPOCH` | From `target.env`. A new process accepts no key list older than this, so no key that was replaced before. |
| `DEPEND_SHIRUDO_STATE_DIR` | A writable directory that outlives the process, private to the service. Remembers the epoch over restarts. |
| `DEPEND_SHIRUDO_REPORT_TOKEN` | Target bearer credential for direct reports. Never use the admin token here. |
| `DEPEND_SHIRUDO_REPORT` | `off`, `log` or `http`. Defaults to direct reporting if an operator URL is set, otherwise off. |
| `DEPEND_SHIRUDO_ONLY` | Restrict startup to matching service commands. |
| `DEPEND_SHIRUDO_SEND_SOURCE` | Disabled by default. Enables sharing application code over direct reports. Check consent and retention first. |

## Docker Desktop on macOS

The same generated `target.env` works on the Mac and inside a local Linux container. The Mac uses `http://127.0.0.1:8780`. Inside Docker, the target detects `/.dockerenv` and selects the separate `https://host.docker.internal:8781` endpoint when the profile includes a loopback operator and the Docker settings. See [Docker Desktop networking](https://docs.docker.com/desktop/features/networking/networking-how-tos/).

1. Start the new operator on the Mac. Check that it prints the Docker endpoint. The two sockets bind only to IPv4 loopback. The second socket serves the signed tree and accepts authenticated reports and filtered log events. It has no dashboard or management API.
2. Rebuild the service with **both** new target and spec packages, or remount a new bundle. Recreate the container with the newly generated `--env-file /path/to/target.env`. For Compose, use the file as the service's `env_file`. A restart alone keeps the old environment. Never bake the file into an image.
3. Leave `DEPEND_SHIRUDO_TREE_URL`, `DEPEND_SHIRUDO_REGISTRY` and `DEPEND_SHIRUDO_TREE_DIR` unset when using the operator's tree. Explicit sources take precedence. Keep the HTTPS name and certificate paired. Do not substitute a plain HTTP URL or disable TLS verification.
4. Check that the same process accepted a signed generation. When direct reporting is enabled, confirm its replica, payload and mode in the dashboard. With `DEPEND_SHIRUDO_REPORT=off` verify locally. No remote event is expected.

The private TLS file `keys/docker-tls.pem` is separate from the ML-DSA tree signer. It lasts 365 days. Keep it on the operator host. Before expiry, stop the operator, move only that file into private offline storage, restart and recreate the enrolled containers with the replacement profile. The old TLS certificate will no longer authenticate the new listener. Do not move or replace the tree signing key during routine TLS rotation.

### Check enforcement before measuring

A healthy HTTP service or a started engine can still be waiting for a patch. In the **serving Python process**, after importing the protected function, use the ID and SHA-256 from the approved release. For example, put the following in a test readiness check.

```python
import depend_shirudo

def check_protection(expected_id, expected_sha256):
    if not depend_shirudo.wait_for_enforcement(expected_id, expected_sha256, timeout=20):
        raise RuntimeError("Expected signed guard is not enforcing. Exclude this trial.")
```

A matching result confirms a snapshot of loaded state. Test representative behavior separately. If the process restarts, the guard changes or the circuit breaker withdraws it, check again. Running a new Python interpreter cannot inspect an existing worker.

## Remote labs

The management server accepts loopback only. If a separate host must report,
terminate HTTPS at a trusted gateway and allow only the exact report routes
`POST /v1/reports` and `POST /v1/logs`. If serving signed trees, explicitly allow
only the expected tree paths. Deny the dashboard, `/api/` and all other routes.
Keep bearer headers and request bodies out of proxy logs. Limit request size
and rate, validate TLS, protect the local proxy hop and rotate shared tokens.
Redirects are not supported for credential-bearing requests.

Prefer direct reports. For a log collector, use a dedicated depend-shirudo stream
and the filtering helper `depend_shirudo_op.interface.service.ingest.forward`.
It accepts an iterable of lines, the HTTPS base URL and a report token obtained
from secret storage. It strips collector prefixes and drops unrelated events.
Do not forward raw container logs. Source code is omitted from log reports.
Use the preview target and collector together. The collector rejects old report
chunks without the `inventory-v1` marker. Only read a dedicated, trusted stream.

The [Compose](docker-compose.yml), [Kubernetes](kubernetes.yaml) and
[bundle](bundle.Dockerfile) files are experimental templates. The target can
receive a signed tree without exposing a listening port. Provision your own
HTTPS location and public keys before use. Do not expose the management port.

## Docker Desktop 與驗收

在 Mac 啟動新版 Operator。本機維持 `127.0.0.1:8780`，Docker Desktop 專用 HTTPS 入口預設使用 `host.docker.internal:8781`。兩個服務只綁定本機回環。第二個入口只提供簽章資料及授權回報，不提供管理功能。使用相同的 `target.env` 時，Target 在容器內會依 `/.dockerenv` 選擇 Docker 入口。

請同時更新 spec 與 Target，重建映像或更換 bundle，再用新的 `target.env` **重建容器**。只重啟舊容器會保留原本的環境變數。使用 Operator 提供的修補時，請移除另外指定的 tree 網址、目錄和 Registry。請勿改用明文 HTTP。若沒有 Docker Desktop 的主機回環轉送能力，請依上方 Remote labs 設定獨立 HTTPS 入口。

驗收請在實際服務行程載入目標函式後執行上方 `check_protection`。逾時、只有觀察模式、摘要不符或未載入時，該次實驗不得計入受保護組。回報關閉時請在行程內驗證。請另外確認正常呼叫與應攔截的合成案例都符合預期。

Docker 的 TLS 憑證有效期為 365 天。到期前停機，將 `keys/docker-tls.pem` 移至私有備份後重啟，再以新的設定重建容器。保留原本的修補簽章金鑰。

## 回報與信任

只在同一台主機使用本機設定。遠端回報必須透過 HTTPS，僅允許指定的回報與簽章檔案路徑，
禁止代理管理 API。不要轉送整份應用程式日誌。Target 只需要可信公鑰及必要的回報權杖。
升級後請從新版本的專用資料流開始收集，舊版報告片段會被略過。
原始碼分享預設關閉，啟用前請先確認用途、保留政策與模型服務的資料範圍。
