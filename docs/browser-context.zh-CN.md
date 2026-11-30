# 浏览器上下文

[English](browser-context.md) | 中文

通过可选的 Playwright 入口记录独立 Chromium context，保存操作、页面、frame、请求、重定向、Service Worker 流量、下载摘要、截图和隐私过滤后的 HAR。记录使用现有上下文接口导入，沿用签名 Bundle 和离线阅读副本。

## 为什么需要浏览器上下文

一次网页研究可能包含打开页面、读取正文和截图，而同一批浏览器进程还在处理其他页面。
系统遥测记录进程及其网络、文件活动；页面、frame 和操作 ID 则补充任务级上下文，
用于逐项查看操作及保存的结果。

Playwright 入口在浏览器侧记录这些原生身份。调查“打开、读取、截图”这类任务时，
可以从 Agent 工具结果进入对应操作，再查看页面、正文或图片。
请求、重定向和后台 worker 保留各自引用，供调查时核对它们与操作的关系。

已有工具可以使用 Python 入口；需要直接连接 Agent 时，可使用内置 stdio MCP 服务。
需要进程、文件和网络证据时，再按[部署指南](zh-CN/deployment-modes.md#再按内核边界选择采集器)
配置 Linux 系统采集。

## 安装

使用 Python 3.12 或更新版本，创建独立环境：

```sh
python3 -m venv .venv-browser
.venv-browser/bin/python -m pip install -r python/browser-requirements.txt
.venv-browser/bin/python -m playwright install chromium
```

Linux 需要浏览器的系统依赖时，使用该环境的 `python -m playwright install-deps chromium`，按环境要求取得软件包管理权限。依赖文件固定 Playwright 1.65.2 及其配套浏览器，采集记录保存实际浏览器版本。

## 记录任务

将 `PYTHONPATH` 指向仓库的 `python` 目录，在异步工具处理函数中调用：

```python
from agentprov.browser import Browser

placement = {
    "producer_id": "node-a", "namespace": "research",
    "instance_id": "sandbox-42", "generation": "launch-1",
}
async with Browser("browser.jsonl", placement) as browser:
    page = browser.first_page
    await browser.operation(page, "navigate", "https://example.com/")
    result = await browser.operation(page, "read_text")
    await browser.operation(page, "screenshot")
```

`new_page()` 创建页面；`operation(page, "click", selector)` 使用 Playwright locator 点击元素。同一页面的操作串行，不同页面可并发。返回值包含作用域、页面和操作 ID。未完成的操作保留 `unknown`，不自动重试。

入口自行管理全新浏览器 profile/context，启用 Chromium 沙箱，使用仅本机可访问的调试连接和最小进程环境，退出时清理 profile。Linux 需要允许该浏览器创建用户命名空间。受限的 Ubuntu 环境可按 [Chromium 指南](https://chromium.googlesource.com/chromium/src/+/main/docs/security/apparmor-userns-restrictions.md) 配置限定浏览器路径的规则。沙箱不可用时启动失败，不自动降级。工作负载的文件、网络权限由部署环境限制。

## 阅读和分享

### 通过 MCP 接入 Agent

可选的 stdio 服务管理同一个带采集能力的浏览器。在 Agent 的 MCP 配置中使用绝对路径，并指定一个新的私有采集目录：

```json
{
  "mcpServers": {
    "browser": {
      "command": "/path/to/.venv-browser/bin/python",
      "args": ["-m", "agentprov.browser_mcp", "--capture-dir", "/private/captures/task-1",
        "--producer-id", "node-a", "--namespace", "research",
        "--instance-id", "sandbox-42", "--generation", "launch-1"],
      "env": {"PYTHONPATH": "/path/to/AgentProvenance/python"}
    }
  }
}
```

先用 `browser_pages` 获取默认页面，用 `browser_new_page` 创建其他页面，再调用 `browser_execute(page_id, action, value)` 执行操作。等待超时后，用 `browser_result(operation_id)` 查询原操作，不要重新发起。等待、执行和采集各有状态字段。调用方取消时停止等待；服务关闭时取消待处理任务并关闭自身浏览器。

bridge 重启后复用原私有采集目录，`browser_result` 可从持久日志恢复原 receipt，无需启动浏览器或执行动作。缺少结果时保持 `unknown`，历史 receipt 保留原 scope 和 generation；查询限制在当前 producer／namespace／instance 的历史内，ID 冲突或日志损坏返回明确缺口。动作派发前先持久记录受理事件。入口使用 stdio，不开放 HTTP 端口或会话续接协议。

通过 `agentprov launch` 或已支持的 hooks／会话适配记录 Agent。将 `CAPTURE_DIR/browser.jsonl` 导入同一个 Run 后生成关联：

```sh
agentprov context import --run RUN --harness browser --file CAPTURE_DIR/browser.jsonl
agentprov context project --run RUN
agentprov context links --run RUN --entry AGENT_RESULT_ENTRY_ID
```

工具结果中的 `browser_operation` 在正文筛选前提取，basic 模式也保留。完整作用域、页面、操作 ID 和动作类型共同匹配原生记录。hooks 和会话文件中的同一次调用均可跳转；多个调用争用同一操作时，保留 `browser_operation_unresolved`。关联依据为 `source_asserted_native_identity`，规则版本为 `browser-mcp/v1`。查询结果不新增执行关系，网络请求继续保留自己的原生作用域。

签名导入保留这些引用。离线副本排除支撑操作时移除相应跳转，调用方原始引用仍保留。每个服务最多记录 1,024 次操作，同时待处理上限为 32 次，单次结果最多返回 32 KiB 页面文字。`--no-screenshots`、`--no-har` 在采集端关闭对应内容。页面文字、URL 和工具输入可能包含私密数据，分享前需同时检查 Agent 上下文与浏览器附件。

### 导入独立采集记录

```sh
agentprov context import --run research --harness browser --file browser.jsonl --capture detailed
agentprov context project --run research
agentprov context list --run research
agentprov dashboard export --run research --output research.zip
```

`--capture basic` 保留身份与操作摘要，省略可选的原始记录、结果正文、截图和 HAR。`--capture-attachments=false` 可独立关闭附件存储。采集端的 `screenshots=False` 跳过像素获取，`har=False` 跳过 HAR 构建，原生网络事件仍保留。使用 `context attachment` 分页读取附件，使用 `dashboard export --exclude-attachment REF` 从分享副本中排除其字节内容。

### Receiver 固定摘要的本地可信导入

本地 operator 使用现有 `context import` 同步导入，复用原证据存储。支持 Linux 和 macOS：

```sh
agentprov context import --run RUN --harness browser --capture basic \
  --browser-owned-config /private/receiver/browser-import.json \
  --browser-receipts /private/captures/task-1/receipts.json
```

`receipts.json` 是 JSON 数组，元素为 `browser_execute` 或 `browser_result` 返回的原始 `browser_receipt`。此入口拒绝 `--file`、`--session`、`--agent` 和非零 `--after-line` 来源覆盖参数。普通 `--file` 导入和 transcript 中的 `action_result` receipt 保留 `unverified` 来源等级。

Receiver operator 在**采集目录之外**提供配置：

```json
{
  "directory": "/private/captures/task-1",
  "manifest_name": "browser-owned.json",
  "manifest_sha256": "sha256:<receiver-approved manifest digest>",
  "run_id": "RUN",
  "placement": {
    "producer_id": "node-a", "namespace": "research",
    "instance_id": "sandbox-42", "generation": "launch-1"
  },
  "bridge_id": "research-browser-bridge",
  "bridge_config_digest": "sha256:<receiver-approved bridge configuration digest>"
}
```

摘要占位符应替换为 `sha256:` 加 64 位小写十六进制字符串。Operator 通过可信 launcher／collector 通道取得 manifest pin、预期 placement 和 bridge 配置。导入器不从传入 artifact 自动生成授信 pin；artifact 自带 manifest、复制的配置、transcript 认证字段和私有文件权限均作为数据处理。与 Agent 共用 UID 的部署需要独立保护 operator 配置通道。

被 pin 固定的 manifest 指定完整 JSONL 行组成的精确前缀：

```json
{
  "schema_version": "agentprovenance.browser_owned_capture/v1",
  "run_id": "RUN",
  "placement": {
    "producer_id": "node-a", "namespace": "research",
    "instance_id": "sandbox-42", "generation": "launch-1"
  },
  "bridge_id": "research-browser-bridge",
  "bridge_config_digest": "sha256:<same approved configuration digest>",
  "logs": [{
    "name": "browser.jsonl",
    "scope": {
      "producer_id": "node-a", "namespace": "research",
      "instance_id": "sandbox-42", "generation": "launch-1",
      "browser_id": "<recorded browser id>", "context_id": "<recorded context id>"
    },
    "prefix_bytes": 12345,
    "sha256": "sha256:<digest of those exact prefix bytes>"
  }]
}
```

填写实际前缀长度和原记录 ID。Manifest 摘要覆盖文件原始字节，而非重新序列化后的 JSON。路径必须为无符号链接的规范绝对路径。采集目录、配置目录由当前有效 UID 所有且为私有目录，通常为 `0700`；输入文件为私有普通文件且仅有一个硬链接，通常为 `0600`。读取器拒绝不安全文件、替换、截断、重复 JSON 字段、固定前缀中的损坏行及身份冲突。前缀之后的追加内容忽略，直到 operator 提供新 pin。每份配置绑定一个原始 generation。

全部 receipt 校验完成后，单一事务保存 context 记录和独立 `browser_receipt_binding` 对象。JSON 响应包含 `verified_receipts`、`imports`、`bindings`、稳定的 `binding_refs`。Binding 记录 `basis=local_operator_pinned_capture`、精确 run／scope／bridge、manifest 与 receipt 摘要及已核对的原 source refs。输入和结果摘要由日志中的隐私投影字段重新计算，源行摘要包含换行符。原 receipt 的 `bridge_identity.authentication` 保留 `unverified`。重复导入幂等，校验过程只读。签名 bundle 保存独立 binding 证据；接收端以自己的 operator 配置重新核验后使用本地 bridge 授权。

同步 Go API 为 `LoadBrowserLocalImportConfig`、`LoadBrowserReceiptList`、`Service.ImportOwnedBrowser(ctx, runID, cfg, receipts)`。仅做进程内校验时，调用 `ImportOwnedBrowserCapture` 后使用 `VerifyReceipt`，返回的 opaque `VerifiedBrowserReceipt` 拒绝通过 JSON 反序列化构造。上限为 64 份日志、每份 128 MiB、固定前缀合计 256 MiB，每次导入 1,024 份 receipt／4 MiB。

`unknown` 保持原状态。只有受理记录、没有 `action_start` 的 navigate 缺少 URL 投影，可信入口返回 `browser_import_input_projection_unavailable`；普通恢复仍保留该受理记录。进程、socket、文件归属使用另外采集的运行时身份，不由此 binding 推断。

### Linux 受控启动入口

可选的 Linux 启动辅助会在 Chromium 运行期间保存 Browser scope 和对应的原生进程身份。
先启动 Sensor，并使用已建立、能够覆盖 Browser 工作负载的 record run。
启动账号需要读取该实时证据库；采集目录和操作方配置目录都应保持私有。

```sh
python3 -m agentprov.browser_mcp \
  --capture-dir /private/captures/task-1 \
  --producer-id browser-node --namespace tasks --instance-id task-1 --generation g1 \
  --custody-dir /private/operator/browser \
  --native-data-dir /private/evidence --run RUN
```

此入口使用 Playwright 安装的 Chromium 和 Linux `pidfd`；启用原生归属时暂不支持
自定义 `--channel`。私有启动程序保留同一进程生命周期，并生成能够完整进入 Sensor
参数字段的 128 位随机启动标识。辅助程序核对实时 CDP 进程、pidfd、主机与启动 ID、
PID 命名空间及内核提供的精确进程出生身份。`launch-witness.json` 保存 Chromium
二进制摘要和对应的原生事件依据。

关闭时最多等待十秒，让异步摄入处理完相关事件，再封存本次启动的完整日志前缀。
操作方目录按 Browser ID 分别保存 `browser-import.json`、`receipts.json`、
`browser-runtime.json` 和 `report.json`。缺少原生依据时，报告记为 `unresolved`，
不生成运行时授权配置。Bridge 重启后单独封存新一次启动，之前未完整封存的 generation
仍保留缺口。自动映射目前覆盖 Browser 根进程；renderer 和网络服务进程需要各自的生命周期记录。

将生成的文件路径用于下文导入和查询命令。接收方通过可信通道取得操作方配置，
并重新核对摘要、回执和保留的源记录；配置与采集内容分开交付。

x86 实测入口为 `scripts/accept_browser_native.py`：以 root 启动 Sensor，
用 `--browser-user` 指定运行 Chromium 的普通账号。场景覆盖并发 context/tab、
重定向、iframe/worker、后台请求、下载和重启查询。随后以该普通账号运行
`scripts/accept_browser_native_delivery.py`，检查重复导入、签名原件交付、接收方验证、
原生关系，以及选择性导出移除依据后对应关系的同步移除。脚本使用已有软件，保留 Chromium 沙箱。

增加 `--crash-recovery` 可运行真实 stdio MCP bridge 强杀恢复场景：反复查询恢复后的
回执，核对操作只执行一次，并分别验证两次启动的进程出生身份。旧 generation 保留
未封存状态，仅封存新 generation 的采集记录。

### 接收方 Browser／运行时归属

Linux 或 macOS 上，`graph lens` 和 `dashboard export` 提供显式本地参数
`--browser-custody-config`。它把已认证的 Browser context 连接到操作方配置的精确原生进程生命周期，
再保留该进程的 OS 观测。关系停留在 context／process 层；共享网络进程或 renderer 的 socket／file
活动不会据此分配给某次点击。已有 runtime event／file 关系及 connection／stream 身份继续独立保留。

分别准备三类输入：

1. **Manifest 与 bridge pin**：使用上一节经接收方批准的 `browser-import.json`。
   可信 launcher／collector 封存完整日志行，通过操作方控制的渠道提供 manifest 摘要、Run、placement、
   bridge ID 和启动配置摘要。`shasum -a 256 /operator/sealed/browser-owned.json`
   可核对生产方已批准的封存原始字节，接收方将结果与自己的外部 pin 比对。
2. **Scope 与 receipt 选择项**：从 `browser_execute` 或 `browser_result` 返回的原始 receipt
   取得六字段 `scope` 与 `digest`。可用
   `jq '.[0] | {scope, receipt_digest: .digest}' receipts.json` 查看。
   loader 会依据已固定摘要的原始日志重新验证所选 receipt，不采用 receipt 自带的信任声明。
3. **Host 与进程出生身份**：可信 launcher／collector 必须记录哪个进程生命周期服务于该 context／generation。
   使用 `agentprov --data-dir /private/evidence telemetry list --run RUN --json --limit 100`
   查看原生证据，必要时按 `next_cursor` 翻页。选择 `source=agentprov_ebpf` 且
   `runtime_process_identity=agentprov.runtime_process/v3` 的记录，从 payload（或嵌套的 `payload`／`raw`）
   读取完整 `host_id`、事件 `pid` 和 `process_instance_id`，并与 launcher 的归属记录交叉核对。
   instance 格式为 `boot-UUID:PID:process_start_ns`；boot 与 start 来自 collector 记录的内核生命周期，
   不使用墙上时间、重新运行 `ps` 的结果或 CDP ID 拼接。宿主 PID 与 Sentry PID 分属不同身份域。

上面的 Linux 受控启动入口可生成根进程映射。使用其他 launcher 时，
由操作方通过同一外部配置契约提供实际观测到的 context→进程归属记录。

`/private/receiver/browser-runtime.json` 的完整模板如下，请将每个占位符替换为批准或实际记录的值：

```json
{
  "schema_version": "agentprovenance.browser_runtime_custody/v1",
  "capture_config": "/private/receiver/browser-import.json",
  "receipts": "/private/captures/task-1/receipts.json",
  "run_id": "RUN",
  "manifest_sha256": "sha256:<与接收方批准值相同的 manifest 摘要>",
  "bridge_id": "research-browser-bridge",
  "bridge_config_digest": "sha256:<与接收方批准值相同的 bridge 配置摘要>",
  "mappings": [{
    "scope": {
      "producer_id": "node-a", "namespace": "research",
      "instance_id": "sandbox-42", "generation": "launch-1",
      "browser_id": "<记录的 browser id>", "context_id": "<记录的 context id>"
    },
    "receipt_digest": "sha256:<所选原始 receipt 的摘要>",
    "role": "browser",
    "host_id": "<原生 collector 的 host id>",
    "pid": 1234,
    "process_instance_id": "<记录的 boot UUID>:1234:<记录的 process start ns>"
  }]
}
```

摘要使用 `sha256:` 加 64 位小写十六进制字符；示例 PID 的两处值均需替换。
role 支持 `browser`、`renderer`、`network`，同一 scope／role 的冲突进程归属会被拒绝。
两份授权配置均须位于采集目录与存储证据目录之外，包括 Bundle／artifact 存储目录。
接收方目录应为 `0700`，配置为 `0600` 私有普通文件，不允许符号链接或额外硬链接。
配置上限 64 KiB、128 条 mapping。receipt 和导入的 `browser_receipt_binding` JSON 是证据记录，
本地归属计算的授权来自显式提供的接收方配置。

完成 owned import 后，执行生产命令：

```sh
agentprov --data-dir /private/evidence graph lens --run RUN --detail raw --json \
  --browser-custody-config /private/receiver/browser-runtime.json \
  > /private/receiver/browser-lens.json
agentprov --data-dir /private/evidence dashboard export --run RUN \
  --browser-custody-config /private/receiver/browser-runtime.json \
  --output /private/receiver/browser-reader.zip
```

图查询使用本地存储，应省略 `--daemon-url`。派生阅读副本需要签名时，沿用
`--sign-key` 和 `--exporter-id`。HTTP 请求不接受此授信参数。
程序化调用使用 `browsercustody.Load(ctx, path, store.ResolvePaths(dataDir))` 获取 opaque capability，
再对选定数据库调用 `Resolve(ctx, db, run)`，或设置本地 `dashboard.Server.BrowserCustody` 配置。
JSON 解码无法创建该 capability。

loader 重新核对 manifest／bridge／run／scope、receipt 和原始 source refs；resolver 将留存的原生投影
与这些已验证来源精确匹配。basic 模式可以只保留原生投影；detailed 模式留存的原始文本可用时也会核对。
在线查询与冻结导出使用同一套规则。通过 `--exclude-record entry/ENTRY_ID` 排除支撑记录后，对应 custody
映射被移除；排除 `runtime` 类别后不再包含对应 OS 观测。缺少 sensor 身份或支撑时保留 unresolved。
不指定外部 custody 配置的默认命令不会从导入对象授予运行时归属。

#### 原生 Sensor 验收

便携 fixture 测试会编译并运行真实 CLI，使用合成的原生事件。x86 接收方导入实际 owned capture、
采集原生 Sensor 证据后，执行以下 opt-in 检查：

```sh
AGENTPROV_BROWSER_CUSTODY_CONFIG=/private/receiver/browser-runtime.json \
AGENTPROV_BROWSER_DATA_DIR=/private/evidence \
go test -p 2 -timeout 20m ./internal/provenance \
  -run '^TestBrowserLayerOperatorIngress$' -count=1 -v
```

验收要求测试通过且 **`matched_native_process_observations > 0`**，同时核对预期 Run／scope／host／进程出生身份，
并检查生产 CLI 图查询与 reader ZIP 的对应关系。零匹配会使该检查失败。
两个环境变量均未设置时，测试明确 **SKIP**；因此普通 `-run Browser` 通过后，此项 sensor-on 环境验收仍待执行。
实际环境还需覆盖并发 context、后台／缓存流量、进程复用和排除场景，并保持 operation 因果与共享进程活动分层。

## HAR 网络记录

选择性导出排除某条请求记录时，包含它的整份 HAR 也会从阅读副本中排除，原因为 `har_request_excluded`。原始附件保持不变。

context 关闭时，采集端生成 HAR 1.2 格式的 `application/har+json` 附件。每条请求在 `_agentprovenance` 中保留 CDP session、target、request ID 和重定向序号。导入端将这些身份与已观测请求核对，再次执行字段过滤后保存。来源与留存内容分别计算 SHA-256 摘要。

HAR 省略 HTTP 头、Cookie、查询参数值以及请求和响应正文，保留路径与方法。请求结果分为 `finished`、`failed`、`redirected` 和 `pending`；context 关闭时仍可能存在未结束请求。

未知阶段耗时使用 `-1`。HAR 的 `time` 是已观测阶段耗时之和，SSL 已包含在 connect 中，不重复计算。`observed_duration_ms` 另行保存有原生起止时间的请求总间隔。阶段全部未知时，总和为零，此时应阅读未知标记，而不是将其作为实际耗时。

每份 HAR 最多包含 4,096 条记录，重定向逐跳计数，大小上限为 8 MiB。超限后标记 `incomplete` 并记录省略条数，原生事件继续按自身限额采集。全部附件共用每个 Run 256 份清单、64 MiB 的留存预算。接口以 JSON/base64 分页返回，阅读时不执行响应内容，也不自动访问记录中的 URL。

## 身份与隐私

- 分别保存原生 context、target、CDP session、frame、loader 和 request ID。重定向序号区分复用的 request ID，部署身份与生命周期代次隔离不同执行。
- 网络请求独立于工具操作记录。Worker 和后台请求保留实际可见的作用域，时间相邻不作为点击归属或 syscall 归属依据。
  两个标签页可以共用一个 Service Worker。采集器先用最早连接的 CDP 会话订阅网络事件，再让其他会话恢复 Worker；重复会话断开时，请求仍由原会话记录。
- 写盘前省略 HTTP 头、Cookie 和 POST 正文，移除 URL 用户信息与 fragment，替换全部查询参数。导入端再次执行相同投影。保留的路径和主动读取的页面文字可能含业务数据，分享前应检查。
- 截图使用静态 PNG 附件，分别保存来源与留存摘要。像素内容不自动脱敏，沿用附件限额、选择性导出和离线阅读机制。包含脚本形式的文字按纯文本显示。
- 上限为 24,000 条事件、128 MiB JSONL、4,096 个请求身份、256 个观测目标、32 个受控页面和下载，以及总计 64 MiB 的 64 张截图。单次下载上限 8 MiB，记录保留其原生 ID、完成状态与摘要。采集失败会记录缺口。

## 集成验收

```sh
PYTHONPATH=python .venv-browser/bin/python scripts/accept_browser.py \
  --output /tmp/browser-check --agentprov /absolute/path/to/agentprov
```

脚本启动两个独立浏览器，每个浏览器有两个并发页面，检查重定向、iframe、Worker、后台请求、下载摘要、截图、HAR 请求集合一致性、隐私标记、两档留存及独立存储中的签名导入，并生成完整、排除全部附件、仅保留 HAR 和排除单条请求的离线 ZIP。该流程使用受控浏览器任务，不需要模型 API Key 或系统 Sensor。

通过真实 stdio MCP 协议验收，无需模型 Key：

```sh
PYTHONPATH=python .venv-browser/bin/python scripts/accept_browser_mcp.py --output /tmp/browser-mcp-check
```

用已有 Chrome live 产物验收真实 owned-import CLI：

```sh
python3 scripts/accept_browser_owned_import.py \
  --agentprov /absolute/path/to/agentprov \
  --artifacts /absolute/path/to/chrome-live-artifacts \
  --output /private/browser-owned-import-check --approve-fixture-pin
```

输入目录包含 `results.json` 中的 `observations[].result.browser_receipt` 和原始 `capture/*.jsonl`。脚本只读这些字节，复制私有快照，并在独立 receiver 目录生成经显式批准的 **fixture pin**，无需启动浏览器。验收覆盖 receipt／source ref／摘要、原 generation、重复导入、错误外部 pin、artifact 自授信、伪造 receipt、跨 generation 拒绝和独立存储中的签名 bundle 往返。报告 `results.json` 明确记录 `fixture_operator_pin=true`：这里检查真实 Chrome 字节的导入路径，生产启动认证使用 receiver 自有的外部 pin。验收签名密钥保留在私有输出目录。

使用现有 Claude Code 服务配置，运行真实 Agent 任务：

```sh
PYTHONPATH=python .venv-browser/bin/python scripts/accept_browser_agent.py \
  --output /private/browser-agent-check --agentprov /absolute/path/to/agentprov \
  --claude /absolute/path/to/claude --capture detailed
```

任务读取本地表格、下载 CSV 并截图。脚本检查 Agent／Browser 原生关联、重复导入、独立存储中的签名导入，以及完整和选择性离线 ZIP。再用 `--capture basic` 检查省略正文后关联是否保留。每次模型调用设有费用上限；日志、采集记录及验收签名密钥留在私有输出目录。本项验收关闭原生 Sensor，专门检查应用操作入口；launch 的进程抽样记录仍单独保留。

参考：[browser context](https://playwright.dev/python/docs/api/class-browsercontext)、[请求生命周期](https://playwright.dev/python/docs/api/class-request)、[Chromium target/session 身份](https://chromedevtools.github.io/devtools-protocol/tot/Target/)。
