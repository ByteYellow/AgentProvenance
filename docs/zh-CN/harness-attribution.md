# 轻量 Harness 接入与调用归因

[English](../harness-attribution.md) | [原生会话格式兼容性](agent-context.md#原生格式兼容性)

**Pydantic AI 1.39.0：** 两个并发调用在 Linux ARM64 上运行同一个工具，独立 Unix socket 接收端观察到两个连接进程。保留执行器交接记录，离线 CLI 正确绑定两次调用（`bound`）；只移除交接记录，每条见证都保留**两个候选、没有 owner**（`ambiguous`）。

## 支持矩阵

| 来源与入口 | 应用侧记录 | 独立见证与交接 | A5 验收 |
| --- | --- | --- | --- |
| Pydantic AI：注册工具输出通用 Hook | 原生调用 ID、返回记录、带时间的回调 | Linux 接收端读取对端进程身份；执行器可提供派发记录 | 框架与 OS 实跑，产品 CLI 离线回读：有交接 2/2 绑定，移除交接 2/2 歧义 |
| Kimi：已支持的 `tool.call` / `tool.result` JSONL | 调用 ID、工具名、参数、返回或错误；支持 `context.append_loop_event` 包装 | 工具声明 | 用格式样例测试了直接桥接、从已保存上下文生成工具节点两条路径 |
| Grok：历史签名包 | 两个[历史采集包](../../demo/grok-codebase-exfil/README.zh-CN.md)中的调用与事件 | 沿用各包原有证据 | 分别用仓内对应公钥导入验签，两次图校验均为零错误、零告警；未新开会话 |
| Claude Code、Codex、DeepSeek | 已有[原生格式覆盖](agent-context.md#原生格式兼容性) | 随执行方式及实际留存证据而定 | 沿用已有记录，A5 未重跑 |

### Kimi 工具

已支持的 JSONL 原始上下文保留 Kimi 工具名和调用 ID，只在生成工具节点时映射。参数语义见[上游内置工具说明](https://github.com/MoonshotAI/kimi-cli/blob/main/docs/en/customization/agents.md)。

| Kimi 工具 | 映射 | 必要参数 |
| --- | --- | --- |
| `Shell` | `Bash` | `args.command` 为非空字符串，且 `run_in_background` 未设置或为 false |
| `ReadFile`、`ReadMediaFile` | `Read` | `args.path` 为非空字符串 |
| `WriteFile` | `Write` | 同上；原始记录保留覆盖或追加模式 |
| `StrReplaceFile` | `Edit` | 同上；原始记录保留编辑参数 |
| `Bash/Read/Write/Edit` | 保留原名 | 沿用既有格式 |

后台任务提交、缺少必要参数、路径别名相互冲突、未知工具都保留原名。文件工具记录的是请求的路径；要验证实际打开或写入，需要独立见证。本次验证的输入是已有单文件或按 agent 分目录的 wire 格式，未覆盖流式参数分片和其他 Kimi CLI 会话格式。

## 接入契约

1. **Harness 提供调用窗口。** 在工具入口输出 `PreToolUse`，在返回时输出 `PostToolUse` 或 `PostToolUseFailure`。带上 `tool_name`、`tool_use_id`、RFC3339 时间戳和必要的 `tool_input`。用 `hooks bridge --run RUN` 的默认通用输入导入一个 Run 的完整 JSONL。原生 ID 仅在会话内唯一时，先按 Run、会话和调用方生成唯一 ID；交接记录使用同一 ID，按 ID 配对。
2. **执行器提供交接。** 实际创建子进程的一方记录调用 ID 和进程代际键。本例在放行子进程前，用启动接口返回的 PID、boot ID 和 procfs 启动 tick 记录派发；通过 `telemetry bind --source control_exec --process KEY` 登记有效期。只有回调时，登记共享范围和调用时间窗（`harness_tool_call_scope`）。
3. **独立接收端见证效果。** 接收端在已接收的 socket 上用 `SO_PEERCRED` 获取 PID，再读取仍存活的对端进程代际和 cgroup。子进程不发送调用 ID 或身份数据。导入真实见证源、时间、范围与代际键，留空 `--tool-call`。本例双方共享同一次 Linux 启动、PID 命名空间、cgroup v2 视图和时钟。远程或跨容器执行需要另外提供能跨边界核对的身份。
4. **离线核对归属。** 两个视图各用新库，录入完全相同的两个重叠调用窗口和两条 OS 见证。完整视图额外录入两份派发记录。用 `telemetry correlations --run RUN --json` 查具体 owner 或候选绑定 ID，再用 `telemetry bindings` 把每个候选解析为调用 ID。

## 复算与重采

### 签名包的离线页面验收

从同一份 ARM64 采集生成有交接、无交接两份 `derived` 选择性导出。在两个临时库中分别追加一条本机导出进程的观测作为排除对照；清单逐 ID 核实各包保留 2 个调用和 2 条 socket 事件、排除 1 条对照。接收端用导出前固定的测试公钥独立验证 ZIP 和解压目录；私钥临时生成并销毁。签名覆盖派生包，浏览器顶部的验签提示与外部 CLI 验签结果分别记录。

在断网 Chrome 中从各包的 `index.html` 打开 **Graph → Raw → 对应的 network_connect**。**Summary** 显示 PID 和进程键，有交接时还显示调用 ID；**Events → 展开事件** 显示归因等级。两条有交接事件分别显示 Bound 和正确 owner；两条无交接事件均显示 Ambiguous、`candidate_count: 2` 和两个候选绑定 ID，owner 为空。**页面缺口：**事件详情没有把候选绑定 ID 展开成调用 ID。[四条页面 JSON 摘要](../../internal/hooksbridge/testdata/a5/file-reader-summary.json)将实际页面字段与 CLI 解析的绑定到调用映射分列。两页均为 `file:`，HTTP(S) 请求数为 0。

**两层真值：**接收端用 `SO_PEERCRED` 与存活进程的 `/proc` 记录，独立确认哪个进程连接了 socket。进程对应哪个工具调用，来自受控执行器放行子进程前记录的派发标签。进程键最后一段 `115269546` 是 `/proc/PID/stat` 第 22 字段的启动 **ticks**；页面显示原始 `process_id`，未标注为 ns。

绑定候选二进制时直接复用它，无需重新构建。另需 Python 3、Node.js、可通过 `require('playwright')` 加载的 Playwright 和本机 Chrome；目标目录必须尚不存在：

```sh
p=internal/hooksbridge/testdata/a5
python3 -B "$p/export_reader.py" "$B1_BIN" output/a5-b1-reader
node "$p/check_reader.cjs" output/a5-b1-reader
```

`page-summary.json` 记录浏览器版本、签名清单绑定的二进制 SHA-256 和实际页面结果；同目录保留两份 ZIP、接收端公开信任策略、验签报告和四张截图。此次留档的二进制 SHA-256 为 `0823253cb810fa1aad9a7b0c14b32eb25cbc0b258ca6ddee8566d6fa97451d96`。

### 原始采集

在仓库根目录执行；离线构建需要已缓存 Go 依赖，并安装 Python 3：

```sh
p=internal/hooksbridge/testdata/a5
go build -o output/a5-agentprov ./cmd/agentprov
go test -count=1 ./internal/hooksbridge -run 'Test(Kimi|AdaptKimi)'
python3 "$p/replay.py" output/a5-agentprov > output/a5-readback.jsonl
diff -u "$p/readback.jsonl" output/a5-readback.jsonl
```

[ARM64 原始采集](../../internal/hooksbridge/testdata/a5/arm64.json) SHA-256：`1ea68f3f9e1235817cde18db28d0cdb5183d26b12300987f1be46cad7e856cc5`。PID 4148632 对应尾号 `c264` 的调用，4148633 对应 `728a`，两个进程的启动 tick 均为 115269546。[四条 CLI 回读](../../internal/hooksbridge/testdata/a5/readback.jsonl)保留了完整 ID 和候选集合。

重新采集时，将 [capture.py](../../internal/hooksbridge/testdata/a5/capture.py) 放入 Linux 私有临时目录，需要 cgroup v2、procfs、Unix socket 和 Python 3.11+。本次 ARM64 客机内核为 6.8.0-149-generic，Python 为 3.12.3：

```sh
python3 -m venv venv
env -i HOME="$PWD" PATH=/usr/bin:/bin PIP_CONFIG_FILE=/dev/null venv/bin/pip install pydantic-ai-slim==1.39.0
env -i HOME="$PWD" PATH=/usr/bin:/bin venv/bin/python capture.py > capture.json
```

把新文件作为 `replay.py` 的第二个参数。新采集的调用 ID 和进程键会变化，验收检查两种归因等级和逐条归属。只有重采需要 Pydantic AI，安装时需包索引或本地 wheel。[FunctionModel](https://ai.pydantic.dev/testing/) 固定模型回复，框架派发、子进程与 socket 接收均真实执行。离线复算不依赖 Linux 或 Pydantic AI；两步都无需在线推理、特权、传感器部署或凭据。
