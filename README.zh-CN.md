![AgentProvenance：AI Agent 到底执行了什么？](docs/img/agentprovenance-cover-zh-CN.png)

<div align="center">

[![体验在线 Demo](docs/assets/online-demo-button-zh-CN.svg)](https://ByteYellow.github.io/AgentProvenance/)

**在浏览器中回放 Agent 的执行，查看图谱、会话、访问控制决策和保存的文件正文。**
无需安装、注册或 API Key。

<p align="center"><img src="docs/assets/brand/ap-mark-readme.svg" alt="AgentProvenance" width="96"></p>

# AgentProvenance

### Agent 实际做了什么？从任务到文件和网络，一路追溯。

记录 Agent 的任务、对话和工具调用，关联它启动的进程、修改的文件与访问的网络。
查看执行过程，追溯产物来源，比较两次执行，再导出可离线验证的证据。

[![Release](https://img.shields.io/github/v/release/ByteYellow/AgentProvenance?style=flat-square&color=orange&sort=semver)](https://github.com/ByteYellow/AgentProvenance/releases/latest)
[![Go](https://img.shields.io/badge/go-1.26.11+-00ADD8.svg?style=flat-square)](https://go.dev/)
[![CI](https://img.shields.io/github/actions/workflow/status/ByteYellow/AgentProvenance/ci.yml?branch=main&style=flat-square)](https://github.com/ByteYellow/AgentProvenance/actions/workflows/ci.yml)
[![Sensor](https://img.shields.io/badge/sensor-Linux_amd64_%7C_arm64-2496ED.svg?style=flat-square)](docs/zh-CN/amd64-kvm-k3s.md)
[![SQLite](https://img.shields.io/badge/state-SQLite-003B57.svg?style=flat-square)](https://www.sqlite.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-green.svg?style=flat-square)](LICENSE)

**[在线 Demo](https://ByteYellow.github.io/AgentProvenance/)** | **[快速开始](#快速开始)** | **[核心能力](#核心能力)** | **[Agent 会话](#agent-会话)** | **[演示](#演示)** | **[架构](#架构)** | **[文档](#功能与文档)**

[English](README.md) | 简体中文

</div>

---

**用类似 Git 的方式追溯 Agent 执行：记录 → 查看行为 → 追溯产物 → 比较执行 → 导出验证。**

AgentProvenance 把任务要求、工具返回结果和操作系统中的实际行为放到一起。
任务为什么失败、文件被谁改了、某次网络连接从何而来，都可以沿证据追查；
同一份记录也可以交给安全分析器或外部评估器使用。

![AgentProvenance 三轴观测：运行时事实、Agent 上下文与模型意图汇入同一张可验证的执行图](docs/assets/three-axis-observability-zh-CN.svg)

<a id="当前能力"></a>
<a id="目录"></a>
<a id="为什么需要它"></a>
<a id="看清-ai-agent-的执行过程追溯每一步的来龙去脉"></a>

## 核心能力

| 能力 | 可以做什么 |
| --- | --- |
| 记录执行 | 包装启动 Agent 或普通命令，保存进程活动、工作区变化和受支持的会话记录 |
| 追踪行为来源 | 将任务、工具调用与进程、文件、网络事件关联，查看每条关联的依据 |
| 追溯文件与产物 | 通过 `graph explain`、`diff`、`blame` 查看改了什么，以及由哪次执行产生 |
| 查看 Agent 会话 | 阅读消息和工具结果，比较任务与配置快照，检查采集缺口 |
| 安全分析与阻断 | 应用策略、查看阻断决策、追踪敏感数据流，并与行为基线比较 |
| 分析多 Agent 协作 | 沿任务委派和协作消息，追踪归属于各 Agent 的执行行为 |
| 跨环境采集 | 支持 Linux amd64/arm64、KVM 虚拟机内部和 Kubernetes 节点采集，识别 Pod 与容器归属 |
| 回放与验证 | 导出内容寻址的证据，按需签名，分享可离线回放的执行记录 |
| 对接其他工具 | 通过 CLI/JSON、HTTP、Python 或 MCP 查询证据，将外部评估结果关联回同一次执行 |

可以用它调试 Coding Agent、审查生成的产物、调查异常行为，也可以为评测和审计提供执行依据。

**本页内容：**[归因准确率与框架扩展](#归因准确率与框架扩展) · [快速开始](#快速开始) · [证据模型](#核心模型) ·
[Agent 会话](#agent-会话) · [可视化界面](#可视化界面) · [演示](#演示) ·
[运行时采集](#运行时采集) · [安全分析与外部评估](#安全分析与外部评估) ·
[架构](#架构) · [文档导航](#功能与文档)

## 归因准确率与框架扩展

### 实测归因准确率与留存（v1.1）

Agent 同时并发跑多个工具时，AgentProvenance 会从系统内核独立记录实际发生了什么（进程、文件、网络），再和工具调用记录对齐：能对上的标清“已核验 / 已绑定”，证据不够就诚实标成“推断 / 有歧义 / 未知”，**绝不靠时间凑合硬猜**。以下 40 场完整真实任务基准测自 Linux ARM64；Linux `x86_64` 完整工程验收（四槽 100% 留存、1 MiB 洪泛 600/600、KVM 实机 eBPF/TLS/审计、A2–A5 归因链路及 Claude Code + Codex 2 场实跑抽查）已归档于 [v1.1.0 x86_64 验收汇总](docs/benchmarks/v1.1-x86-acceptance/README.zh-CN.md)：

| 测试场景 | Linux ARM64 实测结果 |
| --- | --- |
| **全量 40 场真实编程任务**（32 道公开题，Linux ARM64） | 总工具调用归因 **`98.47%`**（`38,782 / 39,385`）· 错绑 **`0`** |
| **Codex**（40 场全量回归） | 工具调用归因 **`98.97%`**（`33,141 / 33,485`，场次等权 `98.46%`）· 错绑 **`0`** |
| **Claude Code**（40 场全量回归） | 工具调用归因 **`95.61%`**（`5,641 / 5,900`）· 错绑 **`0`** |
| **已采集事件归因精度与宿主机噪音**（30 场复测） | Claude Code **`96.97%`** · Codex **`96.59%`** · 宿主机外部操作误入 **`0 / 10,024`** |
| **并发读写同一文件**（Node.js） | **`32 / 32`** 分得清清楚楚、**`0`** 错配（读和写均在 Linux 6.8 实机验证）；未标注调用诚实保持 `unknown` |
| **并发调用同一工具**（Pydantic AI） | 带子进程绑定 **`2 / 2`** 准确归属 · 去掉绑定后 **`2 / 2`** 诚实标为 `ambiguous`（不乱猜） |
| **大仓库密集扫盘**（512 个包，沿用 16 MiB + 4 MiB 默认配额） | 文件读取 **`100%`** 留存（`73,728 / 73,728`，旧版 `89.67%`）· 缺失文件查找 **`100%`** 留存（`24,576 / 24,576`）· 1 MiB 洪泛下进程/网络/改文件等关键事件 **`600 / 600`** 一个不丢（CPU 开销 `0.97×`） |
| **Linux `x86_64` 实机验收与客户端抽查**（KVM 6.8 + WSL2） | 四槽读留存 **`100%`**（`36,864 / 36,864`，`157.15 B/条`）· 1 MiB 洪泛 **`600 / 600`** · **`2 / 2`** 真实客户端抽查 `CLEAN`（Claude Code `15/15`、Codex `10/10`，`0` 错配；见[报告](docs/benchmarks/v1.1-x86-acceptance/README.zh-CN.md)） |

可以随时通过 `agentprov doctor --attribution`、OpenAPI 接口或内置只读 MCP 工具 `get_attribution` 查看归因等级和原因说明。

### 支持哪些 Agent？怎么接入你自己的框架？

AgentProvenance 不绑死某一家编程工具。不管你用现成的 AI 编程客户端，还是自己写的 Agent 框架，都可以按三档接入：

| 接入方式 | 已支持 | 你需要做什么 |
| --- | --- | --- |
| **1. 主流 AI 编程工具（开箱即用）** | **Claude Code**、**Codex**、**DeepSeek**、**Kimi**（以及 Grok 历史包） | 不用改工具源码，直接用 `agentprov` 启动或导入会话日志即可 |
| **2. 任意自研 / 第三方 Agent 框架（吐两条日志就能接）** | 已在 **Pydantic AI** 真机跑通；同样适用于 LangGraph、CrewAI、OpenAI Agents SDK 或内部编排器 | 在工具调用开始/结束时记两条简单 JSON 交给 `agentprov hooks bridge`；顺手记下启动的子进程 PID 就能把并发调用 100% 分清 |
| **3. 线程池、浏览器、Jupyter 与外部 MCP（按需挂轻量插件）** | **Node.js / Python / Go** 进程内并发、**Jupyter**、**Chromium**、**外部 MCP**（`stdio` / `SSE` / `streamable-http`）与远端执行 | 挂上零改码预加载脚本或轻量包装器，同一进程或外部服务里并发干的活也能分清 |

详细说明与可运行示例：[执行归因说明](docs/zh-CN/execution-attribution.md) · [接入自定义框架](docs/zh-CN/harness-attribution.md) · [v1.1 示例](examples/v1.1-attribution/README.zh-CN.md) · [v1.1 发行草案](docs/zh-CN/releases/v1.1.0.md)。

## 快速开始

<a id="下载并回放无需安装-go"></a>

### 先回放一次真实执行

[打开在线 Demo](https://ByteYellow.github.io/AgentProvenance/)，直接在浏览器里查看
图谱、Agent 会话和文件正文，无需安装。同一站点也收录了示例图文说明和使用指南。

下图是 **v1.0 示例库**。首页有四个入口：对比报表修复、查看远端工作区、追踪 Browser／Notebook 操作，以及调查多 Agent 协作。[案例指南](docs/zh-CN/demo-library.md)列出了每个案例里值得看的记录。

![v1.0 示例库中的四个精选案例](docs/img/demo-gallery-zh-CN.png)

在[发行页](https://github.com/ByteYellow/AgentProvenance/releases)下载对应平台的
压缩包和同名 `.sha256` 校验文件。以下以 v1.0.0 为例，请将包内的程序保存在同一目录。

| 平台 | 压缩包后缀 |
| --- | --- |
| Linux / WSL，x86-64 | `linux_amd64.tar.gz` |
| Linux / WSL，ARM64 | `linux_arm64.tar.gz` |
| macOS，Intel | `darwin_amd64.tar.gz` |
| macOS，Apple Silicon | `darwin_arm64.tar.gz` |

以 Linux x86-64 为例，下载后校验并解压：

```sh
sha256sum -c agentprov_v1.0.0_linux_amd64.tar.gz.sha256
mkdir agentprov-demo
tar -xzf agentprov_v1.0.0_linux_amd64.tar.gz -C agentprov-demo
cd agentprov-demo
./agentprov demo
```

macOS 使用对应的 `darwin` 包，并将校验命令换为 `shasum -a 256 -c`。
Windows 用户在 WSL 中运行 Linux 包。回放可以离线使用，
无需 Go、Docker、Agent 账号或 API Key。

在发行版 CLI 中，点击**打开回放**查看执行记录，点击**阅读指南**查看图文说明。
也可以用命令直接打开案例，或列出可用名称：

```sh
./agentprov demo evidence-attribution
./agentprov demo investigation-workflow
./agentprov demo deepseek-context
./agentprov demo multiagent-provenance
./agentprov demo --list
```

CLI 校验签名后，用独立的临时目录打开可视化界面。按 Ctrl-C 退出时清理该目录，
不会重新运行记录中的命令。无图形界面或远程机器可添加 `--no-browser`，
通过端口转发访问输出的本地地址。

如需从源码运行示例，先安装 Go 1.26.11 或更高版本，再从仓库根目录运行：

```sh
go build -tags agentprov_tools -o agentprov ./cmd/agentprov
./agentprov demo
```

[全部示例](demo/README.zh-CN.md) · [发行包使用指南](docs/zh-CN/release-start.md)

<a id="记录你自己的-agent-执行"></a>

### 记录你自己的 Agent

先安装并登录你使用的 Agent，然后执行：

```sh
./agentprov doctor -- claude
./agentprov launch --file-diff -- claude
```

`doctor` 检查本机的采集环境。`launch` 启动 Agent 和可视化界面，
在 Agent 退出后整理会话记录。`--file-diff` 同时保存工作区变化和变更文件的最终正文。
Claude 使用仅对本次运行生效的 Hooks 配置，保留你的日常设置。

运行结束后，用 `./agentprov doctor --run <run_id>` 查看哪些环节缺少归因证据。
要查某次操作的归属，用 `./agentprov telemetry correlations --event <event_id> --json`
查看[每一跳的依据](docs/zh-CN/telemetry-schema.md#执行归因)和其他候选。

Codex 和 DeepSeek Harness 使用同样的入口：

```sh
./agentprov launch --file-diff -- codex
./agentprov launch --file-diff -- dsh headless --json 'Inspect the project and run its tests.'
```

Linux eBPF 采集需要传感器、受支持的内核和 BPF/perf 权限。
Agent 上下文默认使用详细档。给 `launch` 添加 `--capture basic`，可减少补充上下文的留存。
内核、TLS 和工作区采集仍可独立配置。
macOS 支持应用侧记录和回放。自定义会话目录、续跑及格式支持范围，
见 [Agent 会话指南](docs/zh-CN/agent-context.md)。

### 远端命令、浏览器与 Notebook

Agent 可以整体运行在沙箱内，也可以在外部调用沙箱，或从沙箱 A 向沙箱 B 派发任务。
后两种情况跨越了本地进程树；浏览器和 Notebook 又会在长驻进程中执行多次操作。
AgentProvenance 因此补充了显式执行关联和页面、请求等原生上下文，
把工具调用与实际执行位置、结果连接起来。
[部署指南](docs/zh-CN/deployment-modes.md#先看-agent-和工具在哪里运行)说明三种情况分别怎样采集。

v1.0 提供以下可选入口。每份接入指南都列出了相应的依赖和权限要求。

| 任务 | 入口与指南 |
| --- | --- |
| 在另一台 Linux VM 或容器执行 Agent 命令 | [跨沙箱执行交接](docs/zh-CN/execution-handoff.md)：将 Claude 原生 Bash 调用路由到已鉴权的执行器，收取签名结果和接收回执 |
| 调查浏览器任务 | [浏览器上下文](docs/browser-context.zh-CN.md)：通过 Python 或 stdio MCP 启动独立 Chromium，保存页面、请求身份、截图和 HAR |
| 调查 Notebook 任务 | [Notebook 上下文](docs/zh-CN/notebook-context.md)：通过记录器或 stdio MCP 保存 Jupyter 请求与输出，处理迟到输出和 kernel 重启 |
| 交付选定证据或完整原件 | [证据交付与验证](docs/zh-CN/derived-evidence.md)：明确选择交付模式，分别验证原始签名与导出者签名，信任配置由接收方管理 |

浏览器和 Notebook 入口需要可选的 Python 依赖。指南包含安装、Agent 配置、
留存设置，以及导入任务 Run 的步骤。应用上下文与 Linux 运行时采集分别配置。

### 记录普通命令

不接入 Agent，也可以先记录一条命令：

```sh
mkdir -p /tmp/agentprov-record-demo
./agentprov record --run run-record-demo --workdir /tmp/agentprov-record-demo -- \
  sh -c 'echo artifact > artifact.txt'
./agentprov observe summary --run run-record-demo
./agentprov graph explain --run run-record-demo --file artifact.txt
```

`record` 保存命令、进程采样和工作区变化。运行 Linux 传感器后，可以加入内核事件；
接入受支持的会话适配器后，可以补充 Agent 上下文。本地记录和回放无需 Docker。

在 CI 中，如果希望被记录的命令失败时作业也失败，请给 `record` 加上
`--propagate-exit`。默认退出码表示记录操作是否成功，命令自身的退出码保存在结果中。

### 查看行为、追溯产物、导出证据

每次执行都有一个 Run ID。将下面的 ID 替换为记录完成后输出的值：

```sh
./agentprov observe summary --run RUN_ID
./agentprov graph explain --run RUN_ID --file path/to/artifact
./agentprov graph diff --run RUN_ID --file path/to/artifact
./agentprov graph blame --run RUN_ID --file path/to/artifact
./agentprov context coverage --run RUN_ID
./agentprov graph verify --run RUN_ID
./agentprov forensics export RUN_ID
```

在可视化界面中，可以从工具调用定位到运行时事件、打开已保存的文件正文，
也可以比较不同时间的任务或配置。执行差异和产物来源查询见[证据图命令](docs/zh-CN/graph-commands.md)。

签名默认关闭。`KEY_PATH` 是 Ed25519 私钥文件的路径：

- **用 `record` 记录普通命令：** 录制结束后，运行 `./agentprov forensics export RUN_ID --sign-key KEY_PATH`，在导出时给证据包签名。
- **用 `launch` 启动 Agent：** 启动时传入私钥路径，例如 `./agentprov launch --sign-key KEY_PATH -- claude`。Agent 退出时会自动给证据包签名。

<a id="证据分层"></a>
<a id="运行时事实与关联"></a>

## 核心模型

会话记录说明 Agent 接到了什么任务、调用了什么工具；运行时遥测记录进程、文件和网络中的实际行为。
AgentProvenance 再把这些信息与文件变化、最终产物关联起来：

```text
任务 / 对话 / Agent 委派
  → 工具调用
    → 进程与子进程
      → 文件访问 / 网络连接 / 运行时事件
        → 文件变化 / 产物 / 证据对象
```

| 证据层 | 来源 | 说明什么 |
| --- | --- | --- |
| 运行时事实 | 进程采样、文件差异、原生 eBPF 和兼容遥测接收器 | 进程做了什么、文件如何变化、网络连向哪里 |
| Agent 上下文 | 会话日志、Hooks 和显式上下文接入 | 任务、对话、工具、Agent 身份、委派关系与已记录的权限 |
| 模型请求与意图 | 受支持的会话格式和 TLS 明文探针 | 捕获到的请求、响应、声明的动作和拒绝行为 |

关联依据包括进程身份、cgroup、容器、工作目录、时间范围和已记录的工具标识，
不要求原始内核事件带有 `tool_call_id`。推断关系保留依据和置信度；
上下文缺失或归属不明确时，也会在结果中体现。

证据对象保存内容哈希和父引用。校验检查对象及其关联；可选签名让接收者能够用签名公钥验证证据包。
模型意图指采集到的消息和动作声明，不代表能读取模型内部的思考过程。

[完整证据模型](docs/zh-CN/capabilities.md#核心模型) ·
[关联与证据图查询](docs/zh-CN/graph-commands.md)

## Agent 会话

选中一次运行，打开**会话与工具**。以 DeepSeek 为例，在**对话与工具**中打开 Bash 工具结果，就能读到当时七项测试的输出。
点**关联会话**，可以查看哪些会话有关联，以及每条关联引用了哪些记录。

| 视图 | 可以查看什么 |
| --- | --- |
| 对话与工具 | 任务、消息、调用和结果。点击**阅读保存正文**可打开留存的原文 |
| 权限与配置 | 当时记录的模型、工作目录、审批与沙箱设置 |
| 采集覆盖与清单 | 会话来源、运行时覆盖、留存策略和已报告的缺口 |

![DeepSeek 会话保存的 Bash 结果，正文中有七项测试的输出](docs/img/workbench-session-zh-CN.png)

### 支持的 Agent

| Agent | 接入方式与可用上下文 |
| --- | --- |
| Claude Code | 本次运行的 Hooks 与原生会话：消息、工具、权限模式变化和会话元数据 |
| Codex | 原生 rollout 记录：消息、工具结果、线程配置和来源中记录的子线程标识 |
| DeepSeek Harness | v3 JSONL 和原生 v4 Zstandard 会话：消息、工具、PTC 子调用和配置 |
| Kimi / Grok | 已有受支持的会话格式与历史回放 |
| 其他命令或运行框架 | 通过 `record` 记录进程和文件；通过 Hooks、MCP 或显式接入补充任务与工具语义 |

支持显式指定自定义目录和续跑会话。增量导入保留来源位置，对重复记录去重；
任务与配置快照可以在同一次执行内或跨执行比较。
具体测试版本和日志格式见[兼容性表](docs/zh-CN/agent-context.md#原生格式兼容性)。

会话在 **Agent 退出后**整理。权限历史保存日志中实际记录的内容，缺少审批决定时显示“未记录”。
采集报告说明缺口，图谱与签名校验则分别检查相应的证据完整性。

[体验 DeepSeek 示例](demo/deepseek-context/README.zh-CN.md) ·
[会话命令与 API](docs/zh-CN/agent-context.md)

<a id="web-dashboard"></a>

## 可视化界面

可视化界面把执行图谱、时间线、进程树、网络活动、风险信号和已保存的证据放在一起，方便沿线索追查。

| 视图 | 用途 |
| --- | --- |
| 图谱浏览 | 按进程、文件与产物、网络、Agent 意图、协作关系、数据流和部署环境查看同一次执行 |
| 时间线与详情 | 按发生顺序浏览事件，选中节点后检查对应的来源证据 |
| Agent 会话 | 阅读保存的工具结果，查看当时的权限与配置，追踪有关联的会话 |
| 工作区、Browser／Notebook | 在有对应记录的运行中，查看工作区版本回执、浏览器附件或 Notebook 输出 |
| 已保存正文 | 打开工具结果或某个文件版本留存的正文 |
| 访问控制 | 查看 AppArmor/seccomp 审计、任务状态与配置，沿操作尝试检查机制判定及已记录的结果 |
| 搜索与对比 | 查找已保存的文字，或并排比较两次运行的文件版本。需要从本地数据中选取记录打包时，使用[导出命令](docs/zh-CN/derived-evidence.md)。 |
| 采集与校验 | 检查会话采集情况、探针是否可用、关联缺口和完整性校验结果 |

![修复前后两次运行中，diagnostics.json 的已保存正文并排对照](docs/img/workbench-compare-zh-CN.png)

查看自己的执行记录：

```sh
./agentprov dashboard serve
```

本地界面的页面资源内置于 CLI，无需外部网页服务。在线 Demo 可只读浏览公开示例。
面对大量事件，界面先展示汇总关系，再按需展开详情，避免把全部原始事件堆在一张图里。

## 演示

### 调查失败，再比较修复结果

一个真实 DeepSeek 会话完成两次执行：委派代码审查、运行七项测试、发现可选诊断被拒绝，
再关闭多余诊断，成功生成报表。沿父子会话查看协作，搜索具体报错，检查 AppArmor/seccomp
记录，对比文件变化，最后选择证据导出只读回放。

在当前源码目录中运行：

```sh
go build -tags agentprov_tools -o agentprov ./cmd/agentprov
./agentprov demo investigation-workflow
```

命令会同时加载两份签名记录。在**对比**中，将 A 设为**诊断修复 · 修复前**，
将 B 设为**诊断修复 · 修复后**。在**文件证据**中查看 `settings.json` 和生成的报表；
**配置**维度展示 Harness 设置。[查看完整调查路线](demo/investigation-workflow/README.zh-CN.md)。

<a id="demo关联多-agent-的任务委派协作消息与系统调用"></a>

### 追踪一次多 Agent 协作

一个 Agent 委派任务，协作消息引导另一个 Agent 安装被投毒的依赖。
沿消息和工具调用，可以追踪到这次执行对应的文件读取与网络连接；
记录中也保留了此前一次被拒绝的动作。

![多 Agent 实录：协作视图中的 Alice 和 Bob](docs/img/workbench-team-zh-CN.png)

```sh
./agentprov demo multiagent-provenance
```

[查看完整调查过程](demo/multiagent-provenance/README.zh-CN.md)。共享进程中的 Agent 归属，
依据已记录的 Hooks 和命令证据进行推断。

<a id="demokubernetes-跨-pod-调用与事件归属"></a>

### 追踪跨 Pod 执行

一个节点传感器采集两个 Pod 的行为，保留各自的 cgroup 身份与 Kubernetes 元数据。
可以在同一张图里查看工作负载位置、跨 Pod 连接和执行端的运行时活动。

![跨 Pod 运行实录的部署视图，包含已记录的 cgroup 与工作负载](docs/img/workbench-placement-zh-CN.png)

```sh
./agentprov demo k8s-cross-pod-a2a
```

网络与系统调用来自实机采集，委派 Hooks 复用了多 Agent 示例的记录。
[示例指南](demo/k8s-cross-pod-a2a/README.zh-CN.md)说明了这些来源如何关联。

<a id="demo追溯恶意依赖引发的文件读取与网络连接"></a>

### 全部示例

| 示例 | 可以重点看什么 |
| --- | --- |
| [诊断修复：修复前后](demo/investigation-workflow/README.zh-CN.md) | 对照两次运行的诊断配置、测试结果和报表，查看修复改动 |
| [证据归因：修复前后](demo/evidence-attribution/README.zh-CN.md) | 11 月 DeepSeek 实录中的工具级意图、审计决定和保留的 TLS 片段 |
| [外传归因：合成示例](demo/endpoint-attribution/README.zh-CN.md) | 正文命中、两条源读取候选和待确认的执行身份 |
| [DeepSeek 开发任务](demo/deepseek-context/README.zh-CN.md) | 原始任务、工具结果、配置历史、测试结果和最终文件正文 |
| [贪吃蛇供应链案例](demo/snake-supply-chain/README.zh-CN.md) | 被投毒的依赖、预置的测试凭据、网络活动与产物来源 |
| [多 Agent 协作](demo/multiagent-provenance/README.zh-CN.md) | 任务委派、同伴影响、拒绝动作与后续执行路径 |
| [Kubernetes 跨 Pod 调用](demo/k8s-cross-pod-a2a/README.zh-CN.md) | 一个节点上的证据如何连接不同工作负载 |
| [Kubernetes 部署视图](demo/k8s-substrate/README.zh-CN.md) | 容器身份与工作负载位置 |
| [Grok 代码外发调查](demo/grok-codebase-exfil/README.zh-CN.md) | 历史证据、相关行为报告和复现范围；回放入口为 `grok-codebase-exfil` |
| [Grok 三类外发路径](demo/grok-codebase-exfil/README.zh-CN.md) | 模型请求、厂商遥测和第三方分析；回放入口为 `grok-3routes` |
| [LLM Judge](demo/llm-judge/README.zh-CN.md) | 外部模型读取证据，返回附有证据引用的分析结果 |
| [Jev 评估器](demo/jev-judge/README.zh-CN.md) | 结构化评估、规则对比与人工复核 |

CLI 内置 12 份签名回放，可离线查看。每组修复案例的前后两次运行各计一份；表中的外传归因示例使用合成数据。LLM Judge 和 Jev 是可选集成指南，
实时评估需要按各自说明配置模型服务。Grok 示例是有明确采集时间和复现范围的历史记录，
不代表其当前服务的行为。

<a id="基质与遥测"></a>
<a id="运行环境与遥测"></a>

## 运行时采集

原生传感器支持 Linux amd64、arm64 的进程、文件和网络事件采集。
可部署在 Linux 主机、**KVM 虚拟机内部**，或 Kubernetes/K3s 节点上。
Pod 元数据用于识别工作负载；事件先于绑定到达时，通过磁盘缓冲和补关联保留证据。
能力报告逐项说明当前环境可用的系统调用、DNS 和 TLS 采集路径。

**并发读取工作区（v1.1.0）**：在 Linux ARM64 上，四个进程按固定负载扫描 512 个生成的 Python 包。
在相同预算下，四槽版本（`b7c798b`）两轮各留存全部 36,864 次成功打开；原单槽版本两轮合计留存 89.67%。
这里衡量的是事件留存率，真实 Agent 的工具调用归因另行验收。[查看对照结果与分母](docs/zh-CN/releases/v1.1.0.md)。

| 环境 | 支持的用法 |
| --- | --- |
| Linux amd64 / arm64 | Agent 会话、命令记录、原生 eBPF 采集、查询与回放 |
| KVM Linux 虚拟机 | 使用虚拟机自己的内核与进程信息，在虚拟机内采集 |
| Kubernetes / K3s | 节点级传感器，结合 Pod、容器身份及生命周期进行归属关联 |
| macOS Intel / Apple Silicon | Agent 会话、命令与文件记录、查询及回放 |
| Windows | 在 WSL 中运行 Linux 工具；内核采集取决于 WSL 内核和权限 |

[KVM/K3s 部署与 TLS 支持](docs/zh-CN/amd64-kvm-k3s.md) ·
[持久化采集](docs/zh-CN/native-capture-spool.md) ·
[Kubernetes 事件归属](docs/zh-CN/design-k8s-auto-attribution.md)

当前源码还包含 [gVisor SecCheck 接收器](docs/zh-CN/gvisor-seccheck.md)。
ARM64 和 amd64 的 `systrap` 路径均已实测采集、故障恢复和快照恢复／克隆；
事件保留 **Sentry** 内的身份，与宿主运行时进程区分。
原生 eBPF 则观测选定的 Linux 宿主或 guest 内核。
[Firecracker guest 方案](docs/zh-CN/execution-handoff.md#guest-服务与镜像)
提供固定版本的内核、rootfs 构建入口和 systemd 采集服务。amd64 的实际启动、
签名交付及回执齐全后的回收已经通过，见 [v1.0 验收结果](docs/benchmarks/v1.0-amd64/README.zh-CN.md)。

TLS 自动发现会跟踪受支持的 OpenSSL 库和 Go 二进制，也会处理容器重建后的目标变化。
Linux amd64 支持采集 Go 1.23–1.26 的 TLS 响应；去除符号的程序需要保留可用的 Go 函数表。
BoringSSL 的兼容接口 `SSL_read` 和 `SSL_write` 已在动态库和保留函数符号的静态程序上验证。
rustls 的明文证据来自受控端点；原生系统调用探针不采集 io_uring 的提交和完成记录。
各探针的条件及 ARM64 Go 响应采集边界见[原生采集指南](docs/zh-CN/amd64-kvm-k3s.md)。

<a id="部署模式"></a>
<a id="本地服务daemon模式"></a>

### 部署方式

| 方式 | 如何运行 | 适用场景 |
| --- | --- | --- |
| 本地 CLI | 一个 CLI，配合本地 SQLite 数据库和证据对象 | 开发调试、离线回放、CI 任务与评估器 |
| 本地服务 / Sidecar | 服务运行在工作节点或沙箱宿主机旁，提供接收和查询接口 | 本机共享查询、带缓冲的事件接收 |
| Kubernetes 节点采集 | 在需要采集的节点运行传感器，关联工作负载身份 | Kubernetes/K3s 中的多工作负载采集 |

传感器部署在需要观测的 Linux 主机或虚拟机内部。AgentProvenance 使用已有的运行与编排环境，
不负责创建虚拟机或替代 Kubernetes。Falco/Tetragon 接收器保留兼容支持；
中心化、多租户的证据服务仍属于后续设计。

<a id="ai-可调用的证据工具"></a>
<a id="合规映射"></a>
<a id="合规证据而非合规认证"></a>
<a id="外部评估器协议"></a>
<a id="安全证据命令"></a>
<a id="安全闭环"></a>
<a id="实例让-llm-分析安全证据"></a>
<a id="意图一致性"></a>
<a id="用-python-写自定义规则"></a>

## 安全分析与外部评估

通过策略和行为基线，检查异常凭据访问、网络外发和进程活动。
证据图把风险关联到工具、进程与产物，数据流视图展示可能的敏感数据传播路径。
意图比较可以检查声明动作与实际行为之间的差异，包括已经拒绝、却仍发生的动作。

```sh
./agentprov security risks --run RUN_ID
./agentprov policy decisions --run RUN_ID
./agentprov security responses --run RUN_ID
./agentprov intent diff --run RUN_ID
```

阻断通过对应的策略门禁或响应集成生效，决策和响应历史记录要求采取的动作与实际结果。
导入历史证据不会阻断已经完成的操作。OWASP Agentic 和 NIST 映射则说明哪些控制项有证据支持，
哪些地方仍有缺口。

外部评估器可以读取执行轨迹、评分，再将带有证据引用的信号写回。
LLM Judge 和 Jev 提供了这种接入示例；具体评分与奖励规则由评测或训练系统决定。

```sh
./agentprov signal context --run RUN_ID
./agentprov ai tools --provider openai
./agentprov ai mcp
```

其他工具可通过 CLI/JSON、HTTP API、Python SDK 或 MCP 使用证据。
MCP 还提供动作预检和显式上下文写入；写入 Agent 上下文不会执行动作或生成内核遥测。

要**调用外部 MCP 工具**，使用 `agentprov ai mcp-call`。客户端支持指定的 stdio 子进程、
本机回环 SSE 和 Streamable HTTP；[调用与裁剪回放示例](docs/zh-CN/validation/a3-transport-attribution.md)
给出了如何从本地调用查到对应的协议回执。

[安全命令](docs/zh-CN/security-commands.md) · [合规映射](docs/zh-CN/compliance.md) ·
[AI 工具与 MCP](docs/zh-CN/ai-tools.md) · [Python SDK](docs/zh-CN/python-sdk.md)

<a id="与现有系统的关系"></a>
<a id="仓库结构"></a>
<a id="边界"></a>

## 架构

![从采集、归属关联、证据存储到调查入口的整体架构](docs/assets/agentprovenance-architecture-zh-CN.svg)

1. **采集**会话日志、Hooks、命令与文件变化，以及运行时事件。
2. **统一格式并关联归属**，识别对应的执行、工具范围、进程和工作负载；
   进行敏感信息脱敏，并按配置对事件流做缓冲。
3. **保存证据**到 SQLite 和内容寻址对象，保留来源标识、历史版本及推断关系的依据。
4. **查询与交换**，通过图谱、时间线、CLI、API、签名包和只读回放使用证据；
   安全规则与外部评估器把结论关联回相应记录。

默认部署由本地 CLI / 服务和可选的高权限传感器组成，无需搭建云端控制平台。

| 代码位置 | 职责 |
| --- | --- |
| `internal/launch`、`record`、`hooksbridge`、`agentcontext` | 启动执行，采集 Agent 上下文 |
| `internal/sensor`、`producer`、`telemetry` | 原生采集、工作负载身份和事件接收 |
| `internal/correlation`、`provenance`、`store` | 归属关联、证据图、内容对象与持久化 |
| `internal/security`、`signals`、`attest`、`forensics` | 分析、外部结果、签名与导出 |
| `internal/cli`、`dashboard`、`daemon`、`mcpserver` | 用户界面与集成接口 |

类 Git 溯源用于查看历史、比较差异、追查来源和校验证据，不会撤销已发生的外部操作。
哈希和签名检查已保存的记录，采集报告另行说明实际观察到什么、遗漏了什么。

[完整架构与仓库结构](docs/zh-CN/capabilities.md#架构) ·
[与其他系统的关系](docs/zh-CN/comparisons.md)

<a id="graph-命令"></a>
<a id="证据图命令"></a>

## 功能与文档

新增会话区域与原有时间线、进程树、网络、风险信号、数据流和规则覆盖视图一起使用。
安全分析与外部评估器读取同一份执行证据。

| 想做什么 | 对应指南 |
| --- | --- |
| 追踪工具、文件来源和执行差异 | [证据图命令](docs/zh-CN/graph-commands.md) |
| 了解归因等级与多段证据链 | [执行归因说明](docs/zh-CN/execution-attribution.md) |
| 接入自定义 Agent 框架或运行时 | [框架接入指南](docs/zh-CN/harness-attribution.md)、[v1.1 示例](examples/v1.1-attribution/README.zh-CN.md) |
| 采集会话、比较历史配置 | [Agent 会话](docs/zh-CN/agent-context.md) |
| 排查风险、应用策略、查看阻断决策 | [安全命令](docs/zh-CN/security-commands.md) |
| 查看控制项映射与规则覆盖 | [合规映射](docs/zh-CN/compliance.md) |
| 让其他程序查询证据 | [HTTP API](docs/zh-CN/openapi.yaml)、[会话 API](docs/agent-context-api.yaml)、[Python SDK](docs/zh-CN/python-sdk.md) |
| 让 Agent 使用证据查询工具 | [AI 工具与 MCP](docs/zh-CN/ai-tools.md) |
| 让远端文件工具与命令使用同一版本 | [受控远端工作区](docs/zh-CN/workspace.md) |
| 分别配置执行与采集 | [运行时适配](docs/zh-CN/runtime-adapters.md) |
| 接入外部评估器 | [LLM Judge](demo/llm-judge/README.zh-CN.md)、[Jev](demo/jev-judge/README.zh-CN.md) |
| 了解部署方式和内部架构 | [部署模式](docs/zh-CN/deployment-modes.md)、[功能与架构参考](docs/zh-CN/capabilities.md) |

网页首次打开时跟随浏览器语言，其他语言回退到英文；手动切换后保留选择。
CLI 和工具输出默认英文，原始证据不翻译。

<a id="roadmap"></a>
<a id="核心-demo-验收"></a>
<a id="版本进展与后续计划"></a>

## 版本进展

v1.0.0 将工具调用与远端工作区、gVisor 和客户机执行、Browser／Notebook 活动关联起来，支持独立验证证据交付。
使用方式和升级步骤见 [v1.0.0 发行说明](docs/zh-CN/releases/v1.0.0.md)；
不同环境的采集入口见[部署指南](docs/zh-CN/deployment-modes.md)。
Dashboard 与离线导出共用工作区、Browser 和 Notebook 阅读器。
[示例站点构建](previews/v1.0-home/README.zh-CN.md#正式站点构建)以四张精选卡片、专题指南
和历史记录组织入口，保留既有链接及原始证据下载。

升级前请备份数据目录；升级后的数据库不支持直接用旧版程序打开。
macOS 包尚未经过 Apple 公证；下载校验和用于检查压缩包完整性。

[v1.1.0 发行说明](docs/zh-CN/releases/v1.1.0.md) · [v1.0.0](docs/zh-CN/releases/v1.0.0.md) · [变更记录](CHANGELOG.zh-CN.md#v110) ·
[后续方向](docs/zh-CN/capabilities.md#后续方向)

从早于 v0.10.1 的版本升级时，请阅读 [v0.10.1 升级指南](docs/zh-CN/upgrading-v0.10.1.md)，
了解鉴权、HTTP 执行和签名导入的默认行为变化。

## 开发

```sh
go test -race ./...
go vet ./...
gofmt -l internal cmd

# 可在本地运行的端到端证据与验证冒烟测试。
./scripts/accept_phase1.sh
```

[CI](.github/workflows/ci.yml)运行上述检查，并验证 Linux amd64/arm64 静态构建、
原生 eBPF 绑定文件是否与源代码一致、本地服务在故障时的就绪状态，以及
Go 1.23–1.26 下的 amd64 系统调用、OpenSSL 和 Go TLS 采集。
ARM64 实机与 KVM/K3s 实验环境的验收结果另有报告，不等同于托管 CI 的覆盖范围。

各验收脚本的环境要求不同。部分脚本需要 root、会创建 Pod 或安装服务，
请勿直接批量执行全部 `scripts/accept_*.sh`。
环境测试请按 [KVM/K3s 部署指南](docs/zh-CN/amd64-kvm-k3s.md)操作，
单节点压力测试见[部署与性能基线](docs/zh-CN/project-closeout.md)。

## 安全报告

发现疑似安全漏洞，请通过 [GitHub 私密漏洞报告](https://github.com/ByteYellow/AgentProvenance/security/advisories/new)
提交，或发送邮件至 [byteyellow@qq.com](mailto:byteyellow@qq.com)。
支持的版本与处理流程见[安全政策](docs/zh-CN/security.md)。

## 作者与许可

由 [ByteYellow](https://github.com/ByteYellow) 开发和维护。

感谢 [@8eeth0ven](https://github.com/8eeth0ven) 在
[PR #34](https://github.com/ByteYellow/AgentProvenance/pull/34) 中贡献安全加固改进。

采用 Apache License 2.0 许可证，详见 [LICENSE](LICENSE)。
Copyright 2026 ByteYellow。

---

> 本文为 [README.md](README.md) 的中文说明；如有内容差异，以英文版为准。
