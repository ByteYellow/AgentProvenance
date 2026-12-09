# 执行归因

[English](../execution-attribution.md)

两个工具同时执行时，可能已经看到一条确定的系统事件，却还不知道它属于哪次调用。调查时，先打开实际进程或行为，再沿证据逐跳回查来源调用。界面和 API 分别保存 Run、工具调用和具体执行尝试。

## 执行路径

T1–T6 是研究中使用的执行路径分类。一条工具调用可以经过多个边界：

- **T1 子进程：** 执行器启动子进程，原生采集记录主机、boot、PID 和出生时间。受控入口可将实际子进程连到具体尝试。应核对 Bash 等实际执行进程，而不是执行 Hook 的进程。
- **T2 进程内工具：** 回调给出逻辑调用的起止边界。在线程池中并发执行时，还需看到任务交给哪个 Worker；缺少交接身份时保留歧义。Python（`agentprov.t2_handoff` 及零改码 `python/agentprov/preload/sitecustomize.py`）与 Go（`internal/runtimehandoff` 配合 `runtime.LockOSThread`）可输出 `agentprov.runtime_t2_handoff/v1` 回执，通过 `agentprov telemetry import-runtime-handoff` 导入（本机可信回执附加 `--local-pin`，未锚定外部导入最高为 `inferred`）。已登记的 Linux ARM64 Node 构建亦可通过 `agentprov telemetry node-worker --preload` 零改码追踪只读与写入意向打开（`openat_write`）。
- **T3 常驻执行器：** 同一 Worker、Notebook kernel 或浏览器可以处理多次请求。回执记录它接收了哪个请求，执行交接另行记录是哪个进程或操作完成了实际行为。
- **T4 外部 MCP：** 使用传输方式、逻辑会话、连接代次、请求方向与 JSON-RPC ID 连接调用和请求。协议回复与系统行为分别取证。
- **T5 受控远端执行：** 将来源调用和派单连接到目标代次及尝试。在接收方信任配置下核验交付。分别查看本地传输、目标执行、采集与交付四类证据。
- **T6 托管服务：** 核验接收方信任的服务商签名，保留声明内容和来源。服务商声明的归因最高为 `inferred`，本地网络观测另行显示。

例如，MCP 可以派单到远端沙箱，远端工具再启动子进程。调查时分别核对 MCP 请求、派单与进程三段证据。[Harness 支持矩阵](harness-attribution.md)介绍具体集成可提供的信号和实测范围；[执行交接指南](execution-handoff.md)说明接收端与启动回执。

## 核对归属

```sh
agentprov doctor --attribution --run "$RUN" --json
agentprov telemetry correlations --run "$RUN" --event "$EVENT" --json
agentprov ai call get_attribution --input '{"run":"'"$RUN"'","limit":50}'
```

在工作台打开事件详情的「执行归因」。跨环境交接视图分别显示派单、根进程启动和可用的服务商声明。[遥测 Schema](telemetry-schema.md#执行归因)中的 `attribution.hops` 保存每一跳的规则、来源、核验状态和证据引用。整条链取证据最弱的一跳；没有唯一归属时，先看候选和原因码。选择性回放会按选区内保留的证据重算等级。

采集计数回答哪些事件被留存或丢失，归因回答已留存的事件有何归属依据。排查缺口时两者一起看。[研究与复算材料](../benchmarks/v1.1-attribution/README.zh-CN.md)提供研究协议和可复现对照。
