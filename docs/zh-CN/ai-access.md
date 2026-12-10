# AI 接入与工具契约

[English](../ai-access.md) | 中文

本文说明已有工具接口及后续接入方向。AgentProvenance 除了供人查询，也可以被 Agent 调用。后台服务的 `/v1` REST 接口和 CLI 的 `--json` 输出构成基础契约；MCP、OpenAPI、模型工具描述和 SDK 封装应复用这些能力，避免各自维护不同的数据语义。

接口参考：[中文 OpenAPI](openapi.yaml) · [九个 AI/MCP 工具](ai-tools.md) · [Python 接入](python-sdk.md)。

通过 daemon 接入时，除健康检查外需要 Bearer Token。CLI 使用所选数据目录中的令牌，
直接调用 HTTP 时发送 `Authorization: Bearer <token>`，Python SDK 读取 `AGENTPROV_DAEMON_TOKEN`。
写入请求体使用 JSON，具体步骤见[连接与迁移指南](upgrading-v0.10.1.md#连接-daemon)。
本地 stdio MCP 使用进程对数据目录的访问权限，不经过 HTTP 鉴权。

## 信任边界

这条边界适用于所有适配器：

- Agent 可以调用开放的查询接口，也可以声明应用侧上下文，例如绑定 ToolCallScope、记录工具调用。
- Agent 不能通过这些工具伪造系统侧事件或签名。部署时还需将系统证据采集和签名权限与 Agent 隔离；工具接口本身不能代替主机权限隔离。
- 策略预检结果由可信规则引擎计算，不由调用模型自行决定。

接入顺序为只读查询、应用上下文写入、策略预检。只读查询仍需具备读取相应证据的权限。

## 基础查询契约

以下能力已有后台服务接口及 CLI 命令，使用带版本的 JSON 结果。表格是底层查询范围；当前 MCP 和模型工具目录只暴露其中一部分，见后文的十个工具。

| 操作 | 后台服务接口 | CLI | 格式版本 |
|---|---|---|---|
| verify_run | GET /v1/graph/verify?run= | graph verify --run --json | agentprovenance.verify/v1 |
| get_signals | GET /v1/signals?run= | signals list --run --json | agentprovenance.signals/v1 |
| explain | GET /v1/graph/explain?{event,process,tool-call,file,risk,artifact}= | graph explain --json | agentprovenance.explain/v1 |
| get_timeline | GET /v1/timeline?run= | timeline --run --json | agentprovenance.timeline/v1 |
| observe_summary | GET /v1/observe/summary?run= | observe summary --json | agentprovenance.observability_summary/v1 |
| list_risks | GET /v1/security/risks?run= | security risks --run --json | agentprovenance.security_risks/v1 |
| list_responses | GET /v1/security/responses?run= | security responses --run --json | agentprovenance.security_responses/v1 |
| list_deviations | GET /v1/security/deviations?run= | security deviations --run --json | agentprovenance.security_deviations/v1 |
| list_events | GET /v1/telemetry/events?run=（分页） | telemetry list --run --json | agentprovenance.telemetry_events/v1 |
| list_windows | GET /v1/telemetry/windows?run= | telemetry windows --run --json | agentprovenance.telemetry_event_windows/v1 |
| explain_correlations | GET /v1/telemetry/correlations?run= | telemetry correlations --run --json | agentprovenance.telemetry_correlations/v1 |
| get_audit_associations | GET /v1/telemetry/audit-associations?run= | telemetry audit-associations --run --json | agentprovenance.audit_associations/v1 |
| health | GET /v1/health | 后台服务接口 | agentprovenance.daemon_health/v1 |

表内命令省略了具体参数值，实际使用时需填写执行 ID 等信息。

查看一条事件入库时记录的执行范围，可用
`agentprov telemetry correlations --run RUN_ID --event EVENT_ID --json`。
JSON 沿用历史字段名 `resolved_context.attempt_id`。当事件与同一 Run 中的范围关联一致时，结果才包含该字段；导入不全或记录冲突时留空。一个范围可以包含多次实际启动，要区分具体重试，需要对应的启动记录。

对于 Codex 或 Claude 的原生 Shell 调用，`native_launch` 会在有依据时单独列出实际启动：包括主机、启动批次（boot）、cgroup、PID 和进程出生身份。`inferred` 表示调用归属是推断，用户可查看原始工具输入、客户端进程和支持判断的执行事件。如果有两个合理的启动，结果保留歧义；已保存的关联缺少引用时显示证据不全。收到事件的顺序不作为重试序号。

例如，Claude 的 Bash 调用启动 `cat` 后，`process_instance_id` 指向外层 shell，`performing_process_instance_id` 指向实际执行操作的子进程。这条规则只跟踪完整参数与原始命令相符的直接子进程。任一进程更换程序或退出、另一条调用开始派发，或者原调用返回时，关联停止。两个调用并发执行相同命令、又缺少区分它们的回执时，保留未知。

[执行交接接口](execution-handoff.md)提供可选的执行尝试与签名证据包查询：
`GET /v1/executions`、`GET /v1/executions/{id}`、
`GET /v1/execution-deliveries/{id}` 和
`GET /v1/execution-deliveries/{id}/bundle`。这些接口需要管理员提供执行配置，
已列入只读 OpenAPI，尚未加入 MCP 工具目录。执行提交、停止和接收回执使用
独立的[执行接口契约](../execution-handoff-api.yaml)。

应用上下文写入工具已经提供：`bind_scope` 通过 `correlation.RecordBinding` 注册 ToolCallScope，`record_tool_call` 记录应用声明的工具调用。它们只写应用侧上下文，来源强制标记为 `binding_source=ai_asserted`，调用状态标记为 `status=asserted`，不执行命令，也不创建系统事件。因此，这些记录不能冒充独立的内核关联证据。

后台服务对应的接口为 `POST /v1/telemetry/bind` 和 `POST /v1/record`。后者还会实际执行命令，不能与只声明调用的 AI 工具混为一谈。策略预检工具 `evaluate_action` 也已提供。

## 接入方式

下表中的工作量用于说明接入方案，不代表所有方案已经实现。

| 方式 | 作用与状态 | 工作量 | 适用对象 |
|---|---|---|---|
| 将 CLI 作为工具 | 已有 `--json` 契约与工具使用说明 | 已有基础能力 | Claude Code 等能执行命令的 Agent |
| OpenAPI | 通过一份 openapi.yaml 描述查询接口 | 小 | GPT Actions、OpenAPI 工具导入器 |
| 模型工具描述 | Anthropic tool-use、OpenAI function 描述及本地调用入口 | 小至中 | 直接使用模型工具调用的应用 |
| MCP 服务 | 已提供 `agentprov ai mcp`，复用查询、上下文写入及预检工具 | 中 | MCP 客户端 |
| SDK 框架工具 | 基于 Python SDK 为 LangChain、LlamaIndex、CrewAI、Agents SDK 等封装工具 | 中 | 使用这些框架构建的 Agent |
| A2A Agent Card | 将 AgentProvenance 暴露为可被委派任务的 Agent，属于探索方向 | 中，仍需探索 | Agent 间任务委派 |

### MCP 服务

`agentprov ai mcp` 通过标准输入、标准输出传输 JSON-RPC 2.0，默认 MCP 协议版本为 `2025-06-18`。它与模型工具描述和 `ai call` 复用 `internal/aitools.Catalog()`、`Dispatch`，当前提供十个工具：

- 七个查询工具：`verify_run`、`get_signals`、`list_risks`、`list_events`、`get_audit_associations`、`get_attribution`、`get_timeline`。
- 策略预检：`evaluate_action`。
- 应用上下文写入：`bind_scope`、`record_tool_call`。

两个写入工具声明 `annotations.readOnlyHint=false`，其他工具声明为只读。这是客户端提示信息，不能替代实际权限控制。

标准输出只写 JSON-RPC，诊断信息写入标准错误。工具结果在 `text` 内容块中提供序列化 JSON；对象结果还通过 `structuredContent` 返回。客户端配置示例：

```json
{ "mcpServers": { "agentprovenance": { "command": "agentprov", "args": ["ai", "mcp"] } } }
```

基本交互顺序为 `initialize` → `tools/list` → `tools/call`。前述信任边界不变：工具不能伪造系统事件或签名，预检结论来自规则引擎。实现位于 `internal/mcpserver`。

## 策略预检

Agent 执行框架可以在尝试命令、网络连接或文件操作前调用 `evaluate_action`。当前实现把调用方提供的 `event_type`、`command`/`args`、`dst_ip`、`path` 交给本地默认策略引擎，返回 `allow`、`deny`、`quarantine` 或 `kill`，以及命中的规则标识和原因。

该调用本身不执行或阻止操作，不保存策略决策，也不查询运行时证据来核实实际发生了什么。调用方需要执行返回结果。输入描述的是拟执行操作，预检通过不证明后续操作与声明一致，也不证明传感器观测到了它。执行后的证据关联仍通过独立查询完成。

## 后续方向

1. 已有查询适配器：CLI 工具说明、OpenAPI、模型工具描述和 stdio MCP 服务。
2. 已有上下文写入工具：`bind_scope`、`record_tool_call`。它们记录应用声明，不伪造系统证据。
3. 已有默认策略引擎预检：`evaluate_action`。是否执行其决策由调用方负责。
4. 可选分析方向：让观察者模型读取签名证据图，给出语义层面的风险解释。模型结论应与原始证据区分。
