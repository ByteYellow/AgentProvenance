# 从 Codex 工具调用找到实际进程

当两个并发调用执行相同的命令时，命令文本无法区分它们。这个可选 Linux 适配器为每次原生启动分配独立执行器。查询把应用的派发记录、执行器回执、内核的进程创建和执行记录连在一起。用户原来的命令、权限、工作目录和终端输出仍由原版 Codex 处理。

适用于自行管理 Codex app-server 和执行环境的场景，已在原生 Codex 0.143.0 上验证。为 Linux 执行主机构建 `./cmd/agentprov-codex-observer`。将核验过摘要的 Codex 程序部署到只读路径，为回执准备权限为 0700、**工作负载无法写入**的目录。在 `$CODEX_HOME/environments.toml` 配置本地标准输入输出入口（替换示例中的路径及摘要）：

```toml
default = "observed"
include_local = false
[[environments]]
id = "observed"
program = "/opt/agentprov/agentprov-codex-observer"
args = ["--codex", "/opt/codex", "--sha256", "REGISTERED_SHA256", "--receipt-dir", "/var/lib/agentprov/executor-receipts"]
```

登记 Run、Codex 会话、内核主机、cgroup 和适配器进程的完整出生身份。导入 app-server 通知和目标 cgroup 的内核采集记录，保留 fork 和 exec 两类事件。在连接关闭后，用登记值查询：

```sh
agentprov telemetry codex-execution --run "$RUN" --session "$THREAD" \
  --host "$HOST_ID" --cgroup "$CGROUP" --observer-instance "$OBSERVER_INSTANCE" \
  --exec-path /opt/codex --exec-sha256 "$CODEX_SHA256" --receipts "$RECEIPT_FILE"
```

加上 `--event EVENT_ID` 可以只看一个文件、网络或进程事件。结果列出工具调用、完整执行句柄、实际启动的进程身份、应用记录引用和内核事件编号。这里跟踪该进程自身的行为，包括 shell 在同一进程里换成另一个程序。启动身份回答“具体是哪次执行”；重试序号需要另外的证据。

### 登记一次，再按事件查询

在上面的完整命令末尾加上 `--store-evidence`，记下返回的登记摘要 `registration_ref`。之后查某条事件时无需再提供回执文件：

```sh
agentprov telemetry correlations --run "$RUN" --event "$EVENT_ID" --json
```

接口 `GET /v1/telemetry/correlations?run=…&event=…` 返回同一份结果。看 `native_launch.tool_call_id` 和 `process_instance_id` 可找到工具调用和实际执行进程；展开 `native_launch.executor` 可查看执行句柄、应用派发记录和内核事件。事件原有的执行上下文保持原样。

完整的签名取证包携带已封存的回执元数据。接收方验签并导入后会看到 `receiver_pin_required`（等待本地确认）。与原操作方通过独立渠道核对完整登记摘要后，在接收方本地执行：

```sh
agentprov telemetry codex-execution accept --run "$RUN" --registration-ref "$EXPECTED_REF"
```

查询同时检查登记时和接收方现存的证据。接收方少一条冲突记录，不会多认一次启动。后来补到的冲突记录可以撤回原归属；同一进程新采到的行为也可以追加到已有归属下。

新版回执用 `shell_launch_basis` 说明依据。`kernel_arguments` 表示内核记录了启动参数；`accepted_direct_request_and_kernel_image` 表示内核只记录了实际启动的 shell 路径，由已核验的执行器补充它接受的非交互启动方式。两边的路径必须完全一致，执行器的标记同时绑定路径和启动方式。回执不保存命令正文、工作目录或环境变量。内核参数残缺或冲突时保留未决。需要只采信内核参数时，加上 `--kernel-arguments-only`。旧回执仍按原规则解释。

传感器没采到参数时，界面仍可用可执行文件路径显示这条命令。新版导入器用 `exec_arguments_source: image_display_fallback` 标明这个显示值的来源；历史记录如果只剩一个参数且没有该标记，则按原样保留。

每条连接默认最多有四次启动使用独立执行器。超过上限的启动、恢复的会话及非执行请求继续走原版共享入口。缺少内核记录、派发冲突、句柄复用、进程运行中收到进一步操作或回执文件未完整关闭时，相关归属保留未决。只读轮询和进程确认退出后的清理保留原有归属。交付时请一并保存已封存的回执文件；摘要用于检查文件完整性，来源信任由接收方独立配置。本查询在本地运行，未开启适配器的记录方式保持原样。
