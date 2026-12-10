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

如果命令参数截在采集上限，末尾的空格也属于原始记录。读取时按原字节核对命令文本和参数。即使已经查到 shell 及所属调用，命令正文仍可能只有前缀；引用正文前请查看 `argv_truncated`。

每条连接默认允许四次启动同时使用独立执行器。确认启动成功、进程退出和输出关闭后，名额就能用于下一次启动。为保留迟到的读取，已结束的独立执行器会先保留在有界池中；当已结束的独立执行器数量超过 `2 * limit` 时，观测器会通过原子防重入机制自动回收最旧的已完成 worker，避免长会话累积文件描述符和内存占用。采集器为每次启动和可能的归属撤销预留空间，单包最多 64 KiB，读取端最多接受 128 条记录。空间不足时，后续启动改走共享入口。超出并发限额的启动、恢复的会话和非执行请求也走共享入口。

缺少内核记录、派发冲突、句柄复用、运行中收到额外输入或回执封存不完整时，相关归属保留未决。只读轮询和确认退出后的清理保留原归属。终止请求与退出通知交错时，只有对应回复明确返回 `running: false`，才按无实际影响的清理处理。交付时请一并保存已封存的回执文件；摘要用于检查文件完整性，来源信任由接收方独立配置。本查询在本地运行，未开启适配器的记录方式保持原样。
### 让宿主机接收回执

执行器和任务共用账号时，将回执保存在宿主机。先启动空闲的原生 Codex app-server，由操作者登记它在宿主机的 PID、进程出生时钟刻度和 cgroup v2 编号。在发送首个任务请求前，启动以下接收器。套接字目录由操作者创建并只读挂入任务；回执目录仅对操作者开放，不挂入任务。Codex 和观测器程序均使用只读路径。接收器需要在 Linux 宿主机有权核验两个进程的程序和 PID 命名空间。

```sh
# 单次连接接收
agentprov-codex-observer receive --socket "$BRIDGE/executor.sock" --output-dir "$HOST_RECEIPTS" \
  --client-pid "$CLIENT_PID" --client-start-ticks "$CLIENT_TICKS" --cgroup-id "$CGROUP" \
  --client-sha256 "$CODEX_SHA256" --observer-sha256 "$OBSERVER_SHA256" --peer-uid "$TASK_UID" --once

# 常驻守护模式（去掉 --once 并设置 --timeout=0；参考 systemd 模板）
agentprov-codex-observer receive --socket "$BRIDGE/executor.sock" --output-dir "$HOST_RECEIPTS" \
  --client-pid "$CLIENT_PID" --client-start-ticks "$CLIENT_TICKS" --cgroup-id "$CGROUP" \
  --client-sha256 "$CODEX_SHA256" --observer-sha256 "$OBSERVER_SHA256" --peer-uid "$TASK_UID" --timeout=0
```

在生产 Linux/KVM 宿主机上部署时，可直接参考 [deploy/kvm/agentprov-codex-observer.service](../../deploy/kvm/agentprov-codex-observer.service)。接收器在绑定套接字前会校验父目录属主与权限（拒绝组/全局可写目录和符号链接），安全清理残留的 `ModeSocket` 文件，以 `AT_SYMLINK_NOFOLLOW` 校验归属，并对单条连接施加 30 秒超时保护。

在 TOML 中用 `"--receipt-socket", "/bridge/executor.sock"` 替换目录参数。宿主机核验连接和数据包的发送进程、进程出生身份、程序摘要及父子关系；连接关闭后，一起保存 `host.json` 和 `receipts.jsonl`。接收器不可用时，原生命令继续执行，本次没有宿主机确认的回执。

查询或使用 `--store-evidence` 时，用 `--host-receipt-dir "$SAVED_DIRECTORY" --host-receipt-sha256 "$EXPECTED_HOST_JSON_SHA256"` 替换手工指定的 `--receipts`、`--observer-instance`；从操作者独立获取 `host.json` 的摘要。在线和离线查询都会核对两个进程的内核记录和具体父子关系，身份缺失或冲突时保留未消解状态。

### 从一条文件记录追到具体调用

在 ARM64 宿主机回执案例中，两个并发的 Codex 调用都打开了 `/work/note.txt`，另一个独立进程也访问了同一文件。按上文验签、导入案例包并核对登记摘要后，查询其中一条记录：

```sh
agentprov telemetry correlations --run native-workers-host --event evt-cfbaff3cee00 --json
```

这是一条 `file_open` 记录。返回的 `native_launch` 指向工具调用 `call_8fffd5dcae3e4c7783f0989181f63f0b` 和内核启动事件 `evt-80601b536123`。`executor` 中列出了终端句柄 `23482`、两条应用派发记录和五条内核记录。把事件编号换成 `evt-aafb6a3a3d9d`：路径相同，调用和进程出生身份都不同。独立见证核对了这两次打开；外部进程的三条操作均未归给这两个调用。查询自己的记录时，使用相应的 Run 和事件编号。
