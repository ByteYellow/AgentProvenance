# A4：合作式 Node 的 libuv 工作线程归因

[English](README.md)

A4 回答一个具体问题：产品登记的哪个请求，把一次工作区文件打开交给了哪个 Linux 线程？产品自行启动非 root Node，探针只观察这个进程和一个登记的文件。当前核验范围为 **Linux ARM64、ext4、Node 24.23.0 / 26.8.1 / 26.14.0、libuv 1.52.1**。准入按实际 ELF 和 marker 的完整 SHA-256，不按版本字符串推测偏移。这条链路面向合作式 Node，不覆盖通用原生 Claude 工具。

## 使用与读回

```sh
agentprov --data-dir "$STORE" telemetry node-worker --run "$RUN" --session "$SESSION" \
  --node "$NODE" --marker "$MARKER" --workspace "$WORK" --file input --request left --request right
# 零源码改动模式：通过 AsyncLocalStorage 自动包裹 Node fs.open / fs.promises.open
agentprov --data-dir "$STORE" telemetry node-worker --run "$RUN" --session "$SESSION" \
  --node "$NODE" --marker "$MARKER" --workspace "$WORK" --file input --module "$HANDLER" --preload --request left --request right
agentprov --data-dir "$STORE" telemetry correlations --run "$RUN" --event "$EVENT" --json
```

首条命令会实际派发打开操作，返回登记 ID 和事件 ID。也可用绝对路径 `--module` 指定受信任的 CommonJS 处理器：它接收 `{request,call,file,submit}`，在发起原生异步操作的同步代码外调用一次 `submit(fn)`，并等待工作完成。附加 `--preload` 时，产品会自动加载内嵌的零改码预加载包装器（`internal/uvexec/preload.cjs`），通过 `AsyncLocalStorage` 自动包裹 `fs.open`、`fs.readFile`、`fs.writeFile`、`fs.appendFile` 和 `fs.promises.*`，无需修改业务 handler 源码。由于 `worker.bpf.c` 在同一 epoch 内通过 `BPF_NOEXIST` 强制单次令牌语义，`preload.cjs` 通过 `usedTokens` 采用 fail-closed 保护：同一次请求内的首个 `fs` 调用持有令牌括号，后续额外的顺序 `fs` 调用保持未标注而不会毒化整个 epoch。当观测降级（如未支持镜像、权限不足或无受支持 I/O）时，`telemetry node-worker` 会在 stderr 输出带 `gap_reason` 的告警并**默认返回非 0 退出码**；若自动化脚本希望保留降级覆盖事件并返回 0，需显式传入 `--allow-degraded`。同组请求在产品收到整组完成确认前都处于未完成状态。观察器直接调用本地探针取得封存结果，命令没有导入“内核记录 JSON”的入口。

- **派发是 bound。** 产品登记 token 和调用，探针跟踪提交、worker 取件与返回。读回按 `agentprov.resident_executor/v1` 把调用绑定到本轮提交代次，来源是 `executor_attested`。
- **操作是 verified。** 本地内核见证实际线程代次、登记文件的挂载点和 inode、`fd_install` 与成功的 `openat` 返回值及打开标志位（`open_flags`、`write_intent` 以及区分只读的 `openat` 与写入意向的 `openat_write`）。查询中的 `worker_observation` 给出 TID、线程出生时刻、系统调用起始单调时间、FD、打开标志、请求代次，以及当时是否处于 libuv worker 调用内。工作项地址仅留在内核临时映射中。
- **缺身份时保留未知。** 两个在途请求共享 worker、打开又没有 token 时，返回 `ambiguous/shared_worker`；同进程主线程直接打开只确认 OS 操作，调用归属为 `unknown`。未支持镜像、权限不足、没有观察到支持的 I/O 会留下覆盖事件，读回为 `telemetry_degraded` 或 `missing_execution_identity`。

范围包含登记目录直接包含的一个现有普通文件及其成功的只读或写入意向（`O_WRONLY`/`O_RDWR`/`O_CREAT`/`O_TRUNC`/`O_APPEND`）`openat`。写入意向标志捕获已在 ARM64 Linux 6.8 + Node 26.8.1 上通过实机测试 `TestWriteIntentOpenLive` 验证（`read=0x80000`、`trunc=0x80241`、`append=0x80441`，未标注写入保持未归属）。不采文件内容；目录外硬链接、其他进程、失败打开和仅经 io_uring 的操作不进入该条文件归属链。原生探针的编译、镜像摘要和独立协议见[英文说明](README.md)。

## 本地证据与可移交结果

接收端保存原始封存批次。查询重新校验本地批准的操作、内核行及派发登记。完整离线 ZIP 保留两条已绑定边；选择性导出删掉一条登记，只降级依赖它的结论，另一条绑定仍可读。Forensics Bundle 可移交事件；在没有原机本地批准的新库中，两条调用归属均读为 `unknown`。

[六组原始探针实验](testdata/arm64.jsonl)使用预测封存后才释放的回调 FD 独立评分。每个镜像正常轮同文件请求 32/32 正确；故意交换两个 token 后各发现 2 个错配。[三个镜像的产品实跑记录](../../uvexec/testdata/product-arm64.jsonl)另保留封存批次、回调见证和 ZIP、Bundle 摘要；[验收脚本](../../../scripts/accept_uv_worker.py)会实际解开离线页核对结果。

在仓库根目录运行 `go test -count=1 ./internal/sensor/uvhandoff/... ./internal/uvexec` 可复算离线证据。真机验收使用受权观察权限、普通用户 Node 和有界工作区，不需要外部模型或签名凭据。
