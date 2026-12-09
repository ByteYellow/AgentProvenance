# v1.1 执行归因示例

[English](README.md)

本目录提供 v1.1 执行归因能力的可运行参考示例：

1. **Python 进程内 T2（`ThreadPoolExecutor` 与 `asyncio`）**：[`python_t2_example.py`](python_t2_example.py)
   - 展示 `agentprov.t2_handoff` 并发访问同一文件时的精确消歧、通过 `PYTHONPATH=python/agentprov/preload:python` 实现零源码改动加载，以及 `agentprov telemetry import-runtime-handoff`（含/不含 `--local-pin`）。
2. **Go 锁 OS 线程 T2（`internal/runtimehandoff`）**：[`go_t2_example.go`](go_t2_example.go)
   - 展示 `runtimehandoff.ExecuteBound` 输出 `agentprov.runtime_t2_handoff/v1` 回执，以及未锁线程 `runtimehandoff.ExecuteUnbound` 失败封闭（不猜测归属）。
3. **Node.js `libuv` 工作线程零改码预加载与写入意向打开（`A6`）**：[`node_preload_example.cjs`](node_preload_example.cjs)
   - 展示通过 `agentprov telemetry node-worker --preload` 无需修改业务 handler 即可包裹 `fs.open` / `fs.promises.open` 并识别写入意向打开（`openat_write`）。
4. **外部 MCP（`mcp-call`）、DSSE 提供方声明与 `get_attribution` AI 工具**：[`mcp_and_provider_commands.sh`](mcp_and_provider_commands.sh)
   - 展示外部 MCP 调用（`stdio` / `sse` / `streamable-http`）、`record-provider-statement` 以及通过 `agentprov ai call get_attribution` 查询归因等级与 8 类诊断码的完整命令。

## 快速运行（Python 与 Go T2 示例）

```bash
# 1. 运行 Python T2 示例（生成回执不需要 eBPF 权限）
PYTHONPATH=python python3 examples/v1.1-attribution/python_t2_example.py /tmp/py-t2.jsonl

# 通过 preload/sitecustomize 零源码改动自动安装钩子
PYTHONPATH=python/agentprov/preload:python \
  AGENTPROV_T2_HANDOFF_PATH=/tmp/py-t2-preload.jsonl \
  python3 examples/v1.1-attribution/python_t2_example.py --preload-mode

# 导入回执到本地证据库（仅对本机可信回执附加 --local-pin）
agentprov telemetry import-runtime-handoff --run run-demo --file /tmp/py-t2.jsonl --local-pin --json

# 2. 运行 Go T2 锁 OS 线程示例
go run examples/v1.1-attribution/go_t2_example.go /tmp/go-t2.jsonl
agentprov telemetry import-runtime-handoff --run run-demo --file /tmp/go-t2.jsonl --local-pin --json

# 3. 检查 v1.1 归因等级、执行机制与 8 类诊断码
agentprov doctor --attribution --run run-demo --json
agentprov ai call get_attribution --input '{"run":"run-demo","limit":50}'
```

## 信任边界说明

- `import-runtime-handoff` 默认 `--local-pin=false`：未锚定的外部导入最高为 `inferred` / `harness_reported`（带 `missing_dispatch_receipt`）。
- 仅对本机受控生成的回执传入 `--local-pin`，记录 `local_runtime_t2_pins` SHA-256 准入摘要后才可断言 `bound` / `executor_attested`。
- 提供方签名的 DSSE 声明（`record-provider-statement`）在没有独立宿主机内核事件佐证前最高为 `inferred` / `provider_attested`。
