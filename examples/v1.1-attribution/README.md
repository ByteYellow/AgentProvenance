# v1.1 Attribution Examples

[中文](README.zh-CN.md)

Runnable references for the v1.1 execution attribution capabilities:

1. **Python in-process T2 (`ThreadPoolExecutor` & `asyncio`)**: [`python_t2_example.py`](python_t2_example.py)
   - Demonstrates `agentprov.t2_handoff` concurrent disambiguation on the same file, zero-edit preload via `PYTHONPATH=python/agentprov/preload:python`, and `agentprov telemetry import-runtime-handoff` with and without `--local-pin`.
2. **Go locked-OS-thread T2 (`internal/runtimehandoff`)**: [`go_t2_example.go`](go_t2_example.go)
   - Demonstrates `runtimehandoff.ExecuteBound` emitting `agentprov.runtime_t2_handoff/v1` receipts vs. fail-closed `runtimehandoff.ExecuteUnbound`.
3. **Node.js `libuv` worker zero-edit preload + write-intent open (`A6`)**: [`node_preload_example.cjs`](node_preload_example.cjs)
   - Demonstrates zero-source-edit `fs.promises.open(..., 'w')` / `fs.open` bracketing via `agentprov telemetry node-worker --preload`.
4. **External MCP (`mcp-call`), DSSE provider statements, and `get_attribution` AI tool**: [`mcp_and_provider_commands.sh`](mcp_and_provider_commands.sh)
   - Demonstrates end-to-end CLI commands for external MCP calls (`stdio` / `sse` / `streamable-http`), `record-provider-statement`, and inspecting attribution grades/diagnostics via `agentprov ai call get_attribution`.

## Quick Run (Python & Go T2 examples)

```bash
# 1. Python T2 example (no eBPF privileges required to emit receipts)
PYTHONPATH=python python3 examples/v1.1-attribution/python_t2_example.py /tmp/py-t2.jsonl

# Zero-edit Python preload via sitecustomize
PYTHONPATH=python/agentprov/preload:python \
  AGENTPROV_T2_HANDOFF_PATH=/tmp/py-t2-preload.jsonl \
  python3 examples/v1.1-attribution/python_t2_example.py --preload-mode

# Import receipts into a local store (add --local-pin ONLY for trusted local receipts)
agentprov telemetry import-runtime-handoff --run run-demo --file /tmp/py-t2.jsonl --local-pin --json

# 2. Go T2 locked-OS-thread example
go run examples/v1.1-attribution/go_t2_example.go /tmp/go-t2.jsonl
agentprov telemetry import-runtime-handoff --run run-demo --file /tmp/go-t2.jsonl --local-pin --json

# 3. Inspect v1.1 attribution grades, mechanisms, and 8 diagnostic codes
agentprov doctor --attribution --run run-demo --json
agentprov ai call get_attribution --input '{"run":"run-demo","limit":50}'
```

## Trust Boundary Reminder

- `import-runtime-handoff` defaults to `--local-pin=false`: unpinned external imports are capped at `inferred` / `harness_reported` (`missing_dispatch_receipt`).
- Pass `--local-pin` only for locally observed, operator-trusted handoff receipts to record `local_runtime_t2_pins` SHA-256 admission pins (`bound` / `executor_attested`).
- Provider-attested DSSE statements (`record-provider-statement`) always cap at `inferred` / `provider_attested` until paired with independent OS telemetry.
