# Execution attribution

[中文](zh-CN/execution-attribution.md)

When two tools run at the same time, a Run can contain a confirmed OS event whose tool owner is unknown. Start from the process or effect you can inspect, and read the evidence for each hop back to the call. AgentProvenance keeps the Run, call and individual execution attempt separate.

## Execution paths

The research labels T1–T6 describe recurring paths, not a list of certified Harnesses. A tool can cross more than one boundary:

- **T1: Subprocess.** The executor owns a child; native evidence records its host, boot, PID and birth. A controlled launch can bind that lifetime to a particular attempt. The child ID, not the hook's PID, matters.
- **T2: In-process tool.** Callbacks mark logical call boundaries. Concurrent work in a shared thread pool needs an observed handoff to the worker, or the overlap can remain ambiguous. Python (`agentprov.t2_handoff` / `python/agentprov/preload/sitecustomize.py`) and Go (`internal/runtimehandoff` with `runtime.LockOSThread`) emit `agentprov.runtime_t2_handoff/v1` receipts imported via `agentprov telemetry import-runtime-handoff` (`--local-pin` for locally trusted pins; unpinned imports cap at `inferred`). Qualified Linux ARM64 Node builds also support zero-edit `--preload` and write-intent `openat_write` tracking via `agentprov telemetry node-worker --preload`.
- **T3: Resident executor.** An existing worker, kernel or browser handles multiple requests. The request receipt identifies what it accepted; a separate handoff can identify the process or operation that performed a particular effect.
- **T4: External MCP.** Join a call to its request using transport identity, logical session, connection generation, request direction and JSON-RPC ID. A JSON-RPC reply supplies a protocol result; OS effects need their own witness.
- **T5: Controlled remote execution.** Bind a source call and dispatch to a target generation and attempt. The receiving store verifies the delivery against its configured anchor. Local transport, target execution, capture and delivery have separate evidence.
- **T6: Provider-hosted execution.** A verified provider signature records what the provider attested. The provider attribution stays at most `inferred`; local network evidence is separate.

For example, an MCP connection can dispatch a shell that forks a subprocess in a remote sandbox. Read the MCP, dispatch and process hops separately. [Harness support](harness-attribution.md) describes the signals and trial coverage for named integrations. [Execution handoff](execution-handoff.md) covers receiver setup and the launch receipt.

## Inspect a decision

```sh
agentprov doctor --attribution --run "$RUN" --json
agentprov telemetry correlations --run "$RUN" --event "$EVENT" --json
agentprov ai call get_attribution --input '{"run":"'"$RUN"'","limit":50}'
```

In the workbench, use execution attribution in the event details. The cross-environment view separates the dispatch, launch and provider statement when available. `attribution.hops` in the [telemetry schema](telemetry-schema.md#execution-attribution) lists the rule, origin, verification and supporting references. A chain inherits its weakest hop. Start with the candidate IDs and diagnostic reasons if there is no unique owner. For a selective replay, read the grade in that copy; it is recomputed using the selected support.

Kernel capture counters describe what was lost or retained. Attribution describes the evidence for assigning the retained events. Use both when investigating a gap. For the study design and reproducible controls, see [the benchmark materials](benchmarks/v1.1-attribution/README.md).
