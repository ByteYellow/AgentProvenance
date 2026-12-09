# Lightweight harness attribution

[中文](zh-CN/harness-attribution.md) | [Native transcript compatibility](agent-context.md#native-format-compatibility)

**Pydantic AI 1.39.0:** two concurrent calls ran the same tool on Linux ARM64. A separate Unix socket receiver observed two peers. With executor handoffs, the offline CLI returned the correct call for both peers (`bound`). Removing just the handoffs left **two candidates and no owner** for each peer (`ambiguous`).

## Support matrix

| Source and entry point | Application evidence | Independent observation / handoff | A5 acceptance |
| --- | --- | --- | --- |
| Pydantic AI, registered tool → normalized hooks | Native call IDs and returns; timed tool callbacks | Receiver's Linux peer credentials and process generation; optional executor dispatch | Live framework and OS, offline CLI: 2/2 bound with dispatch; 2/2 ambiguous without |
| Kimi, supported `tool.call` / `tool.result` JSONL | ID, name, operands, result or error; legacy `context.append_loop_event` wrapper supported | Application declarations only | Both direct bridge and stored-context projection tested with format fixtures |
| Grok, signed historical bundles | Stored calls and events in the two [Grok captures](../demo/grok-codebase-exfil/README.md) | As recorded in each bundle | Both imported with their respective repository public keys; both graphs verified with zero errors and warnings. No new Grok session |
| Claude Code, Codex, DeepSeek | Existing [native format coverage](agent-context.md#native-format-compatibility) | Depends on the execution mechanism and recorded evidence | Existing coverage; not rerun for A5 |

### Kimi tools

For the supported JSONL dialect, durable context keeps the native tool name and call ID. Only the derived tool view is normalized. [Upstream built-in definitions](https://github.com/MoonshotAI/kimi-cli/blob/main/docs/en/customization/agents.md) describe the operands.

| Native tool | Projection | Required evidence |
| --- | --- | --- |
| `Shell` | `Bash` | Nonempty string `args.command`; `run_in_background` absent or false |
| `ReadFile`, `ReadMediaFile` | `Read` | Nonempty string `args.path` |
| `WriteFile` | `Write` | Same path requirement; append/overwrite preserved in source |
| `StrReplaceFile` | `Edit` | Same path requirement; native edit operands preserved in source |
| `Bash/Read/Write/Edit` | Existing names | Existing supported format |

Background submissions, missing operands, conflicting path aliases and unknown tool names retain their native names. A file declaration describes the requested path, not an independently observed open/write. This mapping targets the existing per-agent or single-file wire dialect, not streamed argument fragments or arbitrary Kimi CLI transcripts.

## Integration contract

1. **Harness:** emit `PreToolUse` on entry and `PostToolUse` or `PostToolUseFailure` on return. Supply `tool_name`, `tool_use_id`, an RFC3339 timestamp and necessary `tool_input` operands. Send the JSONL to `hooks bridge --run RUN` (default normalized passthrough). Supply one run's complete stream per import. If native IDs are only session-local, namespace them by run/session/actor before bridging; use the same ID in dispatch. Never pair by row order.
2. **Executor:** if it owns the launch, record the call ID and actual child generation at dispatch. The probe uses the OS-returned PID plus boot ID and procfs start ticks, read before releasing the child. Register this exact-key interval via `telemetry bind --source control_exec --process KEY`. A callback alone supplies only a call window and shared scope (`harness_tool_call_scope`).
3. **Witness:** collect independently at the effect. The receiver gets PID from `SO_PEERCRED` on the accepted socket and reads that live peer's generation and cgroup. The child sends no call ID or identity payload. Ingest using the witness's actual source, scope, key and timestamp; leave `--tool-call` unset. The executor and receiver share a Linux boot, PID namespace, cgroup v2 view and clock. A remote/container executor needs a verifiable identity across that boundary.
4. **Offline:** use a fresh store per view. Register the same two overlapping call scopes in both; add dispatch bindings only in the full view. Run `telemetry correlations --run RUN --json`. Check the actual owner or the complete candidate binding IDs, resolving candidates through `telemetry bindings`. A tool's own reported success is not the witness.

## Reproduce

### Signed offline reader

Two selective `derived` exports use the same ARM64 capture. Each temporary store also gets a local exporter-process observation as an exclusion control. The selection inventory retains exactly the two calls and two socket events and excludes the control by ID. A recipient policy pins the disposable test exporter's public key before export; the CLI verifies both the ZIP and its extracted directory. The private key is discarded. The signature covers the derived package; the browser banner and the external verifier report are separate.

In offline Chrome, open each extracted `index.html`, then **Graph → Raw → network_connect**. **Summary** shows the PID, process key and, for a bound event, the owner call ID. **Events → expand event** shows the attribution grade. Both dispatch rows show Bound with the correct owners. Both no-dispatch rows show Ambiguous, two binding IDs, `candidate_count: 2` and no owner. **Reader gap:** the event inspector does not resolve those candidate bindings to call IDs. The [four rendered results](../internal/hooksbridge/testdata/a5/file-reader-summary.json) separate page fields from the CLI binding-to-call map. Both pages used `file:` with zero HTTP(S) attempts.

**Two sources of truth:** the independent receiver's `SO_PEERCRED` and live procfs observations identify the socket peer. Call labels come from the controlled executor's dispatch records taken before releasing each child. The final component, `115269546`, is Linux procfs stat field 22 in **clock ticks**. The UI shows it in the opaque `process_id`, not as nanoseconds.

To check an existing candidate without rebuilding, use Python 3, Node.js with a resolvable Playwright module, installed Chrome and a new output directory:

```sh
p=internal/hooksbridge/testdata/a5
python3 -B "$p/export_reader.py" "$B1_BIN" output/a5-b1-reader
node "$p/check_reader.cjs" output/a5-b1-reader
```

The directory retains the signed ZIPs, public trust policy, verifier reports, four screenshots and `page-summary.json` with the browser version and manifest-bound executable digest. The archived check used SHA-256 `0823253cb810fa1aad9a7b0c14b32eb25cbc0b258ca6ddee8566d6fa97451d96`.

### Original capture

From the repository root, with Go dependencies cached and Python 3 installed:

```sh
p=internal/hooksbridge/testdata/a5
go build -o output/a5-agentprov ./cmd/agentprov
go test -count=1 ./internal/hooksbridge -run 'Test(Kimi|AdaptKimi)'
python3 "$p/replay.py" output/a5-agentprov > output/a5-readback.jsonl
diff -u "$p/readback.jsonl" output/a5-readback.jsonl
```

The [raw ARM64 capture](../internal/hooksbridge/testdata/a5/arm64.json) has SHA-256 `1ea68f3f9e1235817cde18db28d0cdb5183d26b12300987f1be46cad7e856cc5`. PID 4148632 maps to the call ending in `c264`; 4148633 maps to `728a`. Both share start tick 115269546. See the [four CLI readbacks](../internal/hooksbridge/testdata/a5/readback.jsonl).

For a fresh capture, put [capture.py](../internal/hooksbridge/testdata/a5/capture.py) in a private disposable directory on Linux with cgroup v2, procfs, Unix sockets and Python 3.11+. On the tested ARM64 guest (6.8.0-149-generic, Python 3.12.3):

```sh
python3 -m venv venv
env -i HOME="$PWD" PATH=/usr/bin:/bin PIP_CONFIG_FILE=/dev/null venv/bin/pip install pydantic-ai-slim==1.39.0
env -i HOME="$PWD" PATH=/usr/bin:/bin venv/bin/python capture.py > capture.json
```

Pass the new file as the second argument to `replay.py`; expect new native IDs and the same two grades. Installing the test-only dependency needs a package index or cached wheels. [FunctionModel](https://ai.pydantic.dev/testing/) fixes the model response; the framework dispatch, child processes and socket accepts run for real. Replay needs neither Pydantic AI nor Linux. No hosted inference, elevated privileges, sensor deployment or credentials are required.
