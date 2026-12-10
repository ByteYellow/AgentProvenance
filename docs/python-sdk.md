# Python integration

English | [中文](zh-CN/python-sdk.md)

The Python helpers call `agentprov`, read execution evidence and submit evaluator signals. Rules are ordinary Python functions, suitable for test, benchmark and RL pipelines.

## Install

Use Python 3.9+ and a working `agentprov` binary. From the repository root:

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -e .
export AGENTPROV_BIN=/absolute/path/to/agentprov
```

Set `AGENTPROV_BIN` to the CLI path. See [Quickstart](../README.md#quickstart) for prebuilt packages. The `agentprov` and `agentprov_eval` packages export the same API. JSON field names, statuses and generated errors use English. Saved evidence retains its original language.

## Record, evaluate and import

This script records a file write, counts file changes with a custom rule, then imports the result. Its temporary directory is cleaned up on exit.

```python
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from agentprov import Client, Registry, Signal, evaluate_context

registry = Registry(name="example-quality")

@registry.rule("changed_files")
def changed_files(ctx):
    return Signal.quality_signal(
        "changed_files", float(len(ctx.file_changes())), "File changes observed"
    )

with TemporaryDirectory(prefix="agentprov-python-") as directory:
    root = Path(directory)
    work = root / "work"
    work.mkdir()
    client = Client(binary=os.environ["AGENTPROV_BIN"], data_dir=root / "data")
    manifest = client.record(
        [sys.executable, "-c", "from pathlib import Path; Path('result.txt').write_text('ok')"],
        run_id="run-python-example", workdir=work,
    )
    context = client.eval_context(manifest["run_id"])
    report = evaluate_context(context, registry=registry, engine=registry.name)
    imported = client.import_signal_reports([report], engine=registry.name)
    print(manifest["run_id"], report["signal_count"], imported["signal_count"])
    print(client.signals(manifest["run_id"])["schema_version"])
```

`Client.record` executes the command. `evaluate_context` runs the rules in the Python process; `import_signal_reports` persists their results.

## Batch processing

`run_batch_pipeline` records a batch, reads contexts, evaluates rules, imports signals and exports a forensic bundle. Concurrent jobs use separate working directories:

```python
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from agentprov import Client, Registry, Signal

registry = Registry(name="batch-quality")

@registry.rule("changed_files")
def changed_files(ctx):
    return Signal.quality_signal(
        "changed_files", float(len(ctx.file_changes())), "File changes observed"
    )

with TemporaryDirectory(prefix="agentprov-batch-") as directory:
    root = Path(directory)
    client = Client(binary=os.environ["AGENTPROV_BIN"], data_dir=root / "data")
    jobs = []
    for index in range(2):
        work = root / str(index)
        work.mkdir()
        jobs.append({
            "run_id": f"run-python-batch-{index}", "job_id": f"job-{index}",
            "workdir": str(work),
            "command": [sys.executable, "-c", "from pathlib import Path; Path('result.txt').write_text('ok')"],
        })
    result = client.run_batch_pipeline(jobs, registry, concurrency=2)
    print(result.batch_id, len(result.run_ids), result.signal_count)
```

Signal import and forensic export are enabled by default. Set `import_signals=False` and `include_forensics=False` to skip them. `BatchPipelineResult` contains `record_manifest`, `contexts`, `reports`, `import_report`, `forensics` and `summary`, with `batch_id`, `run_ids`, `signal_count` and `to_dict()` helpers.

## Client configuration

| Parameter | Purpose |
|---|---|
| `binary` | CLI path; defaults to `agentprov` on PATH |
| `data_dir` | Local data directory |
| `daemon_url` | Daemon address; selected methods use HTTP, while others still call the CLI |
| `env` | Environment overrides for CLI subprocesses; also overrides the HTTP daemon token |
| `timeout` | Timeout for ordinary CLI and HTTP calls, default 600 seconds; `None` disables it |

With `daemon_url`, `record`, `eval_context`, `signals` and `audit_associations` call HTTP directly. Other methods still require the CLI. HTTP reads `AGENTPROV_DAEMON_TOKEN` from `env` or the process environment and sends it as a Bearer Token. Redirects are rejected so credentials remain at the configured daemon address.

HTTP methods require an explicit token even when `data_dir` is set. Read the
daemon's generated token locally, then query saved audit decisions page by page:

```python
from pathlib import Path
from agentprov import Client

data_dir = Path.home() / ".agentprov"  # Use the daemon's actual data directory.
client = Client(
    data_dir=data_dir,
    daemon_url="http://127.0.0.1:8574",
    env={"AGENTPROV_DAEMON_TOKEN": (data_dir / "auth-token").read_text().strip()},
)
cursor = ""
while True:
    page = client.audit_associations("run-example", limit=100, cursor=cursor)
    for item in page["items"]:
        print(item["event_id"], item["decision"], item["operation"]["status"])
    if not page["has_more"]:
        break
    cursor = page["next_cursor"]
```

For an operator-managed token, supply that value instead, or set
`AGENTPROV_DAEMON_TOKEN` in the process environment. Keep tokens out of source
control and captured workspaces.

HTTP `record` uses the daemon's execution policy: a 60-second default limit,
workspace confinement, a minimal child environment and an explicit shell opt-in.
The SDK's `env` configures the client, not the remotely executed child. Local CLI
recording retains the caller's environment. See the
[upgrade guide](upgrading-v0.10.1.md#choose-the-execution-path) for migration options.

Use `event_id` to inspect one decision. Without `daemon_url`, the same method
calls the CLI. See [audit evidence](telemetry-schema.md#read-only-runtime-association)
for the distinction between decision, candidate association and observed outcome.

`iter_eval_contexts` streams from a subprocess and does not use `timeout`; consumers manage cancellation or deadlines.

## Client methods

| Method | Purpose |
|---|---|
| `run_cli(args, input_text=None)` | Return a `CommandResult`; use `json()` to parse output |
| `record(command, ...)` | Record a command with run, workdir, name and sampling options |
| `batch_record(jobs, continue_on_error=False)` | Record sequentially; optionally retain failed-job entries |
| `record_batch(jobs, concurrency=1)` | Record through the CLI batch workflow and return a manifest |
| `evidence_manifest(run_id, materialize=False)` | Query the evidence manifest, optionally materializing graph objects |
| `batch_summary(...)` | Query a batch, run, job or shard summary |
| `eval_context(run_id)` | Read one evaluator context |
| `batch_eval_contexts(...)` | Read contexts into a list |
| `iter_eval_contexts(...)` | Stream contexts line by line |
| `signals(run_id, dimension=None)` | Read unified signals, optionally filtered by dimension |
| `audit_associations(run_id, event_id="", limit=100, cursor="")` | Read saved audit decisions, candidates and observed outcomes |
| `score_trajectory(command, registry, ...)` | Record and evaluate one run; return a `TrajectoryScore` |
| `import_signals(run_id, signals, validate=True)` | Import signals with optional local validation |
| `import_signal_reports(reports, engine="python-sdk")` | Import evaluator reports in a batch |
| `evaluate_batch(registry, ..., import_signals=False)` | Evaluate recorded runs, optionally importing results |
| `batch_forensics(...)` | Export a batch bundle, optionally including run bundles and contexts |
| `run_batch_pipeline(jobs, registry, ...)` | Run the full batch workflow |

Batch selectors generally include `batch_id`, `run_id`, `job_id`, `shard_id`, `latest` and `limit`; context readers also accept `run_ids`. See the [Client source](../python/agentprov_eval/__init__.py) for complete signatures.

## Evaluator rules

Create a `Registry(name=...)`, then use `@registry.rule(...)` or `registry.register(fn, ...)`. Rules accept `name`, `description` and `tags` metadata. `registry.rules()` lists rules; `registry.evaluate(ctx)` runs them.

Each function receives an `EvalContext` and returns a `Signal`, dictionary, sequence of signals or `None`:

| Context method | Contents |
|---|---|
| `trajectories()` | Trajectory manifests |
| `runtime_events(event_type=None)` | Runtime events |
| `risks(severity=None)` | Risk signals |
| `responses(action=None)` | Response actions |
| `file_changes(change_type=None)` | File changes |
| `has_event_type(event_type)` | Whether an event type is present |

`ctx.run_id` is the run identifier; `ctx.raw` retains the full input.

| Signal constructor | Kind |
|---|---|
| `Signal.reward_feature(name, score, reason, ...)` | `reward_feature` |
| `Signal.penalty(name, score, reason, ...)` | `penalty` |
| `Signal.dataset_label(name, label, score, reason, ...)` | `dataset_label` |
| `Signal.quality_signal(name, score, reason, ...)` | `quality_signal` |

Shared fields include `run_id`, `attempt_id`, `tool_call_id` and `evidence`. Use `to_dict()` for serialization and `validate()` for name, kind and score checks; dictionaries use `validate_signal_dict()`. Corresponding `KIND_*` constants are exported.

`TrajectoryScore` stores `run_id`, `record_manifest`, `context` and `report`, and exposes `signals`. `reward()` sums reward-feature and penalty scores by default. Use `include_kinds` to select kinds and `weights` for per-name weights; unlisted names have zero weight when a weights dictionary is supplied. Reward policy belongs to the caller.

## Standalone evaluators and helpers

- `evaluate()` returns signal dictionaries; `evaluate_context()` returns one report.
- `evaluate_batch()` accepts context objects, dictionaries or JSONL lines and returns reports.

## In-process T2 worker handoff (`v1.1`)

When a Python agent executes multiple concurrent tool calls inside a shared process via `ThreadPoolExecutor` or `asyncio.to_thread()`, process-level identity alone cannot distinguish which tool call triggered a thread's file or network syscall. `agentprov.t2_handoff` records `agentprov.runtime_t2_handoff/v1` thread-bracket receipts (`tid`, `monotonic_ns` start/end window, `tool_call_id`, and optional `attempt_id`) to a JSONL sink (`AGENTPROV_T2_HANDOFF_PATH`, opened with `O_NOFOLLOW | O_CLOEXEC`, mode `0600`, fail-open on sink I/O errors so agent code never crashes).

### Zero-edit preload (`agentprov.preload`)

Add the bundled `sitecustomize.py` directory to `PYTHONPATH` so `ThreadPoolExecutor` and `asyncio.to_thread()` / `loop.run_in_executor()` are wrapped automatically without modifying application code (`ProcessPoolExecutor` is skipped to avoid pickle failures, and nested `to_thread` / `run_in_executor` calls are guarded against double-wrapping):

```sh
PRELOAD_DIR="$(python3 -m agentprov.preload --print-path)"
PYTHONPATH="${PRELOAD_DIR}${PYTHONPATH:+:${PYTHONPATH}}" \
AGENTPROV_T2_HANDOFF_PATH="/tmp/t2-handoff.jsonl" \
python3 your_agent.py
```

`sitecustomize.py` chains to any downstream `sitecustomize.py` on `sys.path`.

### Explicit helper API

Use `agentprov.t2_handoff` directly when you want explicit tool-call scoping or inline effect brackets:

```python
from agentprov import t2_handoff

t2_handoff.install()  # idempotent hook for ThreadPoolExecutor & asyncio.to_thread
with t2_handoff.tool_call_scope(run_id="run-1", tool_call_id="tc-1"):
    ...
```

### Importing receipts and trust boundary

Import the JSONL receipts into the run store with `agentprov telemetry import-runtime-handoff`:

```sh
# Locally produced, operator-trusted receipts (writes SHA-256 pin into local_runtime_t2_pins -> bound / executor_attested)
agentprov telemetry import-runtime-handoff --run run-1 --in /tmp/t2-handoff.jsonl --local-pin

# Unpinned external import (caps at inferred / harness_reported with missing_dispatch_receipt)
agentprov telemetry import-runtime-handoff --run run-1 --in /tmp/t2-handoff.jsonl
```

Tampered or stripped receipts fail closed to `unknown` across query, provenance lens, and selective replay exports. See [examples/v1.1-attribution](../examples/v1.1-attribution/README.md) for runnable Python, Go, and Node examples.
- `reports_jsonl()` returns a JSONL string; `emit_jsonl()` writes to a stream, defaulting to stdout.
- Global `rule()` and `register()` use `default_registry`; separate registries keep independent evaluators isolated.
- `main(registry)` reads one context from stdin and writes signal JSON to stdout for CLI evaluator integration.
- Top-level `record`, `batch_record`, `record_batch`, `batch_eval_contexts`, `batch_forensics` and `run_batch_pipeline` helpers accept `binary`, `data_dir` and related options.

See [python_signal_eval.py](../examples/evaluators/python_signal_eval.py) for a complete evaluator and [LLM Judge](../demo/llm-judge/README.md) for model integration.

## Errors

Invalid parameters or signal formats raise `ValueError`. Nonzero CLI exits, ordinary call timeouts and HTTP errors raise `RuntimeError` with command or server details. Use `batch_record(..., continue_on_error=True)` to retain successful jobs when another job fails.
