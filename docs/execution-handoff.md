# Execution handoff protocol

[中文](zh-CN/execution-handoff.md)

This protocol connects an originating Agent Tool Call to independent commands
executed by another trusted producer. It preserves each executor's local Run and
uses explicit references for navigation and evidence delivery.

## Follow one command across the boundary

Suppose an Agent on a Mac, or inside sandbox A, asks sandbox B to run
`python analyze.py`. The source session records the request; the target owns
the process, files and network activity. The handoff joins those two records:

```text
Source Run / session / native Tool Call
  -> authenticated dispatch / execution attempt
  -> target Run / execution scope / process and runtime events
  -> saved output / signed Bundle / receiving receipt
```

The trusted route supplies the source reference, and the executor records its
actual attempt and scope. This makes the question "which call produced this
remote file?" navigable across Runs. See [deployment choices](deployment-modes.md#where-the-agent-and-its-tools-run)
for the three supported placement patterns.

Read three states separately: **execution** reports what happened to the command,
**capture** reports the observations retained, and **delivery** reports the
evidence package and receipt. A lost response is handled by retrying the same
operation; an explicit rerun creates another attempt. This keeps transport
recovery distinct from running the command again.

The current implementation provides durable admission, a bounded command worker,
restart recovery, stop requests and an authenticated HTTP API in `internal/handoff`
and `internal/daemon`. Signed packages and durable receiving receipts are available
through the pull API and `forensics collect-execution`. Native capture checkpoints
retain probe capabilities, scope boundaries and drain results. Read-only
execution-link APIs expose both directions. The corresponding reader is available
in the [candidate preview](../previews/v1.0-reader/README.md), pending formal
Dashboard integration. The existing synchronous `POST /v1/record` API keeps its current behavior.

For a first integration, follow [executor setup](#enable-the-executor),
[native Claude routing](#route-native-claude-bash-calls), and
[signed collection](#configure-and-collect), then
[query the saved links](#query-saved-execution-links).
The protocol and recovery details below describe the same workflow.

The local record engine exposes trusted in-process lifecycle hooks. Its prepared
checkpoint follows the saved execution binding and precedes command launch. Its
started checkpoint includes the actual PID and persisted start-event reference.
Execution cancellation uses an executor-owned context; a disconnected HTTP
client must not supply that context. Completion and the associated status rows
commit together, and evidence-write failures return an error. A failed checkpoint
after launch terminates and reaps the recorded process rather than continuing
without its execution evidence.

## Enable the executor

The API is disabled by default. Configure one trusted caller and one target in
an operator-owned JSON file; no credentials are stored in this file:

```json
{
  "target": {"producer_id": "lab", "instance_id": "vm-one", "generation": "deployment-one"},
  "caller": {"principal_id": "tool-router", "producer_id": "developer-mac", "namespace": "local-user"},
  "concurrency": 2
}
```

```sh
agentprov --data-dir ./executor-data daemon serve --execution-config ./execution.json
```

Use an isolated data directory for acceptance. Keep the daemon on loopback and
forward its port through the existing SSH connection. The caller uses the daemon
bearer credential and is trusted to assign native Tool Call references within
its configured namespace. `--insecure-open` is incompatible with this feature.
Shell, workdir and environment restrictions follow the existing record policy.

| Endpoint | Operation |
| --- | --- |
| `POST /v1/executions` | Admit a command; 202 for a new attempt, 200 for an idempotent replay |
| `GET /v1/executions/{id}` | Read attempt, checkpoint, local scope, output references and stop-request state |
| `GET /v1/executions?run=...&harness=...&session=...&tool_call=...` | Page through attempts for one source call |
| `POST /v1/executions/{id}/stop` | Persist `{"operation_id":"unique-stop-operation"}`; 202 acknowledges the request |
| `POST /v1/executions/{id}/deliveries` | Prepare `{"operation_id":"stable-delivery-operation"}`; 201 for a new package, 200 for replay |
| `GET /v1/execution-deliveries/{id}` | Read the signed manifest and any saved receipt |
| `GET /v1/execution-deliveries/{id}/bundle` | Download the exact signed bytes; authenticated, no-store, attachment-only |
| `POST /v1/execution-deliveries/{id}/receipt` | Submit the receiver's DSSE envelope; 200 after durable acknowledgment |

See the [OpenAPI contract](execution-handoff-api.yaml) for schemas and errors.
Execution JSON writes are limited to 1 MiB; receipt envelopes have a 64 KiB limit.
Unknown request fields and trailing JSON are rejected.
The daemon's existing bearer, Origin and Fetch Metadata checks remain in effect.

The worker holds an exclusive store lock, runs at most the configured number of
commands (default two), and keeps pending jobs in SQLite. On restart it recovers
saved execution-end events. When a Linux command is still running, it verifies
the saved boot, cgroup filesystem and kernel cgroup ID before reopening that
scope. The recovered task occupies an execution slot and retains its original
deadline and durable stop requests. The command is not launched again.
Unresolved starts and legacy scopes without a recovery anchor become `unknown`;
their stop requests remain visible for operator reconciliation.

The checkpoint's `recovery_report` records scope observations and any stop
result. A confirmed stop produces `cancelled`; a confirmed timeout produces
`failed`. If the scope empties naturally and no execution-end record survived,
execution remains `unknown`, with no invented exit code. Lost output remains
unknown and capture remains `incomplete`. The binding closes with the empty-scope
observation in the same transaction as the checkpoint. Signed delivery retains
these observations. Recovery controls only the verified cgroup descriptor,
including after a same-name path replacement; it never falls back to an old PID.

On Linux with a writable cgroup v2 subtree, cancellation, execution timeout and
post-launch checkpoint failure stop the owned cgroup using `cgroup.kill`. This
includes descendants that create a separate process group with `setsid`. The
executor holds the cgroup directory open. New commands use newly created scopes;
restart recovery can reopen only a scope matching its saved identity.
After the root is reaped, it waits up to two seconds for `cgroup.events` to report
an empty subtree. Other concurrent execution scopes are left running.

The result's `stop_report` records the method, signal result, observation times,
`scope_empty` and any error. A still-populated scope leaves the attempt `unknown`.
If cgroup stopping fails, the root is stopped and the scope error is retained.
Without a kernel cgroup, cancellation retains the existing process-group/root
behavior: command status describes the root, `scope_empty` is null and capture
is `incomplete`. Stop reports persist with the end event and survive recovery
and signed delivery. Processes deliberately moved outside the owned cgroup
require separate operator reconciliation.

Each output stream retains at most 1 MiB before redaction and chunked storage;
larger streams report truncation and their observed byte count. `basic` omits
tool-result bodies unless explicitly enabled. Restart recovery reports lost
output as unknown. Without an attached capture controller, successful execution
leaves capture at `draining`. Delivery advances independently through signed
packages and durable receipts.

### Native capture boundaries

On Linux, add `"capture": {"mode": "native"}` to the execution configuration to
start one shared Sensor and durable native spool with the daemon. It requires
BPF permissions and a writable cgroup v2 subtree. Omit `capture` to retain an
externally managed sensor or command-only deployment, including macOS.

The daemon waits for required probes before starting its execution worker and
HTTP listener. Startup failure releases the collector lock. An unexpected sensor
or spool failure stops the daemon; normal shutdown closes active executions
before the collector. A second collector using the same store is refused.
`sensor status --json` reads the same capability snapshot and spool counters.

Optional capture settings are `ring_buffer_mib` (default 64, power of two from
1 to 256), `tls_targets` (up to 128 absolute paths), `auto_tls`, `apparmor_state`
and `seccomp_state` (each enabled by default), `no_policy` (default false),
`startup_timeout_seconds` (default 15, range 1 to 120) and
`close_timeout_seconds` (default 3, range 1 to 30). Existing `AGENTPROV_SSL_LIB`,
`AGENTPROV_GO_TLS_BIN` and `AGENTPROV_LIBC_LIB` target settings are also used.
Set `placement` to `guest_kernel` inside a VM or `host_kernel` for a node sensor.
The default `local_kernel` records the observed kernel without guessing the
deployment topology. This is operator-owned configuration, not a request field.
Collection uses the existing bounded native spool and late-binding retention.
It excludes the daemon's own cgroup; task workspaces inside the data directory
remain observable.

In-process integrations can also supply `Executor.Capture` and own the same
start/stop ordering themselves.

Before launch, the controller requires the execution's owned kernel cgroup and
ready mandatory probes. It inserts a marker into the live kernel ring and saves
the corresponding decoder boundary, capability snapshot and fixed spool prefix.
A failed preflight prevents command launch. At completion, `scope_observation`
records population through the still-owned directory descriptor; normal success
leaves deliberately backgrounded descendants running.

After the saved end event, the controller takes another boundary while still
holding the owned cgroup. It drains this collector epoch's accepted sequence
interval for that cgroup, with a three-second default budget. Unclassified rows
in the interval are included conservatively. An empty scope, settled scope
interval and no observed loss, state-sampling gaps or buffered TLS allow `sealed`;
pending records, loss, state-sampling gaps, changed collector identity or unknown population produce
`incomplete`. The cgroup is released after the completion hook returns.

`capture_report` version 2 retains `scope_prefix`, its durable `scope_progress`,
and the collector-wide `shared_prefix` separately. Unresolved rows in other
cgroups keep their original retention and processing status without blocking
this execution's scope drain. Scope counts survive batch payload cleanup;
already processed loss within the interval remains visible. Unlocalized kernel,
state-queue, TLS and pre-persistence spool losses remain collector-wide signals.
Buffered TLS is reported without flushing live connections. Probe limitations
remain in the saved capabilities. Historical version-1 reports keep their
original shared-prefix interpretation.

For native controlled execution on Linux, `root_launch` in the capture report
links the saved successful start to a kernel fork in that collector's interval
and owned cgroup. Host, boot, PID and the kernel's monotonic birth time identify
the root lifetime. The launch window records the executor's before/after
observations, not an estimated birth. `launch_attribution` in the execution-links
query adds this lifetime to the source call and target attempt. If the receiving
store lacks either of the two event references, the launch is unknown, while
the original target-Run attribution remains available. Historical deliveries,
non-native backends and executions without a matched fork omit the receipt.

Execution success and receipt acknowledgment remain separate from capture state.
If the executor restarts during draining, it preserves the command result and
saved boundary, marks capture incomplete, and does not repeat the command.

Procfs state snapshots retain a separate `sampling_trigger` when a kernel event
requested the read. This assigns sampling work to its original scope for capture
accounting, even if the task exited before procfs could read it. Actual task state
still uses independently observed procfs identity. When the task is unavailable,
an unambiguous binding at the trigger time can retain the failed observation in
that Run with method `sampling_trigger_scope:cgroup_id+time`. It carries no
observed process, Tool Call, session or cgroup membership. Unbound or ambiguous
triggers retain the existing late-binding behavior.

Durably ingested unavailable task/security observations increment `sampling_gaps`,
a subset of `ingested`. The prefix can be `settled` while capture remains
`incomplete` with `scope_state_sampling_gap`; no drain timeout is needed to report
an already completed failed read. Counts survive replay and spool cleanup.
Schema 25 adds this counter without changing old events or signed reports;
historical reports retain their original interpretation.

## Route native Claude Bash calls

`launch --remote-execution route.json -- claude ...` connects Claude Code's
native `session_id` and `tool_use_id` to the execution protocol. This opt-in
integration requires Claude Code 2.1.295 or later, enabled hooks and a local
foreground session. The normal launch path is unchanged without this option.
Before launching the task, a no-model, non-persisted initialization probe checks
that the route hook actually runs under the effective settings. Disabled hooks
or a failed probe abort launch; its local log is retained for diagnosis.

Enable signed delivery on the executor as described below. Its workdir must
remain inside the executor's workspace root. Bash routing also requires the
operator to start that executor with `--record-allow-shell`; existing workdir,
environment and execution-time limits still apply.

Keep this caller-side configuration outside the agent workspace:

```json
{
  "schema_version": "agentprovenance.claude_command_route/v1",
  "url": "http://127.0.0.1:18575",
  "token_file": "executor.token",
  "execution_config": "execution.json",
  "workdir": "/srv/agentprov/workspaces/analysis",
  "receiver_id": "investigator",
  "sign_key_file": "investigator.key",
  "public_key_file": "executor.pub",
  "timeout_seconds": 300,
  "file_diff": false
}
```

Credential and execution-configuration paths are relative to this file.
`execution.json` supplies the same caller/target identities as the executor.
The transport must be HTTPS or literal loopback HTTP through the SSH tunnel.
`shell` defaults to `/bin/bash`. `timeout_seconds` bounds the wrapper's admission,
execution wait and collection; it does not extend the executor's own timeout.
Set `file_diff: true` to retain changed-file bodies using the existing snapshot
and artifact capture. This copies the workdir before each command, so use a
dedicated task workspace. Otherwise kernel file events remain available when
native capture is enabled, without a per-command workspace snapshot.

Set `wait_capture: true` in the route to wait until the executor's native capture
is `sealed` or `incomplete` before collecting the result. Set it to `false` to
return the command result while capture may still be draining. When omitted,
the route waits only if its local `execution.json` includes a `capture` section.
For native capture on a separately configured executor, set this option
explicitly. A requested wait without an executor capture report produces a
configuration diagnostic and preserves the prepared request for recovery.

Run `agentprov doctor --remote-execution /path/to/operator/route.json --json`
before the first task. The authenticated `GET /v1/execution-readiness` check
compares caller/target identity, target generation, receiver identity, both
public-key fingerprints, worker availability and capture waiting settings.
It does not submit work or print credentials. `launch --remote-execution` runs
the same check and stops before starting the agent if a required match fails.
Both binaries must support this endpoint; update an older executor if the check
reports it unavailable.

On the runtime host, optional local checks inspect the pinned executable, selected
artifacts and device access without starting a workload:

```sh
agentprov doctor --runtime runsc --runtime-binary /opt/runsc/runsc \
  --runtime-rootfs /path/to/rootfs --json
agentprov doctor --runtime firecracker --runtime-binary /opt/firecracker/firecracker \
  --runtime-rootfs /path/to/rootfs.ext4 --runtime-kernel /path/to/vmlinux --json
```

The Firecracker check includes `/dev/kvm`, `/dev/net/tun` and the helpers used by
the guest acceptance script. Missing artifact paths are reported as unchecked.
Keep the actual boot and evidence tests as the runtime acceptance step.

```sh
agentprov --data-dir ./caller-evidence launch \
  --remote-execution /path/to/operator/route.json -- claude
```

The per-run PreToolUse hook prepares a stable request without submitting it.
It rewrites Bash to the local remote-command wrapper, leaving the original
command visible for Claude's normal permission checks. The hook does not grant
permission. Once approved, the wrapper submits, waits, verifies the signed result,
persists the receipt and returns retained stdout/stderr with the remote exit code.
The overlay uses [Claude's blocking hook failure handling](https://code.claude.com/docs/en/hooks#block-the-action-when-a-hook-fails).
Preparation failures are denied; hook-disabled and detached launch modes are
rejected. Remote routing is a trusted integration, not a replacement for the
harness's permission policy or OS isolation.

Only Bash is remote. Read, Write and Edit remain local. SessionStart explains
the target and remote workdir to the agent. Each Bash call starts an independent
shell; directory and environment changes do not persist between calls. Explicit
background Bash requests are rejected. Use the remote workdir for shared files.

Requests and admissions are saved under
`<data-dir>/execution-routes/<run-id>/`. Reinvoking the same prepared call recovers
the existing attempt; changing its command is a conflict. After authenticated
admission, a cancelled wrapper requests a durable stop, including during local
evidence persistence and collection. Reuse the prepared request to recover the
attempt if cancellation prevented the admission file from being saved.
Delivery errors leave the admission available for `forensics collect-execution`.
Execution, capture and delivery states are printed separately.

A repeated delivery operation returns its original signed package. Recovery
reads the checkpoint and outputs identified by that package's verified manifest,
even if remote capture has since advanced. When the checkpoints differ, the CLI
prints the saved delivery version and the latest remote status separately.
Retrying the prepared request resends the receipt and returns the saved output;
it does not run the command again.

The router also saves a content-addressed `execution_source_admission` object
in the caller Run. It records the qualified native call, dispatch and attempt,
explicit-retry predecessor, authenticated principal and configured signing-key
fingerprints. Repeated admission keeps the original object; a conflicting
identity or fingerprint fails explicitly. This metadata carries no command body,
credentials or local configuration paths and is included in signed Bundle export.
It records admission; later results and delivery acknowledgment retain their
own evidence. The original route files remain the inputs for transport recovery.

After receiving a signed package, the same transaction saves an
`execution_delivery_evidence` object with the original manifest, receipt and
public verification material. The caller admission pins those public keys by
fingerprint. Both native routing and `forensics collect-execution` save this
relationship; retrying a previously received package can add its missing link
without rerunning the command. Signed Bundle exports retain these objects.

Tool output is read from the locally verified evidence projection, subject to
the existing redaction and 1 MiB-per-stream retention limit. Truncation is reported.
This path requires retained tool results; use detailed capture or explicitly
select `--capture basic --capture-tool-results=true`. Configuration preflight
does not silently change a selected omission policy.

### Query saved execution links

Use `GET /v1/execution-links?run=<caller-run>&direction=outgoing` on the local
daemon, or `GET /api/execution-links` on the Dashboard. Query
`run=<execution-run>&direction=incoming` to return toward the originating call.
The response retains producer, namespace, harness, native session/call, target
instance/generation, dispatch and attempt. Optional `harness`, `session` and
`tool_call` filters apply within each scanned page. Follow `next_cursor` while
`has_more` is true, including after an empty filtered page. `limit` is 1-100.

The reader verifies object hashes, both signatures and the admission's pinned
fingerprints. It returns the latest saved package version per admission and
leaves prior immutable packages available as evidence. `manifest.state` is the
executor's snapshot; `receipt.status=persisted` is the receiver's observation.
The signed receiving receipt does not report whether the sender received its ACK.
If only the execution Bundle was imported, `basis=unanchored_delivery` and
`source_admission_not_included` identify the missing caller record. Importing
the separately signed caller Bundle resolves that reference. Hash, signature
or identity conflicts fail the query rather than producing an empty page.

The [typed API](execution-handoff-api.yaml) describes these read responses.
Reading stored links needs no running executor or access to its workspace.

### Share execution links offline

The [offline replay exporter](agent-context.md) includes a paged execution-link
index from the same frozen snapshot as the selected runs. Its static reader
accepts the same `/api/execution-links` query and native-call filters under
`file://`; it does not contact an executor. Older replays without this index
report that execution links were not included.

- Both runs selected: retain the admitted source, delivery and receiving receipt.
- Caller only: retain the admission and mark `execution_run_not_selected`;
  omit the execution's checkpoint, delivery and receipt.
- Execution only: retain its delivery with `basis=unanchored_delivery` and
  `source_run_not_selected`. The originating call is a reference, not copied content.
- Caller call excluded: omit its outgoing link and admission. A selected
  execution retains a boundary with `source_call_excluded_by_selection`.
- Part of an execution excluded: omit the embedded checkpoint and mark
  `checkpoint_excluded_by_selection`, retaining the original checkpoint reference.

Session, category and record exclusions apply before link shards are written.
Links never add another run to the export. The ZIP remains an unsigned reading
copy; original signed Bundles are separate artifacts. Existing graph, session,
search and Compare views retain their selected content.

### Verify a real agent task

[`accept_execution_native.py`](../scripts/accept_execution_native.py) exercises
the native Claude route on the caller. It uses the caller's existing provider
configuration and makes model requests, with a USD 0.25 session budget flag.
Use an isolated executor workdir containing `input.csv`:

```csv
team,amount
alpha,10
beta,20
alpha,30
```

Enable native capture and signed delivery on the executor, and set `file_diff:
true` in the caller route. Then run:

```sh
python3 scripts/accept_execution_native.py run \
  --agentprov /path/to/agentprov --claude /path/to/claude \
  --route /path/to/operator/route.json --output /path/to/new/acceptance
```

The script checks native session/tool IDs and commands, distinct cgroups, settled
capture intervals, exact-request replay, acknowledged signed delivery, native
open-for-write evidence and the retained `totals.json` body. Sampling gaps stay
visible. After stopping the executor and removing or moving its task workdir,
run `verify` with the same arguments except `--claude` to read the receiving
store independently. Keep that caller store at its original path for this check.
Browser `file://` replay is a separate acceptance step.

The caller can run on macOS or inside a Linux container. The container needs
provider access, the protected route configuration and a writable evidence
directory; it does not need BPF privileges or the executor workspace mounted.
Use an SSH loopback tunnel across hosts. A same-node container can use a
deliberately shared host network for the loopback endpoint while using a non-root
user and separate PID/mount namespaces; record this topology in the run manifest.

### Concurrent calls and a lost receipt response

[`accept_execution_native_matrix.py`](../scripts/accept_execution_native_matrix.py)
adds a two-session native acceptance case. Use an isolated executor with native
capture, signed delivery and concurrency of at least two. Prepare two different
executor workdirs with the script's `prepare` command:

```sh
python3 scripts/accept_execution_native_matrix.py prepare \
  --workdir /isolated/tasks/a --case a --fixture-url http://127.0.0.1:18581
python3 scripts/accept_execution_native_matrix.py prepare \
  --workdir /isolated/tasks/b --case b --fixture-url http://127.0.0.1:18581
```

Configure two caller routes with these workdirs, the same loopback executor URL,
`file_diff: true` and a 180-second timeout. Run the caller on the same Linux node,
or in a container sharing that node's network, so both commands can reach the
test barrier. The task directories stay on the executor, outside the caller's
mounts. With the caller's provider already configured:

```sh
python3 scripts/accept_execution_native_matrix.py run \
  --agentprov /path/to/agentprov --claude /path/to/claude \
  --route-a /operator/route-a.json --route-b /operator/route-b.json \
  --fixture-port 18581 --output /path/to/new/matrix-acceptance
```

Both native calls run `python3 analyze.py`. A two-party barrier establishes that
they actually overlap. A test-only loopback relay drops one response after the
executor persists its receipt; the script then recovers the same prepared call.
It checks unchanged signed-package/receipt identities, replays both requests,
explicitly reexecutes one call and repeats that retry request. The saved command
side effects must be one per initial call and exactly two for the reexecuted
call. Source queries must return only their own attempts.

The test starts two real model-backed sessions with a USD 0.25 budget flag each.
Retain `initial.json`, `fixture.json`, `result.json` and both caller stores.
After stopping the executor and moving its workdirs away, run `verify` with
`--agentprov`, `--route-a`, `--route-b` and `--output` to check the saved graphs,
native file/network events and signed artifact bodies. Keep the caller stores
at their original paths. This fixture checks receiver-store recovery; browser replay is
tested separately. The relay is only for fault injection and is not installed
with the daemon.

## Identity and trust

Every source reference contains `producer_id`, `namespace`, `run_id`, `harness`,
`session_id` and `tool_call_id`. A target contains `producer_id`, `instance_id`
and `generation`. The trusted host-side entry point assigns generation changes
for restore, rebuild and clone operations; copied guest boot IDs are additional
evidence, not the namespace authority.

A configured transport identity maps to one stable principal, one source
producer/namespace and an explicit set of permitted target instances. An empty
target set denies admission. The authenticated tool router owns its source
namespace and supplies the native Tool Call reference. Model-provided command
arguments do not select this identity. Operators revoke credentials at the
transport boundary; rotating a credential preserves the principal only when
its authorization remains the same. Historical signature keys are retained for
verification independently of active transport credentials.

The first deployment uses a preconfigured trust domain and an SSH tunnel to a
local executor. Transport authentication, source ownership and evidence
signatures are separate checks. A compromised trusted router or privileged
collector is outside the authenticity boundary of that producer's records.

## Dispatch and retry

`schema_version` is `agentprovenance.execution_handoff/v1`.

| Field | Meaning |
| --- | --- |
| `dispatch_id` | Logical handoff, scoped to the source producer and namespace |
| `operation_id` | Idempotency key for one admission or explicit reexecution |
| `previous_attempt_id` | Latest stopped or unknown attempt, required for reexecution |
| `valid_until` | Absolute admission/start deadline, at most 24 hours after receipt |
| `command` | Argument array, workdir, snapshot and context-retention settings |

Admission reserves the SQLite writer and commits the dispatch, attempt, request
digest and initial history together. The caller receives an executor-generated
attempt ID and local Run ID. Admission itself performs no command execution.

Repeated operations return the existing attempt. The same key with different
parameters returns `execution_conflict`. Reusing a dispatch with a different
source reference also conflicts. Explicit reexecution uses a new operation ID
and references the latest eligible attempt. Retrying that reexecution request
returns the same new attempt. An active attempt must first be stopped or
resolved; the executor never automatically queues an unknown attempt again.

Expired requests return `execution_request_expired`, including after deduplication
records have been removed. Their saved results remain queryable. An accepted
operation still queued past this deadline fails without starting. Once running,
the command uses the executor's separate timeout policy. Ledger records have
no automatic garbage collection in this implementation. A future cleanup policy
must retain all unexpired operation keys and all records required by evidence
and recovery retention; it must never silently admit an expired request anew.

## Canonical request digest

`digest_version` is `agentprovenance.execution_request_sha256/v1`. The executor:

1. Validates the version, identity fields, argument array and limits.
2. Normalizes `valid_until` to UTC, sampling to 25 ms when omitted, post-root
   observation to 250 ms when omitted, and context retention to `detailed` when
   omitted. `basic` and the optional tool-result override remain explicit.
3. Serializes the typed request in its declared field order using Go
   `encoding/json`. Optional `previous_attempt_id` and `tool_results` follow
   the field tags in `internal/handoff/contract.go`.
4. Serializes the two-element string array `[digest_version, canonical_json]`,
   computes SHA-256 over its UTF-8 bytes and returns lowercase hexadecimal.

The digest includes source, target generation, dispatch, operation, prior
attempt, deadline and command settings. Argument boundaries, whitespace and
paths retain their original meaning. Clients send ordinary JSON; the executor
computes the canonical digest. Unknown request fields must be rejected by the
transport adapter rather than silently changing the meaning of a signed request.

Identity fields are bounded to 512 UTF-8 bytes and exclude control characters.
Requests allow at most 256 arguments and 1 MiB of canonical JSON. Sampling is
1-60,000 ms and post-root observation is 1-30,000 ms. Shell, environment,
workspace and command-timeout restrictions remain executor policy, not fields
that an untrusted caller can relax.

## Independent states

| Dimension | States |
| --- | --- |
| Execution | `accepted`, `starting`, `running`, `succeeded`, `failed`, `cancelled`, `unknown` |
| Capture | `not_ready`, `collecting`, `draining`, `sealed`, `incomplete` |
| Delivery | `pending`, `transferring`, `acknowledged`, `conflict` |

The initial state is `accepted / not_ready / pending`. A compare-and-swap revision
allows exactly one worker to claim `accepted -> starting`. Starting and running
attempts survive restart as records for recovery inspection; they never return
to `accepted`. Verified recovery may resolve `unknown` to a running or terminal
state. Running and terminal observations require references to executor-produced
evidence. The worker must create and validate those references before advancing
the state. State and history updates commit together.

Capture moves through collection and draining to a sealed interval or an explicit
incomplete result. Sealing describes the recorded window and its known gaps.
Delivery acknowledgement describes a particular persisted evidence range and
digest. Neither field is changed by successful command completion. Late evidence
creates an additional package/version linked to the original digest.

Disconnecting a transport or cancelling a query leaves execution unchanged.
Stopping an attempt is a separate authenticated, idempotent operation. Its receipt
confirms storage of the request; the checkpoint records the observed command
outcome. An owned Linux cgroup includes descendants outside the root process
group; other environments use the process-group fallback described above.

## Capability and receipt contract

The native checkpoint's `capture_report` saves start/end probe capabilities,
collector boundaries, owned scope and drain observations. Its surrounding
checkpoint retains the source, target instance/generation, request digest and
output retention. Query the saved checkpoint for that execution rather than
substituting the collector's current health report. Earlier checkpoint objects
remain content-addressed evidence; unknown loss counts stay unknown.

Other producers keep their own source-qualified capability evidence. For
example, [gVisor stream records](gvisor-seccheck.md) identify the Sentry domain,
pinned protocol and available event types.

### Query saved capture observations

Use `GET /v1/capture-manifest?run=<run-id>&limit=50` with the daemon's bearer
token, or `GET /api/capture-manifest` on the local Dashboard. The
[typed response](capture-manifest-api.yaml) lists saved launch reports, native
execution checkpoints, context coverage, retention settings and gVisor stream
records and observed checkpoints, plus ordinary `record` capture boundaries.
Continue with `next_cursor` while `has_more` is true. Pages retain
all recorded revisions and source-qualified identities, including lifecycle
generations; ordering is by evidence ID rather than time.

Read `supported`, `enabled` and `ready` separately. Unknown values are `null`,
and missing producer versions are `unknown`. Loss counters carry their original
scope and basis: a node or collector count stays at that scope. Counter values
are decimal strings to retain 64-bit precision in browser clients. Capture
retention and query/export selection are separate facts.

The `observation` object separates the evidence layer (`host_kernel`,
`guest_kernel`, `sentry`, or `application`) from receiver placement. Each
snapshot preserves its own boot, collector, producer version and placement
basis. Unspecified kernel topology stays `unknown`; differing boundaries use
`mixed` in the record summary. Read the individual snapshots for those changes.
Scope references are qualified by the containing identity, including generation.
The projection carries its rule version and original evidence references.

AppArmor/seccomp state-sampling features describe collection configuration;
their `policy_subject.role` stays `unknown`. A decision's affected process and
policy belong to the original access-control evidence. Execution checkpoints
also expose `execution_state` with separate execution, capture and delivery
axes. For example, `succeeded` execution can have `incomplete` capture and
`pending` delivery. Historical checkpoints retain missing axis values.

New offline exports include the same paged query under `file://`. Whole exports
keep all saved observations. Selected exports read only the frozen selection and
report `selection_scope: selected_evidence`; excluded native checkpoint bodies
and probe targets remain excluded. Original Bundle signatures and object hashes
are unchanged. Older replays without the index report it as unavailable.

Ordinary `record` saves its producer version, OS/architecture, available Linux
kernel/boot identity, process polling interval, post-root grace period and file
snapshot setting in the original lifecycle events. These observations use
`source: record`, `identity_domain: record_scope` and
`interval_basis: recorder_observation`. The end or error boundary reports
process-table read failures and sampled-process binding/event write failures.
The number of processes missed between samples stays unknown. File snapshots
retain their own status; disabling them remains explicit. A command's exit
status is separate from these capture observations. Native Sensor capabilities
are reported by their own collector, even when both observe the same Run.
Historical lifecycle events without these fields remain unchanged. Excluding
a lifecycle event from replay also excludes its capture observation.

Native supervisors also retain capability changes between the boundary samples.
Each collector lifetime has a distinct ID. Probe or readiness changes receive
a revision and timestamp; counter-only updates retain the current revision.
Capture-side version, commit, architecture, kernel, boot ID and declared
placement travel with the observations. Start/end sampling and kernel markers
retain their separate times.

At launch/execution close, the saved revisions become individual signed-content
objects with `interval_basis: recorded_capability_changes`. `capability_history`
on the enclosing report gives the observed revision range, saved count and any
gap. Intermediate required-probe failures remain capture issues even after
recovery. Missing, conflicting or unreadable revisions make history incomplete;
supervisors stop on a history-write failure. Older reports remain boundary-only.

Passive `sensor stream` capture, including node-level K8s collection, saves each
spool batch's original collector and capability history. Late scope bindings and
restart recovery use those saved observations. They commit with the attributed
events and ingestion receipts; missing history keeps the batch pending for retry.
These records use `interval_basis: collector_receive_window` and retain the
batch and receiver identities. The window describes receipt by the collector;
buffered event timestamps remain unchanged. A crash before sealing adds
`collector_receive_window_unsealed` and retains only the last observed boundary.
It does not reconstruct the workload's capture end or assign node-level loss to
individual Runs. Signed Bundles and selected replays retain the included objects.

The local journal is under `logs/sensor-capabilities/<collector-id>/`. Each
snapshot is bounded to 1 MiB and range reading is streamed. Keep the journal
until all related Runs have saved their history; it is separate from exported
CAS objects. Bare `agentprov-sensor` writes changes to its diagnostic stream;
use `sensor stream` or daemon native capture for automatic persistence. Both
sensor commands accept `--placement`.

For gVisor, `checkpoint_observation` records reference a retained runtime event.
Each protocol message, syscall number and stage has one deterministic witness
per registered lifetime and connection. Positive loss deltas, counter resets and identity gaps
are retained separately, even when the checkpoint repeats. `observed: true`
records actual receipt; `enabled` and `ready` stay unknown without their own
evidence. Protocol message families keep the captured syscall number instead of
guessing a syscall name from the reader's architecture. Selected exports recompute
witnesses from included events, so an excluded source cannot support the copy.

### Evidence receipts

Evidence receipts bind issuer, receiver, target instance/generation,
Dispatch/Attempt, request digest, package digest and confirmed record range.
Acknowledgement follows durable receiver storage. Wrong destinations, identity
conflicts and mismatched digests fail without altering accepted evidence.
Source clocks remain available; explicit dispatch/receipt links establish
cross-host ordering.

Full exports preserve original evidence packages and signatures. Selective
reading exports include only selected contents and permitted reference metadata.
They describe their selection separately from the original package signature.

## Evidence import

`forensics.Service.ImportBundleStrict` provides the receiving-store operation
for handoff delivery. It stages a complete bundle, publishes its embedded content
under the decoded bundle's SHA-256, then commits all evidence rows in one
transaction. Repeated rows with identical content are reused. An existing ID with
different evidence returns `bundle_evidence_conflict` and rolls back the entire
projection; existing records and local content paths remain unchanged.

The importer accepts JSON or gzip, with a 256 MiB limit on decoded JSON. Oversized
input fails explicitly. It validates the expected Run, record identities, object
hashes, object sizes and embedded-content references. Integer fields retain their
64-bit values, and empty files are preserved. Archives are synchronized before
the database references them. A database failure can leave an unreferenced archive
for later reconciliation; no receipt is issued by this method.

The authenticated delivery receiver uses `ImportBundleStrictWithCommit` to save
its receipt in the same transaction as the evidence projection. The existing
replay import keeps its replacement behavior for compatibility.

## Signed delivery

`handoff.DeliveryService` prepares immutable packages from a frozen SQLite view.
It exports saved evidence without rerunning analysis. Repeated analysis preserves
the first creation time of an unchanged content-addressed object, so later
packages can reuse that object without conflicting with earlier evidence.

The DSSE/in-toto manifest uses `agentprovenance.execution_delivery/v1`. It binds:

- The fully qualified source, target instance/generation, dispatch, attempt,
  local Run and canonical request digest.
- The configured receiver, stable delivery operation, package version and
  preceding manifest digest.
- The attempt revision, saved checkpoint, execution/capture/delivery states,
  export time, exact bundle digest and byte count.

`Prepare` persists the package before adding its outbox row. Retrying the same
operation returns the same bytes, including after restart. A new operation creates
a new package version. Transfer copies are retained by default; optional sender
cleanup is described below. A failed publication or transaction can leave an
unreferenced archive for reconciliation; automatic cleanup does not age-delete
these archives or active preparation directories.

`handoff.DeliveryReceiver` takes the expected identity from a separately trusted
admission record. It pins the target public key, receiver identity and permitted
source namespace. It verifies the signed statement and bundle checkpoint before
importing. The received archive is synchronized first; evidence rows, the original
manifest and the signed `agentprovenance.execution_receipt/v1` receipt then commit
atomically. Failed imports or receipt writes return no acknowledgment. A lost
receipt can be retrieved by resending the same manifest.

The sender verifies the receiver's pinned signature and the exact manifest/range
before persisting acknowledgment. Attempt delivery is `acknowledged` only when all
prepared packages have receipts. A new package reopens this aggregate state while
preserving old receipts. Capture state remains unchanged. Versions are received
in order, and each new version names the preceding manifest; conflicting IDs or
missing predecessors return a conflict.

Each service processes one package at a time. Manifests and receipts are capped
at 64 KiB; uncompressed bundle JSON is capped at 256 MiB. The exporter applies a
cumulative body/record budget and checks final serialized size. Cancellation
stops queued work, database queries and body copies. Transport adapters must also
set read deadlines for stalled network connections. Keep signing keys separate
from transport credentials and retain verification keys for archived evidence.

### Sender-copy retention

Set `delivery.retention_hours` to a positive whole number, for example `720`
for 30 days. Omitted or `0` keeps transfer copies indefinitely. The daemon's
existing GC worker handles at most `min(--gc-limit, 1000)` packages per pass;
`--gc-interval=0` disables its automatic cleanup.

The first saved receipt starts the local retention window. A copy remains until
both that window and the original execution request's validity have elapsed.
Existing receipts without a deadline receive a full window when the worker first
observes the enabled policy. Receipt retries and later configuration changes keep
the saved deadline; setting retention to zero pauses cleanup.

Cleanup first persists retirement, then removes only the sender's `bundle.json`
and `manifest.dsse.json` transfer files and their empty package directory. It
retries interrupted removals. The API's optional `storage` object reports the
deadline, retirement and completed purge separately from the signed manifest.
Unexpected directory entries or filesystem failures leave retirement visible,
are logged as errors and remain retryable. GC outcomes are saved as
`execution_delivery_cleanup` events; already-open downloads may finish.

After retirement, preparing the same operation or downloading its body returns
HTTP 410 `execution_delivery_retired`. Metadata queries and receipt replay still
work. A new explicit delivery operation can produce the next version from retained
source evidence. Signed manifests, receipts, operation deduplication records,
source evidence and receiver archives are not removed by this policy. The ledger
is retained for the lifetime of the store; processed native-spool payload cleanup
continues to follow its existing settlement rules. This setting bounds acknowledged
transfer copies, not total evidence-store growth.

### Interrupted publication cleanup

The same GC worker also removes abandoned `.prepare-*` staging directories and
unreferenced `package-*` directories under the sender's `execution-deliveries`.
This reconciliation runs even when acknowledged-copy retention is disabled.
It streams directory entries, checks indexed database references and removes at
most `min(--gc-limit, 1000)` directories per pass. A pass has a two-minute deadline.

Publishers hold a shared cross-process lease from staging through the outbox
commit. GC takes an exclusive lease and defers a pass while any publisher is
active. A process crash releases its lease; the next pass can reclaim abandoned
files without using their age as evidence of abandonment. Registered packages,
including pending deliveries and other receiver identities, remain retained.
Database errors stop reconciliation; unexpected files or links are reported and
left for inspection. Successful removals and errors produce
`execution_publication_cleanup` events. Receiver archives and source evidence
are outside this cleanup directory.

Stop all writers before upgrading a shared store, then restart them with the
same upgraded version so every publisher participates in this lease protocol.

### Configure and collect

Generate one signing keypair on each side with `agentprov forensics keygen --priv
signing.key --pub signing.pub`. Exchange and pin the public keys through the trusted
administration channel. Keep each private key on its owner host with mode `0600`.
Add this optional block to the executor's `execution.json` before starting it:

```json
"delivery": {
  "receiver_id": "investigator",
  "sign_key_file": "executor.key",
  "receiver_public_key_file": "investigator.pub"
}
```

Key paths are relative to the configuration file. Invalid or missing keys fail
startup. Omitting `delivery` leaves its HTTP routes disabled. The caller pulls
over the existing SSH tunnel; it needs no inbound receiver port.

Save the authenticated `POST /v1/executions` response as `admission.json` when
submitting the command. Collection uses this independent source identity, the
operator's caller/target configuration and pinned executor key:

```sh
# Set AGENTPROV_DAEMON_TOKEN to the executor's transport credential.
agentprov --data-dir ./received-evidence --daemon-url http://127.0.0.1:18575 \
  forensics collect-execution ./admission.json \
  --execution-config ./execution.json --receiver investigator \
  --sign-key ./investigator.key --pub-key ./executor.pub \
  --operation collect-initial
```

The output is English-keyed JSON. `acknowledged` means the receiver has committed
the evidence and signed receipt, and the executor has saved that receipt. If the
final confirmation fails, output reports `receipt_persisted` and the command exits
with an error; retry with the same admission and operation. Each new process can
recover from the saved records. New evidence requires a new operation and package
version. `--timeout` bounds the whole collection (default three minutes); each
HTTP transfer is limited to two minutes. The client rejects redirects and bounds
metadata responses to 256 KiB.

The [HTTP delivery acceptance script](../scripts/accept_execution_delivery.py)
runs a CSV command, collects twice through the public CLI, verifies the received
graph and reads the transferred artifact. It is an HTTP fixture, separate from
native harness and Sensor acceptance.

### Seal a stopped guest store

Before reclaiming a guest, stop its executor and collector, then prepare the saved
executions for archival. Keep the data directory on a volume that survives guest
deletion. An init service can invoke this command after its daemon process exits:

```sh
agentprov --data-dir /mnt/agentprov-evidence \
  forensics seal-executions \
  --execution-config /run/agentprov/execution.json \
  --operation "$RETIREMENT_ID" > /mnt/agentprov-evidence/seal.jsonl
```

The trusted lifecycle controller supplies `RETIREMENT_ID`. Retry an interrupted
operation with the same ID; a later archival pass that includes new evidence
uses a new ID. The command selects only the configured caller namespace and
target producer, instance and generation. It enumerates the stopped ledger in
bounded pages, reuses the existing signed delivery format and leaves the original
execution and capture states intact. It refuses an active executor or daemon.

Output is JSONL with English fields and status values in both interface languages.
Each attempt reports `prepared`, `reused`, `unfinished` or `failed`, followed by a
summary with counts, `complete`, `receipts_verified`, `receipts_pending` and
`delivery_complete`. Prepared records include the bundle path and
signed manifest. Packages stay under `artifacts/execution-deliveries` in the data
directory. Preserve the referenced packages as well as the JSONL index.

Unfinished attempts are left unchanged. Missing checkpoints, damaged existing
packages, storage failures, cancellation and output errors produce a nonzero exit;
successfully prepared packages remain available for retry. The init/controller
must retain the evidence volume when sealing fails. A `complete` summary means
the selected local executions were packaged. Receiver acknowledgment remains the
separate signed-receipt step described above. While the package body is retained,
the same operation reuses it, including after receiver acknowledgment. Retired
package bodies produce `execution_delivery_retired`; use a new operation to
export retained source evidence again.

This command is local-only; `--daemon-url` is rejected. Delivery signing keys and
the externally assigned instance/generation come from the existing execution
configuration. Provision those separately from a reusable guest image.

### Receive evidence after the executor stops

Copy each sealed package directory (`bundle.json` and `manifest.dsse.json`) to
the receiving machine byte for byte; do not regenerate the manifest from CLI
JSON output. Keep the admission saved from the authenticated submit
response; do not construct it from the incoming package. No sender private key
is needed on the receiving machine.

```sh
agentprov --data-dir ./received-evidence forensics collect-execution admission.json \
  --execution-config ./trusted-target.json --package-dir ./sealed-package \
  --receiver investigator --sign-key ./receiver.key --pub-key ./executor.pub \
  > collection.json
jq '.receipt' collection.json > receipt.dsse.json
```

`--package-dir` replaces the HTTP transport. Omit `--daemon-url` and `--operation`:
the saved package already has its immutable delivery identity. The same pinned
sender key, independent admission, strict import and predecessor checks apply.
Receive versions in ascending `package_version` order. A missing predecessor
fails explicitly; keep earlier unreceived packages alongside the final seal.
Repeating a received package returns the original signed receipt.

The result has status `receipt_persisted`. Return `receipt.dsse.json` to the
stopped executor's retained volume, then run there:

```sh
agentprov --data-dir /mnt/agentprov-evidence forensics acknowledge-execution \
  DELIVERY_ID receipt.dsse.json --execution-config /run/agentprov/execution.json
```

Use `delivery_id` from the collection result. This local command verifies the
pinned receiver signature, exact package digest, attempt and generation before
persisting the receipt. Retrying is safe. It changes only delivery state; all
outstanding packages require receipts before the attempt is acknowledged.
No executor is started, and a running daemon is rejected. After returning the
receipts, check the whole sealing operation in the retained sender store:

```sh
agentprov --data-dir /mnt/agentprov-evidence forensics seal-executions \
  --execution-config /run/agentprov/execution.json \
  --operation "$RETIREMENT_ID" --require-receipts
```

Reuse the original operation ID. The command verifies each saved receipt against
the configured receiver key, package digest and execution identity. Missing
receipts produce a nonzero exit with `complete: true`, `delivery_complete: false`
and the pending count. Damaged or mismatched receipts report `failed` and an
error. Once every selected package has a valid receipt, `delivery_complete` is
true and the command exits zero. Command failures and capture gaps retain their
original states even when their evidence is fully delivered.

The summary covers this operation's configured caller and target generation;
an empty scope reports zero attempts. The lifecycle controller checks that scope
and count against its retirement inventory and retains other generations or
callers' data. A new pass covering later evidence needs its own operation and
receipts. These commands neither delete evidence nor change capture completeness.

The [sealing acceptance script](../scripts/accept_execution_seal.py) starts an
isolated local executor, runs a successful CSV task and a command that exits 7,
stops the daemon and seals twice. It checks receipt counts before delivery, after
one receipt and after both, then verifies both signed packages and saved output
in a fresh store after moving the original data directory.
Use `--native` on a privileged Linux host to require sealed kernel capture:

```sh
python3 scripts/accept_execution_seal.py \
  --binary /path/to/agentprov --output /path/to/new/acceptance --native
```

The synthetic CSV is named `credentials-fixture.csv` to exercise the existing
sensitive-read filter. It contains no credentials. The script requires its read
and the output write to survive import with their original cgroup attribution.
This command-level check is separate from guest boot and snapshot acceptance.

### Guest service and image

The opt-in [guest deployment](../deploy/microvm/agentprov-guest.service) reuses
`daemon serve` and `seal-executions`. Its image recipe selects Firecracker
**v1.18.0**, source `eaf83bb718a559d324613d566eaf776b31a62340`, and an
immutable Ubuntu 24.04 base image recorded in
[runtime.json](../deploy/microvm/runtime.json). The selected guest kernel series
is Amazon Linux **6.18.62**, commit `b7522fb67989bd879de78486e9e253fd2f21f1dd`.
The kernel builder verifies the pinned upstream configuration, adds the
[Sensor fragment](../deploy/microvm/sensor-kernel.config), and checks effective
BTF, BPF events, syscall tracepoint, uprobe and boot-driver settings.
The builders do not boot a guest, so their image and kernel manifests record
`boot_tested: false`. The separate [amd64 acceptance](benchmarks/v1.0-amd64/README.md)
records an actual Firecracker v1.18.0 boot with kernel 6.18.62, two commands,
native file evidence, signed delivery and receipt-gated retirement. Its result
index retains the tested image, kernel and executable hashes. Restore/clone
acceptance uses the selected Sentry profile described in the
[SecCheck guide](gvisor-seccheck.md).
See the upstream [kernel policy](https://github.com/firecracker-microvm/firecracker/blob/eaf83bb718a559d324613d566eaf776b31a62340/docs/kernel-policy.md)
and [image setup guide](https://github.com/firecracker-microvm/firecracker/blob/eaf83bb718a559d324613d566eaf776b31a62340/docs/rootfs-and-kernel-setup.md).

Build the kernel natively on Linux ARM64 or x86_64. Install Git, Make, GCC and
binutils, `bc`, `flex`, `bison`, OpenSSL/ELF development headers, `pkg-config`,
`pahole` with DWARF 5 support, and `bpftool`. The build does not require root or
`/dev/kvm` and never installs a host kernel. Keep the source and output directories
separate:

```sh
git clone --depth 1 --single-branch \
  --branch kernel6.18-6.18.62-127.179.amzn2023 \
  https://github.com/amazonlinux/linux.git /path/to/linux-source
python3 scripts/build_microvm_kernel.py \
  --source /path/to/linux-source --output /path/to/new/guest-kernel --jobs 2
```

The clean checkout must match the recorded commit. Upstream configuration bytes
are SHA-256 checked; `--base-config /path/to/config` uses a previously downloaded
copy with the same check. Required collection and block/network drivers are
built in because the rootfs does not ship kernel modules. Configuration or build
failures retain logs and do not publish `manifest.json`.

Use `Image` for ARM64 and the stripped ELF `vmlinux` for x86_64. The output also
contains parsed `kernel.btf`, resolved `kernel.config`, `System.map`, build logs
and a manifest with input/artifact hashes and tool versions. Keep these files
with the corresponding rootfs. The intermediate `build/` directory can be
removed after retaining the final artifacts; the script leaves it for diagnosis.
The pinned inputs identify the build, while compiler and package versions remain
part of its recorded environment.

Build on a Linux machine with Docker, Python 3, `systemd-analyze`, `chroot`,
`mkfs.ext4` and `e2fsck`:

```sh
sudo python3 scripts/build_microvm_rootfs.py \
  --binary /path/to/linux-agentprov --output /path/to/new/guest-image
```

Use a CLI for the build machine's architecture. The builder exports an ext4
root filesystem without mounting it, records binary/image/package hashes and
removes its temporary container and image tag. It does not launch a VM or alter
existing services. Distribution packages are resolved at build time; retain the
resulting image and package inventory for the selected deployment.

The guest uses three block devices:

| Device | Mount | Contents and owner |
| --- | --- | --- |
| `/dev/vda` | `/` | Reusable systemd rootfs; no instance identities, API tokens or signing keys |
| `/dev/vdb` | `/etc/agentprov-guest` | Read-only configuration volume provisioned by the trusted external controller |
| `/dev/vdc` | `/var/lib/agentprov-guest` | Retained evidence volume, including the database, objects and signed packages |

The configuration volume contains `execution.json` from this guide, with
`capture.mode=native`, `capture.placement=guest_kernel` and signed `delivery` enabled; `daemon-token` (0400/0600);
the referenced sender private key and receiver public key; SSH `authorized_keys`
and a fresh per-instance `ssh_host_ed25519_key`. Keep the directory private.
The external controller assigns `target.producer_id`, `instance_id` and
`generation`. The service never derives a new identity from a cloned hostname,
machine ID or boot ID. SSH is key-only, and the API binds to `127.0.0.1:8574`;
use the existing SSH forwarding path. The sample network configuration requests
DHCP on `eth0`; the VM host supplies that network or an operator-owned replacement.

The service starts with the normal boot target. Its post-start hook waits for
the matching daemon PID, probe-gated health and an authenticated execution query.
Only then does `systemctl start agentprov-guest` finish successfully. The API
token is read from its private file into the daemon environment, not command-line
arguments. Startup does not create replacement identities or credentials.

On `systemctl stop agentprov-guest`, the daemon closes executions and capture,
then the post-stop hook seals the stopped store. It writes readiness and stop
reports plus paged package results under `guest-lifecycle/`. The operation ID
uses the service invocation, so a retry of that hook reuses its exact packages.
An identity/configuration change, missing readiness record or incomplete sealing
fails visibly and retains the volume. Automatic service restart is disabled;
the controller decides whether to restart the same instance or provision a new
generation. This hook does not run when guest memory is resumed from a snapshot.

For normal retirement, stop new dispatch at the trusted caller, let existing
attempts finish or stop them explicitly, and collect/acknowledge evidence through
the existing delivery protocol while the service is available. Then stop the
service and retain its final packages and any tail evidence. The stop report's
`sealed` describes local packaging; `receiver_acknowledged` is `null` because the
hook does not contact the receiver, and `may_reclaim` remains `false`. The external
controller must reconcile final packages and receiver receipts before deleting
the evidence volume. A successful service stop alone never authorizes deletion.

Exercise the service in an existing privileged Linux VM without replacing its
installed collector:

```sh
sudo python3 scripts/accept_execution_seal.py --native \
  --binary /path/to/agentprov --output /path/to/new/service-acceptance \
  --guest-service-dir "$PWD/deploy/microvm"
```

The fixture installs a uniquely named runtime unit, verifies real native capture
and automatic stop-hook packaging, collects the saved package without a daemon,
returns and persists its signed receipt, independently imports the evidence,
then removes only its own unit. Full guest boot and restore/clone use the
separate runtime acceptance environment.

## Compatibility and tests

Database schemas 21-27 add the execution ledger, durable stop requests, delivery
outbox/receipts, sender-copy retention, indexed publication references,
per-scope capture accounting and sampling-gap counts without renaming legacy tables
or rewriting existing events.
Older binaries reject the newer schema; use a backup
for a downgrade. Historic signed packages retain their original format.

Run the contract and persistence regressions with:

```sh
go test -race ./internal/handoff ./internal/daemon ./internal/store ./internal/forensics
```

The tests cover concurrent admission and worker claims, explicit reexecution,
source isolation, parameter conflicts, expiry, reopen recovery, transactional
history failures, bounded pagination, query cancellation, real command execution,
output retention, exclusive ownership and recovery of saved completion events.
On a Linux host with writable cgroup v2 permissions, run the real crash and
identity-reuse regressions with:

```sh
AGENTPROV_TEST_REQUIRE_CGROUP=1 go test -count=1 -v ./internal/handoff ./internal/record \
  -run 'TestExecutorRecoversLiveScope|TestRecoveredScope'
```

These tests terminate the owning worker while its command survives, then check
stop requests, natural exit, the original deadline, single execution, signed
delivery and an unrelated live process. They also replace a cgroup at the same
path and reject mismatched boot, filesystem and cgroup identities.
`scripts/accept_execution_handoff.py` exercises an isolated daemon's public API
with concurrent CSV analysis, output artifacts, retry and cancellation. It uses
explicit fixture call IDs; native harness integration and evidence transfer have
separate acceptance gates.
With native capture configured, add `--require-sealed` to require clean scope
closure for both completed and stopped tasks. Shared node backlog remains in
the report independently of this assertion.
Strict-import regressions cover concurrent retransmission, conflicting evidence,
whole-transaction rollback, storage errors, portable content, missing bodies,
decoded-size limits and legacy-import interoperability.
Delivery regressions run a real CSV command, transfer its output and artifact to
a separate store, remove the source files, and verify the received graph and
content. They cover pinned identities/keys, tampering, lost receipts, restarts,
atomic acknowledgment failures, concurrent retries, ordered extensions and
reanalysis before a late-evidence package.
