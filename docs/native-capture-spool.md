# Native capture persistence and late attribution

English | [简体中文](zh-CN/native-capture-spool.md)

`agentprov sensor stream` uses the local telemetry spool for native eBPF capture.
It records normalized, privacy-filtered events on disk before asynchronously
correlating them into the evidence store. It no longer accumulates every event
ID in a single result until the process exits.

## Defaults and controls

### Record ordinary opens in one workspace

The default file-read policy records security-sensitive opens. To also investigate
ordinary files in a task's workspace, assign the task a dedicated cgroup v2
directory and start capture before the task. For example:

```sh
agentprov sensor stream --workspace-read-run run-42 \
  --workspace-read-cgroup /sys/fs/cgroup/agent-runs/run-42 \
  --workspace-read-root /srv/jobs/42 --workspace-read-display-root /workspace \
  --workspace-read-exclude private --workspace-read-max-events 16000
```

This opt-in mode requires Linux with BTF, an attachable `fd_install` probe and
the openat/openat2 tracepoints. The standalone `agentprov-sensor` accepts the same
flags. Only the exact cgroup and the pinned directory on its original mount are
in scope. A relative name or directory FD is resolved using the actual opened
object; a symlink to another directory outside the workspace is excluded. A
replacement directory at the original path does not inherit capture. The
display root is an operator label, not a current host pathname.

For a container bind mount, select the directory **inside the workload**.
For example, if the container sees `/work`, get its live host PID with
`docker inspect --format '{{.State.Pid}}' "$container"`. Pass it as
`--workspace-read-root-pid "$pid" --workspace-read-root /work`, along with
the Run ID and its dedicated cgroup. A PID from another cgroup is rejected.
The host source directory may have the same inode on a different mount;
pointing to that source will miss container opens. Choose a real directory
without symlink components. The PID is needed only at enrollment and is
not evidence of ownership by a tool call. Re-enroll a replacement container.

`file_open` reports a successful read-only open of a regular file or directory.
In an enrolled workspace, the default profile reports verified `O_PATH`
handles and eligible final-component misses separately as `syscall_result`
with `operation=file_lookup` and `mode=metadata`. A path handle does not
grant access to the file contents. Other profiles exclude these handles.
Upgrade importers before using `agentprov.workspace_path/v1`.
Missing path handles also require a compatible `walk_component` probe;
check `workspace_missing_path_handle` in the probe report. Import and offline
verification check the recorded flags. A path lookup can trigger a path
alert but cannot establish a content read. The scope identifies a Run, and
a specific Tool Call still needs its own binding. Built-in sensitive-path handling
is independent. Exclusions apply to this additional stream. The default limits
per sensor invocation are 16,384 wire records and 16 MiB of JSONL data, plus the
accounting record. Split invocations have separate budgets.

Upgrade the receiver before enabling default capture on a busy workspace.
To keep one operation per line, set `--workspace-read-max-events 16384`
explicitly. Any positive event limit, a spread interval or another profile
disables batching.

> **Mega-repository scan tuning:** With four-slot `v2` batching enabled under the
> default `balanced` profile, very large scans can occasionally hit the default
> 16,384 wire-record cap (`event_budget_excluded > 0` in `workspace_read_coverage`)
> while the 16 MiB ordinary byte budget still has headroom. Keeping the default
> `16384` preserves the frozen wire budget; operators investigating mega-repo
> scans may explicitly pass `--workspace-read-max-events=32768` (note that an
> explicit positive limit disables batching, so adjust `--workspace-read-max-bytes`
> if unbatched lines exceed 16 MiB).

In `balanced`, successful opens and verified `ENOENT` lookups have separate
budgets (16 MiB and 4 MiB by default). Once a lane reaches one eighth of
either its byte or count allowance, it compresses single records when smaller.
After the first 32 admissions for a process lifetime in that lane, operations
can share a frame. Successful opens use four pending slots, so interleaved
readers need not flush each other. A fifth reader flushes the least recently
used slot. Missing lookups have a separate single slot. A lookup batch never
spans process lifetimes;
only directory scans already sharing a parent allowance can batch sibling
processes. A missing lookup still costs one operation against its own count
limit, even when 16 lookups travel together. Neither lane borrows from the
other or from protected events.

Successful batches of two to four records use the existing v1 newline format.
Longer batches and batches of missing lookups use v2. Distinct readers may
write their frames in a different order from their operations: use the original
operation IDs and monotonic timestamps, not wire line numbers, for a timeline.
Checkpoints drain all pending frames before the callback.

A v2 frame (`agentprov.workspace_batch/v2`) stores common fields once. Paths
can share a prefix and decimal nanosecond clocks can use signed deltas. Each
frame decodes independently into 2 to 16 observations in order, retaining every
field, including the original operation ID and return code. Both the frame
payload and the expanded JSON are limited to 64 KiB. The 5 ms flush timer,
checkpoint and shutdown flushes, and default kernel candidate cap (65,600)
are unchanged. Receivers also read plain JSON, compact v1 single rows and the
v1 newline-separated batch format.

Import hashes the wire bytes and numbers expanded events. When successful
opens are batched, the v6 receipt reports individual successful operations in
`records_emitted`, physical lines in `open_wire_records` and batches in
`open_batches`. Each operation is stored separately, so the database can grow
even as the transfer shrinks.

For a long job with a busy startup, add `--workspace-read-spread-over 2m` to leave
capacity for later opens. A quarter of the record and byte allowances is available
at the first eligible open. The rest becomes available evenly over the duration;
unused capacity carries forward. The two hard limits stay the same. Use the
default (zero) to make the full allowance available from the start. Spreading trades some early
records for later coverage; it does not buffer skipped records. Its final v2
coverage receipt adds `spread_budget_excluded` and `budget_spread_ms`. Kernel
buffer loss and hard-limit exclusions still have their own counters. Readers that
only accept v1 receipts should leave this option off until upgraded.

In an enrolled workspace, the default profile reserves up to 4 MiB separately
for missing files. If the kernel lacks the VFS probe, coverage records the gap.
Set `--workspace-read-missing-max-bytes` to zero to disable this stream or to
a positive byte limit (up to 16 MiB) to require it. Other profiles default to zero.
A `syscall_result` with `workspace_capture=agentprov.workspace_missing_lookup/v1`
means that Linux resolved the parent directory inside the pinned workspace,
looked up the original final name, and the read-only open returned `ENOENT`.
It records the requested path, parent inode and error. There is no opened file,
file inode or file content. An unresolved intermediate directory, expansion of a
final symlink, unverified name, or out-of-scope parent does not qualify. Privacy
exclusions apply. A kernel without the required VFS tracing hook reports an
error when this option is requested; successful-open capture works independently.

On graceful shutdown, query `workspace_read_coverage` for exclusions, ring loss,
unresolved operations and pending work. With missing-file capture enabled, the
coverage receipt (v3 or later) reports its separate bytes, record count, limits and drops under
`missing_lookup_*`. The event limit for this extra stream equals the configured
successful-open event limit; its rows do not consume the successful-open byte or
event allowance. Both use the same kernel ring. Other failed opens produce only
a cgroup-level count. An abrupt stop leaves final counters unknown.

### Protect critical operations during scans

The default `balanced` profile separates
ordinary reads from launches, connects, mutations and reads matching sensitive
markers. This divides the configured ring and drain capacity, and reserves
at least one batch and a quarter of durable queue capacity for priority data.
It needs room for two full batches. Each lane is ordered separately. For
cross-lane chronology use the kernel clock and operation IDs, not line numbers.
Within an enrolled workspace, each thread has a burst allowance of 16 opens,
replenished at one per millisecond. When exhausted, the kernel limits repeat
reads, directory opens and failed lookups within 100 ms. At 75% occupancy of
the ordinary ring it also limits sparse repeats and directory records.
The v5 receipt counts skipped operations
in `repeat_budget_excluded`, `directory_budget_excluded` and
`lookup_budget_excluded`. These counts do not preserve individual attempts.
Use `--workspace-read-profile split` for separate lanes without this rate
limit, or `legacy` for the original single lane. All profiles have finite budgets.

In `balanced`, directory records can use up to three quarters of the
ordinary record and byte budgets. Once two workers with the same observed
parent lifetime scan directories, their family stops adding directory rows
at half of either budget. Earlier rows remain in place. This accounting
tracks up to 1,024 parents and is independent of tool attribution.

Each stream (opens and failed lookups) reserves the last eighth of its
budget for the first 32 retained operations of each process lifetime.
For successful opens, a parent lifetime first observed in that reserve
can share its first half with other new families. A family can use up to
1/32 of the total budget under this rule, including its initial reads.
The final 1/16 stays exclusive to the first 32 operations. Failed lookups
keep the entire reserve for those initial operations.
The sensor tracks up to 1,024 process lifetimes per stream. Sharing can
leave less room for later arrivals; unused space can still remain.
Record and byte budget counters include these exclusions. Limits below
256 records or 256 KiB skip these reservations.

Use `compact` for the same split plus independent, checksummed Zstandard
frames (`agentprov.workspace_frame/v1`) for ordinary records when smaller.
Update readers first. Decoding restores each retained row before ingestion;
storage savings apply to the transport and spool, not the database. For
counts only, `aggregate` also suppresses matching repeats in a 100 ms window.
Avoid it when investigating individual attempts.

From v4, coverage separates generic probe failures (`protected_failures`,
`ordinary_failures`) from scoped read and lookup losses (`ring_loss`,
`missing_lookup_ring_loss`). Inspect these alongside queue peaks, budget
exclusions, `out_of_order_records`, `codec_errors` and `aggregate_suppressed`.
Compression costs CPU; measure your workload before changing profiles.

### Match a clipped shell argument

For a dedicated workspace, the default `balanced` profile checks successful
execs only in the enrolled cgroup. Other profiles require an explicit
`--workspace-argv-commitment` to enable this check. If syscall entry arguments
are incomplete or clipped, the sensor can read the installed argument vector
(up to eight arguments and 256 bytes including NUL separators). It checks
every available entry prefix. Recovered slots are marked
`exec_arguments_source=installed_vector`. Display is still capped at 31
bytes per slot. For clipped vectors the sensor records an
`installed-v1` SHA-256 digest bound to the process lifetime. Treat digests
as sensitive: a recipient can test guesses. For workloads with sensitive
arguments, disable this extra check with `--workspace-argv-commitment=false`.
This preserves the original entry capture, including visible prefixes.

For a script launched by name, Linux can install the interpreter followed
by the absolute script path and the original operands. The sensor accepts
that form only when it sees the complete invoked name, the exact script
path and matching argument prefixes. It keeps the visible arguments and
records a separate digest (`script-operand-v1`, or
`script-operand-partial-v1` for an unreadable tail). The digest binds the
invocation, path and process lifetime, not the interpreter's identity.
The Claude Bash matcher (v5) also requires a unique client, direct shell
and child, and a literal command matching the digest. Interpreter options,
missing names and ambiguous launches do not qualify for this rule.

If the entry name is unreadable, the sensor can still count arguments when
it sees the end of the pointer array. Rule v6 requires exactly one extra
installed argument, the exact kernel script path and a matching digest of
all script operands ('script-installed-v1'). The displayed vector is the
installed one. The original name stays unknown. The same client, shell and
child checks apply; the script itself cannot establish a client or shell.

Within the same enrolled cgroup, `balanced` also reports failed `execve`
attempts as `syscall_result` with `operation=process_exec`. A complete
entry path, when available, identifies the requested name, not a resolved
executable. The record includes errno, never a new process or argument list.
Disabling the argument check also disables this extra capture. An empty
argument ends the displayed prefix; arguments beyond it are not recovered.

The Claude Bash matcher checks a literal argument vector, shell and client
lifetimes, cgroup and other active calls. A conflicting commitment vetoes
prefix matching. Missing proof, shell expansions or competing calls can
leave an operation unassigned. The inferred links retain their rule versions;
existing evidence keeps its original interpretation.

For a Claude Code Bash call such as `git status && git diff`, rule v7
checks both commands against the saved input. Each must match a unique
direct child of the same shell, starting with that child's first observed
program. The first child must exit successfully before the second starts.
File and network operations are attributed to the child that performed
them. If a replay omits the exit record, the launch evidence is marked
incomplete. This rule covers two literal commands, not pipelines or
commands with substitutions.

For overlapping Claude Code calls, a retained `Read` (v3) or native
`Grep` / `Glob` (v4) can be ruled out as a competing launcher. The
original inputs must come from the same session and source. The observed
child must already match the Bash call independently with complete literal
arguments. Conflicting calls, ambiguous children and possible search helpers
remain unresolved. These are inferred launch links, not new kernel records.

After the child starts, a verified read or search by another agent in the
same session can leave the existing link intact. It supplies no evidence
about who started the process. The first competing or unverified dispatch
cuts off subsequent child effects, as does an exit or image replacement.

### Queue limits

| Flag | Default | Meaning |
| --- | --- | --- |
| `--batch-events` | `256` | Maximum events in one batch; allowed range 1–4096 |
| `--batch-bytes` | `1048576` | Maximum normalized bytes in one batch |
| `--flush-interval` | `1s` | Periodic batch sealing and processing |
| `--pending-ttl` | `2m` | Wait for missing execution context, measured from batch creation |
| `--max-queued-bytes` | `268435456` | Active spool backlog bound |
| `--max-queued-batches` | `4096` | Active spool batch count bound |
| `--keep-uncorrelated` | `false` | Retain unattributed events immediately instead of waiting and expiring |
| `--no-policy` | `false` | Disable policy evaluation after committed batches |

The queue reserves a full batch before opening its capture file. Admission is
therefore conservative: a new batch requires `batch-bytes` of free capacity.
When the queue is full, new events are discarded and a durable
`dropped_queue_full` counter increases. An oversized normalized event similarly
increases `dropped_oversize`. Encoded normalized rows must also be smaller than
1 MiB, even if the configured batch is larger, to remain replayable. This bounds temporary storage; it is not a promise
that every kernel event will be retained under arbitrary load.

## Durability and replay

Each accepted normalized row is appended to a mode-0600 file and fsynced.
The file's directory is synced when created. A batch is sealed at its size or
event limit, or on the next flush tick, and then becomes eligible for processing.
Sealing runs independently of replay, so a slow backlog does not delay the flush
timer. The worker rechecks queue priorities after each batch.
Schema 17 metadata distinguishes `initializing`, `capturing`, `queued`,
`processing`, and `processed` batches. No producer row can enter an initializing
batch: the file must first be created, its directory synced, and the metadata
transition committed. SQLite connections explicitly use `synchronous=FULL`.
Only one native collector may own a store at a time. Newer database schemas are
rejected before migration writes; keep older binaries away from an upgraded store.

On restart, complete rows in a previously capturing file are sealed and replayed.
A partial final row is truncated and counted as `dropped_partial_recovery`.
Interrupted processing returns to the queue. A per-batch, per-line receipt is
committed in the same transaction as its event, graph side effects, event
windows, and evidence batch manifest. Retrying the same spool row does not
duplicate the accepted event. A file is processed in chunks of at most 16 rows;
a chunk also ends after the current row once 50 ms has elapsed. Events, receipts,
manifests and counters commit together in each chunk. If a later chunk fails,
earlier commits remain available for retry. Transient SQLite busy/locked errors
receive at most three attempts; other failures retain their original error.

Schema 30 also retains the local spool batch ID on new, committed import
receipts. A controlled launch uses that ID to check that the fork witness
came from its collector interval after the transient line receipts and
buffer file have been cleaned up. Historical receipts keep their original
events and hashes; the new local ID starts empty for those receipts.
Opening a store at the current schema version does not write migration metadata.
Two separate captures with identical bytes remain
two events. Hashes verify spool contents before replay.

Native capability revisions are retained with their original change timestamps.
Their effective intervals are clipped to each batch's recorded receive window.
When a callback arrives after a batch boundary but describes an earlier change,
preceding revisions remain as zero-duration observations at the window start.
They add no degraded duration to that window. Missing revisions and actual clock
reversals keep the batch pending with an explicit error.

Restart may discard an empty or missing initializing file, since it could not
have accepted a row. A missing capturing file instead fails startup and records
the error; accepted evidence must never silently disappear. Correlation reads
share the event transaction, so an exit earlier in a batch closes its process
binding before a later reused-PID event is resolved.

Successfully processed payload files are removed and their directory is synced;
row receipts are also removed once the batch completes. Evidence events, bounded
batch manifests, spool outcome metadata, and cumulative loss counters remain in
the database. The database still grows with retained evidence; the queue limit
does not impose an evidence retention policy.

Failed file cleanup is retried in bounded sweeps while collection continues.
Cleanup failures do not block collector restart. Processed files awaiting cleanup still consume queue capacity and appear as
`cleanup_pending_batches`; their already committed events are not replayed.

The disk spool contains normalized events, not an unfiltered copy of sensor
stdout. Existing TLS preview/body selection and secret redaction run **before**
writing the spool. Batch content hashes refer to these normalized bytes.

## Late context

An unresolved native event stays in its durable batch until context arrives or
its TTL expires. Every retry uses the original capture timestamp. Closed binding
intervals remain eligible, so an informer can attribute a short container after
it exits. Replayed event timestamps and event windows retain capture time.

Already matched rows in a mixed batch are committed immediately; unmatched rows
do not block them. Manifests are separated by run and contain only the events
accepted in that processing pass. Pending batches wait at least one second
between attempts; new batches remain eligible. Processing failures preserve the
batch and its error, increment `retry_failures`, and retry after five seconds.

Expiry increases `expired_uncorrelated`. This count includes untracked host
activity: it does not prove every expired row belonged to a tracked workload.
If neither a stable container/cgroup identity nor a usable historical binding
survives, attribution remains unknown rather than guessed. Delayed process-exit
events cannot close a reused-PID binding that started after the captured exit.

New native captures identify each process lifetime by boot ID, PID and the
kernel process start time. Fork events anchor children before a short-lived
process disappears; the exact lifetime binding survives cgroup migration.
Only an observed scope or an already anchored kernel parent can establish that
binding. Bare PID/PPID proximity is insufficient, and a child does not claim its
new cgroup for the whole run. Both architectures retain kernel capture time
rather than the time userspace drains the event. Older events without these
fields retain their existing correlation behavior.

For native sensor events, `monotonic_ns` is the kernel observation on that boot.
To display a wall time, the sensor brackets a clock reading with two monotonic
readings. It retries a sample wider than 1 microsecond, up to five samples. If
all usable samples are wide, the event reports `kernel_monotonic_wide_sample`
in `timestamp_source` and the narrowest `clock_sample_span_ns`. If no sample
is available, `userspace_observation` identifies the time of observation instead.
The span describes the clock reading, not the duration of the syscall.

Fork records read the child's cgroup rather than the parent's current cgroup.
This matters when `clone3(CLONE_INTO_CGROUP)` places a child in another cgroup
at birth. A later migration changes the observed cgroup ID, not the process's
boot/PID/birth identity or its already established run binding.

On normal shutdown, the collector makes a bounded three-second drain (up to
eight passes) before launch seals its report. This retries pending rows against
new bindings without waiting for their retry timer. Unresolved rows retain
their TTL and durable spool; they are not discarded to make the pending count
zero. A timeout or processing error is reported, not treated as a clean drain.

Raw syscall paths such as `.` and `../file` remain valid evidence. Without
cwd/dirfd resolution, dot segments do not create a resolved artifact node.
Invalid rows increase the rejection counter; up to 64 bounded identity/reason
samples are retained in `logs/native-rejections.json` for diagnosis. No rejected
body, path or command is saved there, and samples are not a loss total.

If an open pathname cannot be read at syscall entry, a bounded per-thread map
allows one retry at syscall exit. Such events preserve entry time and explicitly
record `path_observation=syscall_exit_retry` plus `syscall_result`. The later
pathname observation is not proof of the exact entry bytes, and a failed open
is not a successful write. Missing paths after retry remain diagnostic failures.

## Status and limits

### Shared-capture checkpoints

The `NativeStream` integration API provides `SnapshotPrefix` and `DrainPrefix`
for a collector that keeps accepting events while a caller waits for a fixed
spool range. The snapshot seals the current file and records the collector
epoch, accepted-row sequence, counters, and the pending batch IDs, hashes and
row counts. Later batches do not extend the wait. An incomplete input line
must be completed first; a snapshot larger than 4096 batches returns an explicit
limit error instead of truncating its range.

`ReadNativePrefix` reports ingested, dropped, failed and pending rows, plus
retained cleanup failures. `settled` means every batch has durable row outcomes;
those outcomes can include loss. Missing or changed batch metadata is an error.
The retained batch ledger supports readback after restart and payload removal.
Collector epochs remain distinct across restarts.

The drain uses the caller's deadline, or three seconds by default. It keeps
unresolved rows and their original TTL, reports cancellation or storage errors,
and allows replay alongside the normal worker without duplicating events.
Only the worker that claimed a batch resets its failed processing state.
Ownership covers SQL result delivery too: a cancellation reported after the
claim committed cannot strand the batch or let a second worker steal it.
If resetting the durable state fails, the exclusive collector can retry the
ownerless batch once storage recovers.

This checkpoint covers the **accepted spool**, including pending older batches.
Kernel-ring consumption, decoder queues and a workload's collection window are
separate boundaries. Execution capture sealing must account for those boundaries
before recording a sealed run; this API alone does not change that state.

### Execution-scope accounting

`SnapshotScopePrefix(start, end, cgroup)` selects the complete accepted interval
between two sealed snapshots of the same collector epoch, including batches
already processed and cleaned. The caller retains the owned cgroup through the
end boundary. `DrainScopePrefix` and `ReadNativeScopePrefix` report that cgroup's
outcomes plus unclassified records; other cgroups retain their own queue state.
Membership and outcomes are persisted with the batch seal and evidence writes,
respectively. Missing, changed or noncontiguous metadata returns an error.

Schema 24 adds collector sequence and scope-count metadata without rewriting
saved evidence. Existing queued batches retain their row receipts and replay
normally; only newly recorded intervals support scope accounting. Shared
backlog and unlocalized collector losses remain separate report fields. This
accounting does not change event attribution or late-binding retention.

### Executor-owned workspace reads

The Linux native executor enrolls the owned cgroup and pinned working
directory before starting each command. The shared Sensor records read-only
opens and supported final-component `ENOENT` lookups within that directory.
Each execution has the standard 16 MiB ordinary-read and 4 MiB failed-lookup
budgets; the protected ring and spool reservation remain separate. The
enrollment generation keeps stale records out of a later execution.

After the end checkpoint drains both lanes, the executor retires the scope.
The signed `capture_report` carries the pinned identity in `start.workspace_reads`
and `end.workspace_reads` and the final `workspace_read_coverage` counters
(`agentprov.workspace_execution_coverage/v1`). Outside-directory, privacy and
budget exclusions have distinct counters. Unavailable probes, missing accounting
and read losses leave capture incomplete while preserving the actual command
outcome. Older receipts omit these fields.

### Kernel and decoder checkpoints

An in-process integration can pass a fresh `sensor.NewCheckpointer()` through
`Options.Checkpointer` for one `RunWithOptions` invocation. After `OnReady`, call
`Checkpoint(ctx, callback)` to insert a marker into the same kernel ring as the
syscall and TLS records. The small marker program is invoked explicitly and is
never attached to a network interface. Collection stays active throughout.

The ordered decoder consumes earlier records first, waits for their queued
AppArmor/seccomp state observations, and calls the callback while holding the
JSON writer lock. The callback can take a `NativeStream.SnapshotPrefix` without
later JSON writes entering that range. Drain that prefix after the callback
returns. Callbacks must return promptly, honor the caller's context and avoid
recursively requesting a checkpoint.

The result records the collector generation, marker sequence, kernel monotonic
time, observation time and decoded-record count. Kernel drops, state-queue drops
and pending TLS stream/byte counts are **collector-wide**. Pending TLS buffers
remain available for normal HTTP parsing; a checkpoint does not flush a partial
message or attribute shared-node loss to a particular run.

Calls serialize and default to a three-second deadline. A full ring, blocked
decoder, failed writer or expired deadline returns an error. An expired marker
cannot complete a later request. Once a callback starts, cancellation waits for
it to return, so it cannot mutate caller-owned data after `Checkpoint` returns.
Each collector restart requires a new checkpointer. Existing CLI collection
keeps its current behavior when this optional integration is absent.

This boundary and the accepted-spool prefix are inputs to execution capture
sealing. The execution controller still needs to establish the workload window,
observe background processes and persist the resulting capture status.

### Node status

```sh
agentprov --data-dir /var/lib/agentprov sensor status --json
```

The response includes `collector_running`, `capabilities_historical`, the latest
timestamped probe capability snapshot, and `capture` counters, queued bytes,
queued batches, and pending event count. Liveness is established from the
process-held collector lock; a saved `ready` report alone cannot establish that
the collector survived a crash. The report remains a snapshot and can change
immediately after it is read.

`captured` counts sealed rows, including rows recovered after a crash. The active
batch appears in that counter at the next seal. Informational input/exclusion
counters flush periodically and can lag a hard crash. Queue rejection, expiry,
and replay outcomes are persisted separately. Kernel `resource_pressure` loss
events bypass the unresolved-context wait and are retained for producer health.

Producer health exposes the same node-wide counters as `native_node_capture`,
even for a run-filtered query: an unknown event cannot honestly be assigned to
one run. Pending capture and recorded loss prevent reporting complete coverage.

The durability boundary starts after the sensor has delivered a complete row to
the writer. Kernel ring-buffer loss, a process killed before delivery, and host
storage that cannot honor fsync remain outside that guarantee. If storage can no
longer persist capture, the collector returns an error. Post-commit policy
evaluation is best effort and has separate `policy_failures` counters; it is not
part of the evidence transaction.

Native replay is owned by `sensor stream`; the generic Falco spool worker leaves
native batches alone. Restart the native collector to resume their processing.

## Verification

The opt-in root script `scripts/accept_sensor_live.py` checks real process birth,
file events, exits, cgroup migration and `clone3` birth placement alongside its
syscall/TLS fixtures. Use `--require-cgroup-lifecycle` to fail when cgroup access
or `clone3` is unavailable, rather than silently omitting those checks.
`--pause-drain 1.5` verifies that queued events retain kernel capture time.
Only fixture process events are retained in the exported `.events.jsonl` file.

Pass that file through the durable ingestion regression:

```sh
AGENTPROV_LIVE_LIFECYCLE_EVENTS=/path/to/acceptance.events.jsonl \
  go test ./internal/telemetry -run '^TestNativeLiveLifecycleAttribution$' -count=1 -v
```

This checks that captured migration/clone events keep their run attribution
without claiming the destination cgroup for unrelated processes. Without a live
events file the test is skipped; a skip is not live acceptance. Go TLS response
capture remains an amd64-specific path; the ARM64 fixture checks Go requests.

`internal/telemetry/native_stream_test.go` covers closed-window late attribution,
crash recovery before sealing, interrupted processing without duplicate IDs,
transaction rollback/retry, TTL expiry, queue bounds, bounded live manifests,
identical distinct events, privacy before persistence, and collector exclusion.
`internal/correlation/binding_test.go` covers delayed exits after PID reuse.
Additional regressions cover same-batch exits, normalized row growth, lost
capture files, pre-capture initialization recovery and cleanup errors at restart.

With Linux BPF and cgroup v2 permissions, run the shared-capture boundary fixtures:

```sh
AGENTPROV_TEST_NATIVE_PREFIX=1 go test ./internal/telemetry \
  -run '^TestLiveNative(Prefix|Boundary)WhileSensorContinues$' -count=1 -v
AGENTPROV_TEST_SENSOR_BOUNDARY=1 go test ./internal/sensor \
  -run '^TestLiveKernelCheckpointFullRingRetainsOrder$' -count=1 -v
```

These fixtures check earlier file events, a blocked JSON writer, continued
capture after the checkpoint, and a full-ring timeout followed by an ordered
retry. They create isolated test scopes and release their probes and scopes on
completion. Without their opt-in environment variables, the fixtures skip.

## Interface language

The CLI and standalone sensor default to English. Select Chinese explicitly:

```sh
agentprov --lang zh-CN --data-dir /var/lib/agentprov sensor stream
agentprov --lang zh-CN --data-dir /var/lib/agentprov sensor status
agentprov-sensor --lang zh-CN --help
```

Chinese status output includes queue counters, historical-snapshot status, probe
results and TLS discovery limits. Stored capability reasons remain in their
original form; known AgentProvenance diagnostics are translated when displayed.
Paths, probe names and unknown external-library diagnostics retain their text.

The standalone sensor and supervisor keep their readiness markers and prefixed
capability JSON unchanged. Chinese human diagnostics are additional stderr
output. Event JSONL on stdout, `sensor status --json`, callback reports and saved
capability files are independent of interface language. No new capture coverage
or recovery guarantee is implied by translated diagnostics.
