# A4: scoped Node/libuv worker handoff

[简体中文](README.zh-CN.md)

This opt-in sensor answers one question: which cooperative dispatch, if any,
was active on the worker that successfully opened the enrolled file?
The product controller launches and registers a specific unprivileged Node
process; the sensor never scans for agents or enables general host capture.

## Product entry point

```sh
agentprov --data-dir "$STORE" telemetry node-worker --run "$RUN" --session "$SESSION" \
  --node "$NODE" --marker "$MARKER" --workspace "$WORK" --file input --request left --request right
# Zero-source-edit mode: wrap unmodified Node fs.open / fs.promises.open via AsyncLocalStorage
agentprov --data-dir "$STORE" telemetry node-worker --run "$RUN" --session "$SESSION" \
  --node "$NODE" --marker "$MARKER" --workspace "$WORK" --file input --module "$HANDLER" --preload --request left --request right
agentprov --data-dir "$STORE" telemetry correlations --run "$RUN" --event "$EVENT" --json
```

The first command dispatches real opens and returns registration and
event IDs. An optional absolute `--module` selects a trusted cooperating
CommonJS handler receiving `{request,call,file,submit}`: call `submit(fn)`
once, around the synchronous issuance of the native async operation, and await
completion before returning. Passing `--preload` loads the embedded zero-edit
Node preload wrapper (`internal/uvexec/preload.cjs`), which automatically
brackets `fs.open`, `fs.readFile`, `fs.writeFile`, `fs.appendFile`, and
`fs.promises.*` using `AsyncLocalStorage` without requiring handler source edits.
Because `worker.bpf.c` enforces single-use tokens (`BPF_NOEXIST`) per epoch,
`preload.cjs` tracks `usedTokens` fail-closed: only the first `fs` call inside a
request receives the token bracket, while any extra sequential `fs` calls in the
same handler remain unmarked rather than poisoning the entire epoch.
When observation degrades (e.g. unsupported image, missing permission, or no
tagged I/O), `telemetry node-worker` prints a stderr warning with `gap_reason`
and exits non-zero by default; pass `--allow-degraded` explicitly if a calling
script wants a zero exit code alongside the recorded coverage event.
The group has one acknowledgement barrier; its
requests stay outstanding at the controller until then. A privileged observer
launches the child with the non-root invoking UID/GID and no inherited secrets.
The command accepts neither a batch file nor a claimed kernel event.

The query uses `agentprov.resident_executor/v1`. The checked product dispatch
to a submission generation is **bound / executor_attested**. The actual thread
lifetime and successful file operation are **verified / independently_witnessed**
by the local sensor. `worker_observation` exposes TID, thread birth, monotonic
open start, installed FD, open flags (`open_flags`, `write_intent`, and
`operation: "openat"` vs `"openat_write"`), generation and whether execution was
inside the libuv worker call. Without a token, two outstanding requests on an
observed worker stay ambiguous (`shared_worker`); a direct main-thread open stays
unknown.

The receiver keeps the original sealed batch locally. Readback rehashes the
admitted operation, kernel row and dispatch registration. Dashboard export
rechecks the selected records: omitting a registration removes its bound edge.
Forensics Bundle import carries the events, not local approvals; a fresh
recipient reports unknown. The original six mechanism trials are retained in
`testdata/arm64.jsonl`. [Three product runs with callback witnesses](../../uvexec/testdata/product-arm64.jsonl)
also exercised the real CLI, query, Bundle, complete ZIP and selectively
exported ZIP. [Acceptance driver](../../../scripts/accept_uv_worker.py).

## Protocol

Build `go build ./internal/sensor/uvhandoff/cmd/uv-handoff` on Linux ARM64, or
embed `uvhandoff.Start(Scope)`. The command accepts one JSON line on stdin:

```json
{"RunID":"run-1","BootID":"<kernel boot UUID>","PID":1234,"StartTicks":5678,"Workspace":"/absolute/work","File":"input","Marker":"/absolute/mark.node","Dispatches":[{"Token":7,"ToolCallID":"call-7"}]}
```

1. Launch the trusted, unprivileged cooperating workload behind a barrier.
   Get the boot ID and field 22 of its proc stat as part of that launch.
   Enroll one existing regular file directly under a pinned ext4 workspace.
   Paths through symlinks or other mounts are rejected. Scope is the object
   and parent, not a filename prefix. A hard link outside that parent is out.
2. Wait for `{"status":"ready"}`. On the target's main JS thread, call
   `mark(0)` to begin. Within the intended async context call `mark(token)`,
   issue the native operation synchronously, then `mark(0)` in a finally
   block. Use one unique token per dispatch. No instrumentation is injected.
3. At native submission the sensor allocates a generation; the worker must
   take that submission exactly once. Its active ownership ends on return.
   A successful read-only or write-intent (`openat_write`) `openat` qualifies
   only when `fd_install` sees the enrolled mount, parent and inode and syscall
   exit confirms the installed FD.
   No file bytes, user paths or work addresses are exported.
4. After all callbacks and workers finish, the main thread calls
   `mark(0xffffffff)` and waits. Send the line `finish` to the observer.
   A successful reply is `{"status":"sealed","batch":...}`. Rows carry
   syscall entry monotonic time, worker TID, FD, generation, token and, for a
   pre-registered token, tool call ID. Process generation, image hash and file
   scope are on the batch. Rows with token zero have no handoff. An unregistered
   token carries no call ID. Dispatch identity comes from the controller;
   the observed worker and OS effect are separate from that assertion.

## Admission and gaps

The loader hashes the running executable and first-party marker via pinned FDs.
Uprobes are PID-specific; syscall and fd_install hooks check process generation
and the enrolled address space before recording metadata. All state is private
to one epoch. BPF or attachment denial unwinds partial links without retrying
at a broader scope. The command exits nonzero for:

- `unsupported`: OS/arch, image, marker build or workspace filesystem outside
  the allowlist. File offsets are in `handoff.go`, keyed by whole ELF SHA-256.
- `unavailable`: e.g. stale process generation, missing permission, unavailable
  BTF/probes or unresolved scope. Existing kernel policy stays in force.
- `incomplete`: unsealed/abandoned epoch, target exit, marked work outstanding,
  collision, duplicate token, or exhausted bounded maps. No partial rows.
- `invalid`: malformed control input or conflicting dispatch registration.

Scope is one cooperative main submitter, classic worker dispatch and successful
read-only or write-intent (`O_WRONLY`/`O_RDWR`/`O_CREAT`/`O_TRUNC`/`O_APPEND`)
`openat` on the enrolled file. Failed opens, io_uring-only execution, generic JS
agents, other filesystems/versions/architectures and unmodified non-cooperating
callers (without `--preload`) are outside this package. In particular this is not
general attribution for native Claude tools. An unsupported image or no supported
tagged IO produces a product coverage event with unknown attribution and
`telemetry_degraded`. Maximum 1,024 result rows, unique tokens and tracked work
addresses per epoch. Live write-intent flag capture is verified on ARM64 Linux
via `TestWriteIntentOpenLive` (`read=0x80000`, `trunc=0x80241`, `append=0x80441`,
unmarked writes unattributed).

## Qualification and replay

The research input is the read-only attribution-research tree
`internal/benchmark/attribution/uvlab` (Git tree
`c7ca5c4fb1f167009004b49aeaab0f468dbf0f96`). Its build.py independently
resolved file offsets through executable ELF LOAD segments, printed the
worker call/return disassembly, determined whether uv_queue_work bypasses
uv__work_submit, and measured offsetof(uv_work_t,work_req) from matching
headers. The Node 24 worker calls through x1, both Node 26 workers through x8;
all pass work in x0. The conditional queue bridge uses +88 in these builds.
All three reported libuv 1.52.1. Never port an offset by version string.

On agentprov-lab (Linux 6.8.0-149-generic, aarch64), archives were verified
against the Node distribution's SHASUMS256.txt. Node 26.8.1 was already
installed and its executable matched the binary extracted from the archive.
The two research versions ran from temporary verified extractions:

```text
2887a787e600588c0bac69748f8544b5627aff1e6957634225e6f59940297d7b  node-v24.23.0-linux-arm64.tar.xz
23c1b4d19e2f12a7d06fe8aa3d6e0e4923cf77a47e13c5ccdf32fadaa33960f2  node-v26.8.1-linux-arm64.tar.xz
99064162db575e6a4cf77a6c34ea278b41d535808078766ec6ebd833915e872b  node-v26.14.0-linux-arm64.tar.xz
```

Build the private first-party marker as the workload user. The qualified
marker was compiled with Ubuntu GCC 13.3.0 using the original filename:

```sh
cc -O2 -Wall -Werror -shared -fPIC -I"$NODE_ROOT/include/node" -o mark.node testdata/mark.c
sha256sum mark.node  # e01bff5b82fc6785a15323cb284e16ce783ec98740071f669461502d8b6c812d
```

To regenerate the embedded object, use a private build directory containing
a copy of bpf/worker.bpf.c, clang 18.1.3, libbpf headers and matching lab BTF:

```sh
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
clang -target bpfel -mcpu=v3 -O2 -g -D__TARGET_ARCH_arm64 -fdebug-prefix-map="$PWD"=. -c worker.bpf.c -o worker_arm64_bpfel.o
llvm-strip -g worker_arm64_bpfel.o
```

Portable replay from repository root:

```sh
go test -count=1 -v ./internal/sensor/uvhandoff/...
```

For live tests, build the package test executable with `go test -c` and the
command above for Linux ARM64. In an authorized test directory containing
`testdata/held.cjs`, run the test executable under the lab's observation
privileges with `-test.run TestHeldFDLive -test.v -test.timeout 90s`. Set
`A4_NODE`, `A4_MARKER`, `A4_COMMAND` to the absolute qualified runtime,
marker and built command. The test drops all supplementary groups and uses
non-root SUDO_UID/GID for Node. The command runs separately from the workload.

**Evidence:** testdata/arm64.jsonl contains the six actual prediction/witness
pairs (normal + swapped per image), with separate SHA-256 seals. The controller
freezes the batch before asking Node to release the original callback's PID
and retained FD. The portable test checks hashes and independently rejoins
those records; pointer values and callback timing are not scoring inputs.

- Normal: 32/32 same-file dispatches per image, zero wrong. One unmarked
  in-scope open remained unknown per image. The outside hardlink and the
  separate process opening the same file 16 times contributed no rows.
- Node 24/26.8/26.14 reused work addresses 31/30/30 times in the normal runs.
  Each had 34 submissions, takes and returns. Only Node 26 used the extra
  queue bridge for the readFile route. Its Buffer callback is a route control,
  excluded from the held-FD score on all versions.
- Deliberately swapping tokens 1 and 2 produces exactly two wrong claims per
  image. For a real red test set `A4_STRICT=1` and run
  `-test.run TestHeldFDLive/swap`; the installed 26.8.1 failed with
  `held-FD oracle: mismatches=2 want=0`.
- All images rejected duplicate-token and unsealed epochs, with zero returned
  rows. Node 22.12.0 / libuv 1.49.1 returned unsupported before attachment.
  Running the command unprivileged on 26.8.1 returned unavailable at BPF map
  creation (operation not permitted), with no batch.
