# Look up a native Codex execution

Use this optional Linux adapter when you operate the Codex app-server and its local execution environment. Start with a trusted native Codex executable (tested with 0.143.0), app-server notifications, and kernel fork and exec collection for the target cgroup. The adapter uses the installed execution server; it does not change the user's command, permissions, working directory or terminal output.

Build `./cmd/agentprov-codex-observer` for the Linux execution host. Register the pinned native executable on a read-only path and provision a private receipt directory (0700) **outside the workload's write access**. Configure the local stdio transport in `$CODEX_HOME/environments.toml` (replace example paths and digest):

```toml
default = "observed"
include_local = false
[[environments]]
id = "observed"
program = "/opt/agentprov/agentprov-codex-observer"
args = ["--codex", "/opt/codex", "--sha256", "REGISTERED_SHA256", "--receipt-dir", "/var/lib/agentprov/executor-receipts"]
```

Record the run, native thread, kernel host/cgroup and observer process instance at registration. Import its app-server notifications and ingest the native sensor stream. After the connection closes, query the local store with the values from that registration:

```sh
agentprov telemetry codex-execution --run "$RUN" --session "$THREAD" \
  --host "$HOST_ID" --cgroup "$CGROUP" --observer-instance "$OBSERVER_INSTANCE" \
  --exec-path /opt/codex --exec-sha256 "$CODEX_SHA256" --receipts "$RECEIPT_FILE"
```

Add `--event EVENT_ID` to investigate a single file, network or process event. A supported launch includes its call, full native executor handle, physical launch process instance, application object references and kernel event IDs. It covers direct effects of that process, including a shell replacing itself with another executable. A launch identifies a physical execution; a retry number requires separate evidence.

### Receive outside the workspace

When the executor and task share an account, keep the receipt files on the host. The operator starts the native app-server idle, records its host PID, procfs birth ticks and cgroup v2 inode, then starts the receiver **before** sending the first application request. Use an operator-controlled socket directory mounted read-only into the task, an immutable observer and Codex executable, and a private output directory that is not mounted. The receiver needs permission to inspect both executables and their PID namespaces; collect on the Linux host.

```sh
# Single-connection capture
agentprov-codex-observer receive --socket "$BRIDGE/executor.sock" --output-dir "$HOST_RECEIPTS" \
  --client-pid "$CLIENT_PID" --client-start-ticks "$CLIENT_TICKS" --cgroup-id "$CGROUP" \
  --client-sha256 "$CODEX_SHA256" --observer-sha256 "$OBSERVER_SHA256" --peer-uid "$TASK_UID" --once

# Long-running daemon mode (omits --once and sets --timeout=0; see systemd unit template)
agentprov-codex-observer receive --socket "$BRIDGE/executor.sock" --output-dir "$HOST_RECEIPTS" \
  --client-pid "$CLIENT_PID" --client-start-ticks "$CLIENT_TICKS" --cgroup-id "$CGROUP" \
  --client-sha256 "$CODEX_SHA256" --observer-sha256 "$OBSERVER_SHA256" --peer-uid "$TASK_UID" --timeout=0
```

For production Linux/KVM hosts, see the reference systemd unit [deploy/kvm/agentprov-codex-observer.service](../deploy/kvm/agentprov-codex-observer.service). Before binding the socket, the receiver validates the socket parent directory's ownership and mode (rejecting group/world-writable or symlinked directories), cleans up stale `ModeSocket` files safely, applies `AT_SYMLINK_NOFOLLOW` ownership checks, and enforces a 30-second per-connection deadline.

In the TOML above, replace the two receipt-directory arguments with `"--receipt-socket", "/bridge/executor.sock"`. The host checks the socket peer and packet sender, live process generations, pinned images and direct parent, then saves `host.json` and `receipts.jsonl` together after the connection closes. A missing receiver leaves native commands running; it produces no confirmed host receipt.

For event lookup or `--store-evidence`, replace the manual `--receipts` and `--observer-instance` options with `--host-receipt-dir "$SAVED_DIRECTORY" --host-receipt-sha256 "$EXPECTED_HOST_JSON_SHA256"`. Obtain that digest from the operator. The reader checks both identities against kernel events and their exact parent link. Missing or conflicting generations remain unresolved, including during offline replay.

### Register once and share

To use the regular event lookup, repeat the complete command above with `--store-evidence` and record the returned `registration_ref`. You can now look up an event without supplying the receipt file:

```sh
agentprov telemetry correlations --run "$RUN" --event "$EVENT_ID" --json
```

The same evidence is returned by `GET /v1/telemetry/correlations?run=…&event=…`. Read `native_launch.tool_call_id` and `process_instance_id` for the call and physical execution; `native_launch.executor` lists the native handle and the dispatch and kernel records supporting the link. The event's original execution context is preserved.

A full signed forensic bundle carries the sealed metadata, not the sender's trust settings. After verifying and importing the bundle, the recipient sees `receiver_pin_required`. Confirm the complete registration digest independently with the operator, then approve that digest in the recipient's local store:

```sh
agentprov telemetry codex-execution accept --run "$RUN" --registration-ref "$EXPECTED_REF"
```

The lookup requires both the launch supported at registration and evidence still present in the recipient's store. Removing a competing record cannot add a launch. Later contradictory records can withdraw one; later effects of the same supported process can appear.

For new receipts, `shell_launch_basis` explains how the shell was identified. `kernel_arguments` uses the observed arguments. `accepted_direct_request_and_kernel_image` uses the pinned executor's accepted noninteractive start and the exact shell path installed in the child when the kernel supplied no arguments. The worker marker also commits to that path and the shell mode; the receipt does not store the command, working directory or environment. Partial or conflicting arguments do not qualify for this alternative. Use `--kernel-arguments-only` to require kernel argument evidence. Older receipts keep their original rule.

An imported exec event may display the executable path as its command when the sensor did not capture any arguments. New native imports label this display value `exec_arguments_source: image_display_fallback`. A historical one-argument record without the label is left as recorded.

When a captured shell argument ends at the sensor's byte limit, even the last space belongs to the evidence. The reader compares the stored text with the actual argument slots without trimming them. A supported launch can identify the shell and its call while the command body remains truncated; consult `argv_truncated` before quoting the command.

By default, up to four starts can run concurrently on dedicated workers. A slot becomes available after the matching start reply, exit and output closure. Late reads still reach the original worker while it stays within the retained finished-worker pool; once finished dedicated workers exceed `2 * limit`, the oldest finished workers are reaped automatically with an atomic guard to bound file descriptors and memory on long-lived sessions. For each worker the observer reserves space for the launch and a possible invalidation within the 64 KiB receipt packet and the reader's 128-record limit. Once this space runs out, further starts use the shared server. Excess concurrent starts, resumed sessions and non-execution requests also use that server.

Missing captures, conflicting dispatch, terminal reuse, input during execution or an unsealed receipt log leave ownership unresolved. Read-only checks and cleanup after exit preserve the launch. If termination races with exit, only a matching reply with `running: false` confirms that cleanup did not stop a running process. Keep the closed receipt file with the evidence: its checksum detects incomplete transfers, and the recipient configures trust separately. This lookup is local; recording without the adapter is unchanged.

### Follow a recorded file open

In the ARM64 host-receipt sample, two concurrent Codex calls opened `/work/note.txt`. An independent process accessed the same file. After importing the sample's signed bundle and approving its registration as above, query one of the recorded events:

```sh
agentprov telemetry correlations --run native-workers-host --event evt-cfbaff3cee00 --json
```

The event is a `file_open`. Its `native_launch` points to call `call_8fffd5dcae3e4c7783f0989181f63f0b` and kernel root event `evt-80601b536123`. The executor lists terminal handle `23482`, two dispatch records and five kernel records. Querying the other file open, `evt-aafb6a3a3d9d`, returns a different call and process generation for the same path. The two target opens were independently witnessed; none of the three external operations were attributed to either call. These event IDs belong to this sample. For a new recording, use its own run and event IDs.
