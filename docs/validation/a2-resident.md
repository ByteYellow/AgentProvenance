# A2: local resident request attribution

A checked transport edge binds one tool invocation to **one observed transport reply**.
It does not bind other operations performed by the resident process. The
independent observer is the controlled caller that owns the pipe or private
kernel connection. Its generation identifies that transport lifetime, not a PID
recovered from an imported transcript.
The Linux file-write route below adds a separate edge for an independently
observed OS effect.

1. Retain the caller's request and result in context and run `context project`.
2. At the transport boundary record the run, native session and call, generation,
   protocol request ID, send/receive times, and both frame digests. Keep the raw
   frames locally. For stdio/CDP hash JSON bytes without the delimiter. For
   Jupyter hash the four-field JSON projection produced by the native acceptance
   script; it also saves the original multipart bytes losslessly.
3. Supply the observation and its **separately trusted receiver digest** to
   `telemetry resident-ipc --run RUN --observation FILE --observer-sha256 DIGEST`.
   The authority is the operator's approval of the receiver observation. A
   digest copied from an untrusted submission is not an independent pin.
4. Read `telemetry correlations --run RUN --event EVENT --json`. The two hops
   cover dispatch and receipt. Both retained CAS bodies, their current-run
   declarations, the projected tool node, local approval, timing and the native
   request identity are checked. The event and edge are written atomically.

The supported routes are JSON-RPC with a string ID on private stdio, a positive
integer command ID on the root CDP pipe (no target session), and Jupyter shell
`execute_request`/`execute_reply` with the originating session and message ID.
IOPub messages, CDP notifications, other targets and unrelated syscalls are
outside the checked relation. The old kernel-window path stays inferred for
one plausible call and abstains on overlap, even with a matching transcript token.

The offline ZIP contains a **projection computed at export time**. The exporter
checks the selected evidence again. Omit a required frame and the checked edge
disappears. Local approvals do not travel in forensics bundles; with overlapping
retained request windows an unapproved receiver can report ambiguity.

## Real acceptance on macOS ARM64

The three commands below launch distinct workers. The scripts generate new IDs
and require a fresh output directory. Their caller log uses a hook-compatible
format; no external model or agent is involved.

```sh
go build -o output/a2-v30-agentprov ./cmd/agentprov
python3 scripts/accept_resident_ipc.py --binary output/a2-v30-agentprov --seed-v29 output/a2-v29-agentprov --out output/a2-repeat-ipc
python3 scripts/accept_resident_native.py --binary output/a2-v30-agentprov --protocol cdp-pipe --out output/a2-repeat-cdp
output/a2-notebook-env/bin/python scripts/accept_resident_native.py --binary output/a2-v30-agentprov --protocol jupyter-shell --out output/a2-repeat-jupyter
```

For the upgrade case, build the seed CLI from branch ancestor `b7c798b`
(schema 29, no resident pin table). The seed CLI is used only for context import
and projection. SQLite inspection is read-only. The **new CLI** initializes
the populated store and does the rest of the acceptance. The notebook runner
needs `ipykernel==6.29.5` and `jupyter-client==8.6.3`; it uses a new private
IPC directory and a keyless test kernel. Chrome uses a fresh profile.

- Upgrade and reversed concurrent IPC replies (`output/a2-v30-ipc/result.json`):
  two calls, four entries, six existing graph edges and 22 CAS objects unchanged
  across v29 to v30. Both replies bound. Excluding the first call's result
  downgraded only that reply. Wrong pin, swapped reply and background
  notification were rejected. Fresh unapproved import: late reply unknown,
  overlapping reply ambiguous.
- Chrome root CDP pipe (`output/a2-v30-cdp/result.json`):
  a real `Browser.getVersion` reply from Chrome 155.0.8059.85. Full ZIP:
  bound, one edge. Omit the request: unknown, zero edges.
- Jupyter shell (`output/a2-v30-jupyter/result.json`):
  ipykernel 6.29.5 executed `6 * 7`; the shell reply returned `42`. Full ZIP:
  bound, one edge. Omit the request: unknown, zero edges.

Read the fresh run with `cat output/a2-repeat-{ipc,cdp,jupyter}/result.json`
in a shell with brace expansion. Output is local and untracked. Each directory retains
the receiver inputs, original frames, CLI output and both ZIPs. The scripts
decode the actual zipped event pages and graph indexes for their assertions.
No historical release archive, attestation, or signing key is needed.

## Linux ARM64: IPC to a file write

This fourth route is an OS effect. The receiver launches a controlled resident
stdio executor under unprivileged `strace -ff -yy -s 4096`. The receiver reads
the traced parent's boot ID, PID and process start ticks from procfs. The
parent forks a child and writes the SHA-256 of each original request frame to
a private packet pipe. The witness retains the kernel pipe creation, fork
return, parent writes and complete child trace. The child reads from the
same pipe inode, creates a new file, writes on the installed FD, closes it
and exits. The receiver reads the file back and checks its contents.
`observed_at` is the time of observation, not a dispatch join key.

Use the existing receiver approval with `--linux-trace WITNESS`. Its separately
pinned receipt commits to the exact witness bytes. The checked paths are the
one- and two-packet forked workers in this capture profile; an unsupported
syscall sequence or incomplete child lifetime is rejected. Query and replay
check the current raw frames, pin, native handoff, FD, byte counts, file digest
and portable effect fields. Three hops for the dedicated job are **bound,
verified, verified**. For two pending requests consumed by one child before
one write, the effect is observed but the call is **ambiguous**; there is no
call-to-effect edge.

From this checkout on Linux ARM64 with Go, Python 3, a C compiler, OpenSSL
development headers and strace (or copy the cross-built CLI and the three
Python scripts plus the C fixture into a private lab directory):

```sh
mkdir -p output
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o output/a2-os-linux-arm64 ./cmd/agentprov
python3 scripts/capture_resident_file.py output/a2-linux-repeat-capture
python3 scripts/accept_resident_file.py --binary output/a2-os-linux-arm64 \
  --capture output/a2-linux-repeat-capture --out output/a2-linux-repeat
cat output/a2-linux-repeat/result.json
```

The capture and verification directories must be fresh. In the Linux ARM64
acceptance of the CLI built from commit `39f4521`, child PID 4176497 consumed
one packet from pipe inode 22835354 and wrote 64 bytes to the new file. PID
4176498 consumed two packets on inode 22833013 and wrote one shared marker.
The full ZIP had one OS-effect edge; its SHA-256 was
`25f14fff0f03c72a05d1c6ae0089f68688deee91480e9aaf70357ae15486de11`.
Inspect the local result with `cat output/a2-39f4521-verified/result.json`
and `cat output/a2-39f4521-capture/syscalls.*`. The manifest contains digests
of the actual traces, marker files, receiver records, CLI and ZIPs. The six
ZIPs cover full, missing witness, missing dispatch, missing competing result,
unapproved signed import, and re-approved signed import. The recipient verifies
the test bundle signature against the test public key, starts with no local
approvals, and re-admits records read from the recipient database using the
separate receiver pins. The test-only private key is temporary. All run JSON,
original frames, signed artifact, traces and replay ZIPs stay in local output.

## Linux ARM64: Jupyter shell to a file write

For synchronous cells in a controlled ipykernel, a kernel adapter reads the
actual shell parent and hashes the code passed to `do_execute`. Independent
`strace -ff -yy` records both adapter markers on the same kernel thread, the
exclusive creation of a file, the complete write and successful close on the
same descriptor. The observer independently reads back the written file.
The join uses the shell identity, code digest and boot/PID/start ticks.

Run in a private Linux ARM64 directory with `strace` and ipykernel 6.29.5:

```sh
python3 -B scripts/accept_resident_jupyter.py --binary "$AGENTPROV" --out "$NEW_OUT"
```

The fixture has two requests outstanding before the first returns. Each
foreground write binds to its own request; a simultaneous background thread
write stays in the raw trace. The fixture rejects crossed receipts and
checks the queried attribution and full and selectively exported ZIPs.
Use `--capture` and `--capture-sha256` to recheck the same raw capture.
Keep the raw trace and multipart messages in the private output directory.

## Linux ARM64: Chromium download publication

For an owned Chromium CDP pipe, the receiver gives each download a dedicated
target and unique navigation URL. It pins the exact `Page.navigate` frames, the
browser's `allowAndName` setting and download lifecycle, and an independent
Linux `strace` record of the successful `renameat` in the browser process.
The join checks the session and command, URL, frame, GUID, destination, byte
count and process generation. The resulting `resident_file_publish` event
describes publication of the downloaded file, not the content-write syscall.

The fixture starts two navigations concurrently and a third page download
without a tool call. It checks independent file readback and records the
actual browser TGID and worker TID. Background effects have no tool edge.
Wrong frame or file evidence is rejected; omitting one request or trace in a
selected ZIP downgrades only its own publication.

Use the ARM64 lab's existing Chromium AppArmor profile and keep the browser
sandbox on. The supervisor needs a fresh cgroup, a private writable scratch
directory and a network namespace with only loopback. The capture driver pins
the tested Chromium image and writes the observation privately.

```sh
python3 -B scripts/capture_resident_browser.py --chromium "$CHROMIUM" \
  --cgroup "$TEST_CGROUP" --out "$CAPTURE"
python3 -B scripts/accept_resident_browser.py --capture "$CAPTURE" \
  --capture-sha256 "$MANIFEST_SHA256" --binary "$AGENTPROV" --out "$NEW_OUT"
```

The first command is run by the lab supervisor in the isolated namespace. The
second consumes the sealed capture and can run without a browser or network.
Record the digest of `SHA256SUMS` separately at capture time. This route
covers dedicated download navigations. General clicks, shared target work and
browser network activity still require their own operation-level evidence.
