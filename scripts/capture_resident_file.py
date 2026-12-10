"""Capture only our own newly launched Linux process, in a fresh private directory."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import uuid

from accept_resident_ipc import encode, now, sha


def capture(out):
    out.mkdir(mode=0o700, exist_ok=False)
    exe = out / "worker"
    subprocess.run(["cc", "-std=c11", "-Wall", "-Werror", str(Path(__file__).parent / "testdata/resident_file_worker.c"),
                    "-o", exe, "-lcrypto"], check=True)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    run, session = "a2-" + uuid.uuid4().hex, "caller-" + uuid.uuid4().hex
    hooks, receipts = [], []
    trace = out / "syscalls"
    paths = [out / "dedicated.marker", out / "shared.marker"]
    with subprocess.Popen(["strace", "-ff", "-yy", "-s", "4096", "-o", trace, exe, *paths],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, env={"PATH": os.defpath, "LANG": "C"}) as proc:
        assert proc.stdout.readline() == b"ready\n"
        # The traced process is the tracer's direct child, not a PID reported on stdio.
        pid, = Path(f"/proc/{proc.pid}/task/{proc.pid}/children").read_text().split()
        stat = Path(f"/proc/{pid}/stat").read_text().strip()
        executor = f"linux:{boot}:{pid}:{stat.rsplit(')', 1)[1].split()[19]}"
        with (out / "sent.jsonl").open("xb") as tx, (out / "received.jsonl").open("xb") as rx:
            for size in (1, 2):
                pending = []
                for i in range(size):
                    key = uuid.uuid4().hex
                    frame = dict(id=key, jsonrpc="2.0", method="mark", params={})
                    raw = encode(frame)
                    hook = dict(session_id=session, tool_use_id=f"call-{size}-{i}", tool_name="ipc_mark")
                    hooks.append(dict(hook, hook_event_name="PreToolUse", _ts=now(), tool_input=frame))
                    pending.append((hook, key, sha(raw), now()))
                    tx.write(raw + b"\n")
                    proc.stdin.write(raw + b"\n")
                    proc.stdin.flush()
                for hook, key, digest, sent in pending:
                    reply = proc.stdout.readline()
                    rx.write(reply)
                    assert json.loads(reply) == dict(id=key, jsonrpc="2.0", result=True)
                    receipts.append(dict(schema="agentprov.resident_ipc_exchange/v1", run=run, session=session,
                                         call=hook["tool_use_id"], executor=executor, request_id=key,
                                         protocol="jsonrpc-stdio", request_sha256=digest, reply_sha256=sha(reply[:-1]),
                                         sent_at=sent, received_at=now()))
                    hooks.append(dict(hook, hook_event_name="PostToolUse", _ts=now(), tool_response=json.loads(reply)))
        proc.stdin.close()
        assert proc.wait(timeout=10) == 0
    parent = Path(f"{trace}.{pid}").read_text().splitlines()
    forks = [line for line in parent if re.fullmatch(r"clone\(.*\)\s+= [1-9][0-9]*", line)]
    assert len(forks) == 2
    pins = []
    for index, (fork, path) in enumerate(zip(forks, paths)):
        child = int(fork.split()[-1])
        lines = Path(f"{trace}.{child}").read_text().splitlines()
        pipe = next(re.search(r"pipe:\[\d+\]", line)[0] for line in lines if line.startswith("read("))
        writes = [line for line in parent if line.startswith("write(") and f"<{pipe}>" in line.split(",", 1)[0]]
        data = path.read_bytes()
        assert data == (receipts[0]["request_sha256"].encode() if index == 0 else b"a2-marker\n")
        created, = [line for line in parent[:parent.index(fork)] if line.startswith("pipe2(") and f"<{pipe}>" in line]
        assert all(parent.index(line) > parent.index(fork) for line in writes)
        proof = encode(dict(schema="agentprov.linux_pipe_write/v1", run=run, boot_id=boot, parent_stat=stat,
                            pipe2=created, fork=fork, child_pid=child, writes=writes, child_trace=lines,
                            file_sha256=sha(data), observed_at=now()))
        (out / f"witness-{index}.json").write_bytes(proof)
        for j in ([0] if index == 0 else [1, 2]):
            raw = encode(dict(receipts[j], linux_trace_sha256=sha(proof)))
            (out / f"receipt-{j}.json").write_bytes(raw)
            pins.append(sha(raw))
    (out / "hooks.jsonl").write_bytes(b"".join(encode(h) + b"\n" for h in hooks))
    (out / "observer.json").write_bytes(encode(dict(run=run, executor=executor, pins=pins, machine=platform.machine(),
        kernel=platform.release(), strace=subprocess.check_output(["strace", "-V"], text=True).splitlines()[0])))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out", type=Path)
    os.umask(0o077)
    capture(ap.parse_args().out.resolve())
