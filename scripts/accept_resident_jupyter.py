"""A2: two in-flight shell requests, two foreground OS writes, one background control.

On the authorized Linux guest use the notebook venv's Python to run this file
with --binary CLI --out NEW_DIRECTORY. Requires strace and no daemon or key.
The private capture survives CLI failures. To recheck it, use --capture DIR
and --capture-sha256 with the digest printed by the original receiver.
"""
import argparse
import base64
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import threading
import uuid

sys.dont_write_bytecode = True
from accept_resident_ipc import encode, inspect_zip, now, sha


def require(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def kernel():
    from ipykernel.ipkernel import IPythonKernel
    from ipykernel.kernelapp import IPKernelApp

    marker_fd = int(os.environ.pop("APJ_MARKER_FD"))

    class ObservedKernel(IPythonKernel):
        async def do_execute(self, code, **kwargs):
            parent = self.get_parent("shell")
            h = parent["header"]
            require(h["msg_type"] == "execute_request" and parent["content"]["code"] == code
                    and threading.get_native_id() == os.getpid(), "unexpected shell execution context")
            suffix = f'{h["session"]}:{h["msg_id"]}:{sha(code.encode("utf-8"))}'

            def mark(phase):
                data = f"APJ1:{phase}:{suffix}".encode("ascii")
                require(os.write(marker_fd, data) == len(data), "short adapter marker")

            mark("begin")
            try:
                return await super().do_execute(code=code, **kwargs)
            finally:
                mark("end")

    IPKernelApp.launch_instance(kernel_class=ObservedKernel, argv=[
        "-f", str(Path("connection.json").resolve()), "--HistoryManager.hist_file=:memory:"])


def make_jobs(root):
    def file_write(path, data):
        return (f"fd = os.open({str(path)!r}, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC, 0o600)\n"
                f"try:\n    assert os.write(fd, {data!r}) == {len(data)}\nfinally:\n    os.close(fd)\n")

    jobs = {k: dict(path=str(root / (k+".marker")), data=uuid.uuid4().hex) for k in ("a", "b", "bg")}
    writes = {k: file_write(v["path"], v["data"].encode("ascii")) for k, v in jobs.items()}
    bg_code = "".join("    "+s for s in writes["bg"].splitlines(keepends=True))
    jobs["a"]["code"] = ("import os, threading\n"
                         "assert os.read(int(os.environ['APJ_GATE_FD']), 1) == b'G'\n"
                         "go_bg = threading.Event()\ndef bg():\n    if not go_bg.wait(30): return\n"
                         + bg_code + "bg_thread = threading.Thread(target=bg, daemon=True)\n"
                         "bg_thread.start()\n" + writes["a"])
    jobs["b"]["code"] = ("go_bg.set()\nbg_thread.join(30)\nassert not bg_thread.is_alive()\n" + writes["b"])
    for k in ("a", "b"):
        jobs[k]["header"] = dict(msg_type="execute_request", msg_id=uuid.uuid4().hex, session=uuid.uuid4().hex,
                                 username="a2", date=now(), version="5.3")
    return jobs


def multipart(root, name, parts):
    (root / (name+".multipart.json")).write_bytes(encode([base64.b64encode(p).decode("ascii") for p in parts]))
    require(len(parts) == 6 and list(parts[:2]) == [b"<IDS|MSG>", b""], "unexpected keyless shell envelope")
    return encode(dict(zip(("header", "parent_header", "metadata", "content"), map(json.loads, parts[2:]), strict=True)))


def marker(job, phase):
    h = job["header"]
    return f'APJ1:{phase}:{h["session"]}:{h["msg_id"]}:{sha(job["code"].encode("utf-8"))}'


@contextmanager
def traced_kernel(root, env, marker_fd, gate_fd):
    with (root/"kernel.log").open("xb") as log:
        tracer = subprocess.Popen(["strace", "-ff", "-yy", "-s", "4096", "-o", "syscalls",
                                   sys.executable, "-B", str(Path(__file__).resolve()), "--kernel"],
                                  cwd=root, env=dict(env, APJ_MARKER_FD=str(marker_fd), APJ_GATE_FD=str(gate_fd)),
                                  start_new_session=True, pass_fds=(marker_fd, gate_fd),
                                  stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        try:
            yield tracer
        finally:
            # Only our new process group. Normal completion below waits for
            # the tracee first, so strace flushes before projection.
            if tracer.poll() is None:
                try:
                    os.killpg(tracer.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                tracer.wait(timeout=10)


def capture(root, run, env):
    import zmq
    from importlib.metadata import version

    require(sys.platform == "linux", "capture needs the Linux guest")
    require(re.fullmatch(r"/[A-Za-z0-9._/-]+", str(root)), "use a simple absolute path for strace -yy")
    require(len(os.fsencode(root / "shell-1")) <= 107, "use a shorter --out for Linux AF_UNIX")
    root.mkdir(mode=0o700)
    cfg = dict(transport="ipc", ip="shell", shell_port=1, iopub_port=2, stdin_port=3,
               control_port=4, hb_port=5, key="", signature_scheme="hmac-sha256")
    (root/"connection.json").write_bytes(encode(cfg))
    jobs = make_jobs(root)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    with ExitStack() as stack:
        mr, mw = os.pipe()
        gr, gw = os.pipe()
        for fd in (mr, mw, gr, gw):
            stack.callback(os.close, fd)
        inode = os.fstat(mw).st_ino
        tracer = stack.enter_context(traced_kernel(root, env, mw, gr))
        ctx = stack.enter_context(zmq.Context())
        sockets = {}
        for k in ("a", "b"):
            s = stack.enter_context(ctx.socket(zmq.DEALER))
            s.linger, s.immediate, s.sndtimeo, s.rcvtimeo = 0, 1, 60000, 60000
            s.connect("ipc://"+str(root/"shell-1"))
            sockets[k] = s
        hooks = stack.enter_context((root/"caller.jsonl").open("xb"))

        def hook(k, kind, field, wire):
            entry = dict(session_id=jobs[k]["header"]["session"], tool_use_id="call-"+k, tool_name="jupyter_write",
                         hook_event_name=kind, _ts=now(), **{field: wire.decode()})
            hooks.write(encode(entry)+b"\n")
            hooks.flush()

        for k in ("a", "b"):
            j = jobs[k]
            content = dict(code=j["code"], silent=False, store_history=False, allow_stdin=False,
                           user_expressions={}, stop_on_error=True)
            parts = [b"<IDS|MSG>", b"", encode(j["header"]), b"{}", b"{}", encode(content)]
            wire = multipart(root, "request-"+k, parts)
            hook(k, "PreToolUse", "tool_input", wire)
            j["sent_at"], j["request_sha256"] = now(), sha(wire)
            sockets[k].send_multipart(parts)
            if k == "a":
                require(select.select([mr], [], [], 60)[0], "A did not enter do_execute; see kernel.log")
                require(os.read(mr, 4096) == marker(j, "begin").encode(), "wrong first kernel marker")
                children = Path(f"/proc/{tracer.pid}/task/{tracer.pid}/children").read_text().split()
                require(len(children) == 1, "expected one traced kernel process")
                pid = int(children[0])
                pidfd = os.pidfd_open(pid)
                stack.callback(os.close, pidfd)
                stat = Path(f"/proc/{pid}/stat").read_text().strip()
                fields = stat.rsplit(")", 1)[1].split()
                require(int(fields[1]) == tracer.pid, "shell marker is not from the owned kernel")
                executor = f"linux:{boot}:{pid}:{fields[19]}"
        require(os.write(gw, b"G") == 1, "gate release failed")
        for k in ("a", "b"):
            parts = sockets[k].recv_multipart()
            j = jobs[k]
            j["received_at"] = now()
            wire = multipart(root, "reply-"+k, parts)
            reply = json.loads(wire)
            require(reply["parent_header"] == j["header"] and reply["header"]["msg_type"] == "execute_reply"
                    and reply["content"]["status"] == "ok", f"wrong/failed reply {k}; inspect saved multipart")
            j["reply_sha256"] = sha(wire)
            hook(k, "PostToolUse", "tool_response", wire)
        signal.pidfd_send_signal(pidfd, signal.SIGTERM)
        require(tracer.wait(timeout=15) in (0, -signal.SIGTERM, 128+signal.SIGTERM), "unexpected strace exit")

    projected, bg = project(root, pid, mw, inode, jobs)
    pins = {}
    for k in ("a", "b"):
        j = jobs[k]
        proof = encode(dict(schema="agentprov.linux_jupyter_write/v1", run=run, boot_id=boot,
                            kernel_stat=stat, tid=pid, observed_at=now(),
                            file_sha256=sha(Path(j["path"]).read_bytes()), trace=projected[k]))
        (root/("trace-"+k+".json")).write_bytes(proof)
        receipt = encode(dict(schema="agentprov.resident_ipc_exchange/v1", protocol="jupyter-shell", run=run,
                              session=j["header"]["session"], call="call-"+k, executor=executor,
                              request_id=j["header"]["session"]+":"+j["header"]["msg_id"],
                              linux_trace_sha256=sha(proof), **{v:j[v] for v in
                              ("request_sha256", "reply_sha256", "sent_at", "received_at")}))
        (root/("receipt-"+k+".json")).write_bytes(receipt)
        pins[k] = sha(receipt)
    files = {p.name: file_sha(p) for pattern in ("syscalls.[0-9]*", "*.multipart.json", "*.marker",
                                                 "caller.jsonl", "trace-?.json", "receipt-?.json")
             for p in root.glob(pattern)}
    manifest = encode(dict(run=run, executor=executor, pid=pid, pins=pins, files=files, python=sys.executable,
                           ipykernel=version("ipykernel"), pyzmq=version("pyzmq"), kernel=os.uname().release,
                           adapter_sha256=file_sha(Path(__file__)), background=bg, marker_fd=mw, pipe_inode=inode))
    (root/"observer.json").write_bytes(manifest)
    pin = sha(manifest)
    print(f"capture: {root}\nreceiver SHA-256: {pin}", file=sys.stderr, flush=True)
    return pin


def file_sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def project(root, pid, marker_fd, inode, jobs):
    # Index only syscall arguments for the three owned files. Trace lines
    # mentioning a filename inside Python source or ZMQ frames are not opens.
    paths = {k: re.escape(j["path"]) for k, j in jobs.items()}
    markers, effects = [], {k: [] for k in jobs}
    prefix = f"write({marker_fd}<pipe:[{inode}]>, "
    for path in sorted(root.glob("syscalls.[0-9]*")):
        tid = int(path.suffix[1:])
        with path.open(encoding="utf-8", errors="surrogateescape") as raw:
            for i, line in enumerate(raw):
                line = line.removesuffix("\n")
                if line.startswith(prefix):
                    markers.append((tid, i, line))
                elif line.startswith(("openat(", "write(", "close(")):
                    for k, p in paths.items():
                        if re.match(r'^openat\(AT_FDCWD(?:<[^>]*>)?, "'+p+r'",|^(?:write|close)\(\d+<'+p+r'>', line):
                            effects[k].append((tid, i, line))
    require(len(markers) == 4 and all(t == pid for t, _, _ in markers), "unexpected adapter writers/markers")
    for (_, _, line), (k, phase) in zip(markers, (("a","begin"), ("a","end"), ("b","begin"), ("b","end")), strict=True):
        token = marker(jobs[k], phase)
        call = prefix + f'"{token}", {len(token)})'
        require(re.fullmatch(re.escape(call)+r"\s+= "+str(len(token)), line), "wrong, truncated or interleaved marker")
    projected, bg = {}, {}
    for k, rows in effects.items():
        j = jobs[k]
        p, data = paths[k], j["data"]
        require(len(rows) == 3 and len({t for t, _, _ in rows}) == 1, f"{k}: file has missing/extra writers or calls")
        tid = rows[0][0]
        op, wr, cl = [s for _, _, s in rows]
        m = re.fullmatch(r'openat\(AT_FDCWD<[^>]+>, "'+p+r'", O_WRONLY\|O_CREAT\|O_EXCL\|O_CLOEXEC, 0600\)\s+= (\d+)<'+p+'>', op)
        require(m, f"{k}: expected successful exclusive openat: {op}")
        fd = m[1]+"<"+j["path"]+">"
        require(re.fullmatch(re.escape(f'write({fd}, "{data}", {len(data)})')+r"\s+= "+str(len(data)), wr)
                and re.fullmatch(re.escape(f"close({fd})")+r"\s+= 0", cl), f"{k}: write/close mismatch")
        require(Path(j["path"]).read_bytes() == data.encode(), f"{k}: independent file readback mismatch")
        if k == "bg":
            require(tid != pid, "background effect on shell thread")
            bg = dict(tid=tid, raw_file=f"syscalls.{tid}", lines=[i+1 for _, i, _ in rows],
                      file_sha256=sha(data.encode()))
        else:
            start, end = markers[:2] if k == "a" else markers[2:]
            require(tid == pid and start[1] < rows[0][1] < rows[2][1] < end[1], f"{k}: wrong dispatch/TID")
            projected[k] = [start[2], op, wr, cl, end[2]]
    return projected, bg


def verify(binary, root, out, env, pin):
    manifest = (root/"observer.json").read_bytes()
    require(sha(manifest) == pin, "capture differs from separately retained receiver digest")
    obs = json.loads(manifest)
    for name, digest in obs["files"].items():
        path = root / name
        require(name == path.name and not path.is_symlink() and path.is_file()
                and file_sha(path) == digest, f"capture artifact changed: {name}")
    run = obs["run"]

    def cli(label, *args, bad=False, structured=True):
        p = subprocess.run([binary, "--lang", "en", "--data-dir", out/"store", *map(str,args)],
                           env=env, capture_output=True, timeout=120)
        (out/(label+".stdout")).write_bytes(p.stdout)
        (out/(label+".stderr")).write_bytes(p.stderr)
        require((p.returncode != 0) == bad, (label, p.stderr.decode(errors="replace")[-1200:]))
        if structured and not bad:
            return json.loads(p.stdout)

    # Context import expects a single source session. Split the verified hook
    # log by native session, keeping both sessions in the same run.
    records = (root/"caller.jsonl").read_bytes().splitlines(keepends=True)
    for k in ("a", "b"):
        session = json.loads((root/f"receipt-{k}.json").read_bytes())["session"]
        source = out/f"caller-{k}.jsonl"
        source.write_bytes(b"".join(row for row in records if json.loads(row)["session_id"] == session))
        cli("import-"+k, "context", "import", "--run", run, "--harness", "claude", "--session", session, "--file", source)
    cli("project", "context", "project", "--run", run)
    entries = cli("entries", "context", "list", "--run", run)["entries"]
    calls = {e["tool_call_id"]: e for e in entries if e["kind"] == "tool_call"}
    ids = {}
    for k in ("a", "b"):
        witness, receipt = root/f"trace-{k}.json", root/f"receipt-{k}.json"
        admission = ["telemetry", "resident-ipc", "--run", run]
        if k == "a":
            # Re-pin a deliberately crossed pair so failure must be deeper
            # than checking that --linux-trace matches the supplied digest.
            other = root/"trace-b.json"
            wrong = encode(dict(json.loads(receipt.read_bytes()), linux_trace_sha256=sha(other.read_bytes())))
            (out/"wrong-pair.json").write_bytes(wrong)
            cli("wrong-pair", *admission, "--observation", out/"wrong-pair.json", "--observer-sha256",
                sha(wrong), "--linux-trace", other, bad=True)
        approved = cli("approve-"+k, *admission, "--observation", receipt, "--observer-sha256",
                       obs["pins"][k], "--linux-trace", witness)
        event = ids[k] = approved["effect_id"]
        report = cli("query-"+k,"telemetry","correlations","--run",run,"--event",event,"--json")["correlations"]
        require(len(report)==1 and report[0]["event"]["id"]==event, "wrong effect in query")
        a = report[0]["attribution"]
        entry = calls["call-"+k]
        links = cli("links-"+k, "context", "links", "--run", run, "--entry", entry["id"])["links"]
        node, = [link["node_id"] for link in links if link["relation"] == "context_tool_call"]
        first, last = a["hops"][0], a["hops"][-1]
        require(a["grade"] == "bound" and first["from"] == "tool/"+node
                and entry["object_hash"] in first["evidence_refs"] and approved["event_id"] in first["evidence_refs"]
                and last["origin"] == "independently_witnessed" and last["grade"] == "verified"
                and last["rule_version"] == "agentprov.linux_jupyter_write/v1"
                and report[0]["raw_identity"]["pid"] == obs["pid"],
                f"{k}: missing specific dispatch or independently witnessed effect")
    require(ids["a"] != ids["b"], "foreground effects merged")
    result = {}
    for label, omitted in (("full", None), ("no-a", "a"), ("no-b", "b"), ("no-trace-a", "a")):
        dest = out/(label+".zip")
        select_args = ["--exclude-record","entry/"+calls["call-"+omitted]["id"]] if omitted else []
        if label == "no-trace-a":
            select_args = ["--exclude-record", "3/resident_pipe_trace-"+sha((root/"trace-a.json").read_bytes())]
        cli("export-"+label,"dashboard","export","--run",run,"--output",dest,*select_args,structured=False)
        grades, edges = inspect_zip(dest, ids.values(), "resident_os_effect")
        expected = {v: "unknown" if k==omitted else "bound" for k,v in ids.items()}
        require(grades==expected and edges==sorted(v for k,v in ids.items() if k!=omitted), (label,grades,edges))
        result[label] = dict(grades=grades, edges=edges, zip_sha256=sha(dest.read_bytes()))
    (out/"result.json").write_bytes(encode(dict(**obs, effects=ids, replay=result, observer_sha256=pin,
                                               binary_sha256=file_sha(binary))))
    print(out/"result.json")


def main():
    if sys.argv[1:] == ["--kernel"]:
        kernel()
        return
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--binary", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--capture", type=Path, help="reuse a previously captured private fixture (no new kernel)")
    ap.add_argument("--capture-sha256", help="separately retained receiver SHA-256; required with --capture")
    args = ap.parse_args()
    if bool(args.capture) != bool(args.capture_sha256):
        ap.error("--capture and --capture-sha256 must be supplied together")
    require(__debug__, "run without -O: shared ZIP helper uses assertions")
    os.umask(0o077)
    out, binary = args.out.resolve(), args.binary.resolve(strict=True)
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    root = args.capture.resolve(strict=True) if args.capture else out/"capture"
    env = dict(PATH=os.defpath, HOME=str(out), TMPDIR=str(out), LANG="C.UTF-8",
               PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1", AGENTPROV_DAEMON_URL="")
    pin = args.capture_sha256 if args.capture else capture(root, "a2-"+uuid.uuid4().hex, env)
    verify(binary, root, out, env, pin)


if __name__ == "__main__":
    main()
