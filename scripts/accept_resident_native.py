"""A2 native smoke: one owned Chromium CDP pipe or one keyless local ipykernel.

Each invocation starts a new process and store. Only the actual native reply is
attributed. Hook-format records come from this controller, not a model.
"""
import argparse
import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import uuid

from accept_resident_ipc import encode, inspect_zip, now, sha


@contextmanager
def owned(argv, env, **kwargs):
    with open("process.log", "xb") as log:
        p = subprocess.Popen(argv, env=env, stdout=log, stderr=log, **kwargs)
        try:
            yield p
        finally:
            p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()


def browser(env, executable):
    # The child remaps two inherited pipe ends to Chrome's CDP fds 3 and 4.
    # Use a separate exec trampoline instead of changing the parent's fds.
    r, tx = os.pipe()
    rx, w = os.pipe()
    trampoline = ("import os,sys; r,w=map(int,sys.argv[1:3]); "
                  "a,b=os.dup(r),os.dup(w);os.dup2(a,3);os.dup2(b,4);"
                  "os.execv(sys.argv[3],sys.argv[3:])")
    argv = [sys.executable, "-c", trampoline, str(r), str(w), executable, "--headless",
            "--remote-debugging-pipe", "--no-first-run", "--disable-sync", "--disable-background-networking",
            "--use-mock-keychain", "--user-data-dir=" + str(Path("profile").absolute()), "about:blank"]
    with owned(argv, env, pass_fds=(r,w)) as proc, os.fdopen(tx, "wb", buffering=0) as writer, os.fdopen(rx, "rb", buffering=0) as reader:
        os.close(r)
        os.close(w)
        req = encode({"id": 1, "method": "Browser.getVersion"})
        sent = now()
        writer.write(req + b"\0")
        buf = b""
        while b"\0" not in buf:
            assert select.select([reader], [], [], 20)[0], "Chrome CDP timeout"
            part = reader.read(65536)
            assert part and len(buf) < 65536, "missing CDP reply"
            buf += part
        at = now()
        reply = buf.split(b"\0", 1)[0]
        Path("request.wire").write_bytes(req + b"\0")
        Path("response.wire").write_bytes(buf)
        value = json.loads(reply)
        assert value["id"] == 1 and "Chrome/" in value["result"]["product"]
        return proc.pid, "1", sent, at, req, reply, value["result"]["product"]


def notebook(env):
    import zmq
    from importlib.metadata import version
    cfg = dict(transport="ipc", ip="kernel", shell_port=1, iopub_port=2, stdin_port=3,
               control_port=4, hb_port=5, key="", signature_scheme="hmac-sha256")
    Path("local-kernel.json").write_bytes(encode(cfg))
    session, msg = uuid.uuid4().hex, uuid.uuid4().hex
    header = dict(msg_type="execute_request", msg_id=msg, session=session, username="a2", date=now(), version="5.3")
    content = dict(code="a2_value = 6 * 7", silent=False, store_history=False, allow_stdin=False,
                   user_expressions={"answer": "a2_value"}, stop_on_error=True)
    frames = [b"<IDS|MSG>", b"", encode(header), b"{}", b"{}", encode(content)]
    # The protocol has four JSON frames. Keep the exact multipart bytes as
    # base64 and hash the declared, reproducible projection for comparison.
    def save(name, parts):
        Path(name + ".multipart.json").write_bytes(encode([base64.b64encode(b).decode() for b in parts]))
        return encode(dict(zip(("header","parent_header","metadata","content"), map(json.loads, parts[-4:]), strict=True)))
    req = save("request", frames)
    with owned([sys.executable, "-m", "ipykernel_launcher", "-f", "local-kernel.json",
                "--HistoryManager.hist_file=:memory:"], env) as proc, zmq.Context() as ctx, ctx.socket(zmq.DEALER) as sock:
        sock.linger = 0
        sock.connect("ipc://kernel-1")
        sent = now()
        sock.send_multipart(frames)
        assert sock.poll(30000), "kernel reply timeout"
        incoming = sock.recv_multipart()
        at = now()
        assert incoming[:2] == [b"<IDS|MSG>", b""] and len(incoming)==6
        reply = save("response", incoming)
        value = json.loads(reply)
        assert value["header"]["msg_type"] == "execute_reply" and value["parent_header"] == header
        assert value["content"]["user_expressions"]["answer"]["data"]["text/plain"] == "42"
        return proc.pid, session + ":" + msg, sent, at, req, reply, "ipykernel " + version("ipykernel")


def accept(mode, binary, out, chrome):
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    os.chdir(out)
    env = {"PATH": os.defpath, "HOME": str(out), "TMPDIR": str(out), "AGENTPROV_DAEMON_URL": ""}
    run, session, call = "a2-" + uuid.uuid4().hex, "s-" + uuid.uuid4().hex, "c-" + uuid.uuid4().hex
    lifetime = uuid.uuid4().hex
    start = now()
    pid, key, sent, at, req, reply, runtime = browser(env, chrome) if mode=="cdp-pipe" else notebook(env)
    hook = dict(session_id=session, tool_use_id=call, tool_name="resident_exchange")
    Path("caller.jsonl").write_bytes(encode(dict(hook, hook_event_name="PreToolUse", _ts=start, tool_input=req.decode())) + b"\n" +
                                     encode(dict(hook, hook_event_name="PostToolUse", _ts=now(), tool_response=reply.decode())) + b"\n")
    observation = encode(dict(schema="agentprov.resident_ipc_exchange/v1", protocol=mode, run=run,
                              session=session, call=call, executor=f"{mode}-{pid}-{lifetime}",
                              request_id=key, sent_at=sent, received_at=at, request_sha256=sha(req), reply_sha256=sha(reply)))
    pin = sha(observation)
    Path("observer.json").write_bytes(observation)
    Path("observer.sha256").write_text(pin + "\n")

    def cli(name, *args, structured=True):
        p = subprocess.run([str(binary), "--lang", "en", "--data-dir", "store", *args], env=env,
                           capture_output=True, timeout=90)
        Path(name + ".stdout").write_bytes(p.stdout)
        Path(name + ".stderr").write_bytes(p.stderr)
        assert p.returncode == 0, (name, p.stderr.decode()[-1000:])
        return json.loads(p.stdout) if structured else None
    cli("import", "context", "import", "--run", run, "--harness", "claude", "--file", str(out / "caller.jsonl"))
    cli("project", "context", "project", "--run", run)
    event = cli("approve", "telemetry", "resident-ipc", "--run", run, "--observation", "observer.json", "--observer-sha256", pin)["event_id"]
    a = cli("query", "telemetry", "correlations", "--run", run, "--event", event, "--json")["correlations"][0]["attribution"]
    assert a["grade"]=="bound" and a["hops"][0]["invocation"]=="rpc" and a["hops"][0]["origin"]=="executor_attested"
    reqid = next(e["id"] for e in cli("entries","context","list","--run",run)["entries"] if e["kind"]=="tool_call")
    result = dict(run=run, event=event, protocol=mode, runtime=runtime, pid=pid, observer_sha256=pin,
                  binary_sha256=sha(binary.read_bytes()))
    for label, args in [("full", []), ("partial", ["--exclude-record","entry/"+reqid])]:
        path = out / (label+".zip")
        cli(label,"dashboard","export","--run",run,"--output",str(path),*args,structured=False)
        grades, edges = inspect_zip(path, [event])
        assert grades == {event:"unknown" if args else "bound"} and edges == ([] if args else [event]), (grades, edges)
        result[label] = dict(grades=grades, edges=edges, zip_sha256=sha(path.read_bytes()))
    Path("result.json").write_text(json.dumps(result, indent=2)+"\n")
    print(out/"result.json")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol", choices=["cdp-pipe","jupyter-shell"], required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--chrome", default="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    args = parser.parse_args()
    os.umask(0o077)
    accept(args.protocol,args.binary.resolve(strict=True),args.out.resolve(),args.chrome)
