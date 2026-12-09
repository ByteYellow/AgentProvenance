"""Capture a private, loopback-only Chromium download experiment on Linux ARM64.

Run as root inside an isolated net/mount namespace with a fresh, dedicated
cgroup and bounded writable tmpfs. Only Chromium runs under the guest user.
Outputs are raw capture and a report for a separate offline verifier.
"""
import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import re
import select
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid


CHROME_SHA = "3818624ec1ee6760b7b0bf852d9b8ca5e70e089e55feb4c74f7591aadb1a05db"
GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
DOWNLOADS = ("a", "b", "background")
CAPTURE_BASE = frozenset(("result.json", "sent.cdp", "received.cdp", *(n+".readback" for n in DOWNLOADS)))
RENAME_FILE = re.compile(r"rename\.[1-9][0-9]{0,9}")


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def capture_file_names(result):
    """An exact file set, derived from actual strace writers, not a directory glob."""
    renames = result["renames"]
    check(set(renames) == set(DOWNLOADS), "expected A/B and background rename records")
    names = set(CAPTURE_BASE)
    for rows in renames.values():
        check(len(rows) == 1, "expected exactly one registered rename per download")
        item = rows[0]
        name = f'rename.{item["tid"]}'
        check(RENAME_FILE.fullmatch(name) and item["raw"] == name, "wrong registered strace file")
        names.add(name)
    return names


def seal_capture(out, result):
    manifest = "".join(f"{sha(out/name)}  {name}\n" for name in sorted(capture_file_names(result))).encode("ascii")
    digest = hashlib.sha256(manifest).hexdigest()
    with (out/"SHA256SUMS").open("xb") as f:
        f.write(manifest)
    with (out/"capture-pin.json").open("xb") as f:
        f.write(encode(dict(manifest="SHA256SUMS", capture_sha256=digest))+b"\n")
    return digest


def now():
    return datetime.now(timezone.utc).isoformat()


class Pipe:
    def __init__(self, read, write, out):
        self.read, self.write, self.out = read, write, out
        self.buf, self.seq, self.inbound = b"", 0, 0
        self.replies, self.events, self.requests = {}, [], {}

    def send(self, method, params, sid=None):
        self.seq += 1
        req = dict(id=self.seq, method=method, params=params)
        if sid is not None:
            req["sessionId"] = sid
        raw = encode(req)+b"\0"
        with (self.out/"sent.cdp").open("ab") as f:
            f.write(raw)
        check(os.write(self.write, raw) == len(raw), "short CDP write")
        self.requests[self.seq] = sid, req, now()
        return self.seq

    def receive(self, deadline):
        while b"\0" not in self.buf:
            left = deadline-time.monotonic()
            check(left > 0 and select.select([self.read], [], [], left)[0], "CDP timeout")
            block = os.read(self.read, 65536)
            check(block, "CDP pipe closed")
            self.inbound += len(block)
            check(self.inbound < 2*1024*1024, "CDP byte cap")
            with (self.out/"received.cdp").open("ab") as f:
                f.write(block)
            self.buf += block
        raw, self.buf = self.buf.split(b"\0", 1)
        m = json.loads(raw)
        if "id" in m:
            i = m["id"]
            check(i in self.requests and i not in self.replies and self.requests[i][0] == m.get("sessionId"),
                  "duplicate, unknown or wrong-session CDP reply")
            self.replies[i] = now(), m
        else:
            self.events.append(m)

    def reply(self, i, deadline):
        while i not in self.replies:
            self.receive(deadline)
        m = self.replies[i][1]
        check("error" not in m and "result" in m, f"CDP command {i}: {m}")
        return m["result"]

    def call(self, method, params, deadline, sid=None):
        return self.reply(self.send(method, params, sid), deadline)


def proc_snapshot(pid, tid=None):
    p = Path(f"/proc/{pid}") if tid is None else Path(f"/proc/{pid}/task/{tid}")
    return dict(stat=(p/"stat").read_text().strip(),
                status={k: v.strip() for line in (p/"status").read_text().splitlines()
                        for k, _, v in [line.partition(":")] if k in
                        ("Name", "Tgid", "Pid", "PPid", "NSpid", "Uid", "NoNewPrivs", "Seccomp", "TracerPid")},
                cgroup=(p/"cgroup").read_text().strip())


def starts(stat):
    return int(stat.rsplit(")", 1)[1].split()[19])


def scoped_processes(pipe, group, deadline):
    native = pipe.call("SystemInfo.getProcessInfo", {}, deadline)["processInfo"]
    scoped = {int(p) for p in (group/"cgroup.procs").read_text().split()}
    return native, scoped


def stop(proc, sig=signal.SIGINT):
    if proc is None:
        return None
    if proc.poll() is None:
        proc.send_signal(sig)
        try:
            proc.wait(2)
        except subprocess.TimeoutExpired:
            proc.kill()
    return proc.wait(timeout=3)


def begin_trace(pid, out, handles):
    log = handles.enter_context((out/"strace.stderr").open("wb"))
    argv = ["strace", "-ff", "-yy", "-s", "512", "-e", "trace=renameat",
            "-o", str(out/"rename"), "-p", str(pid)]
    proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=log)
    for _ in range(36):
        if proc.poll() is not None:
            break
        if proc_snapshot(pid)["status"]["TracerPid"] == str(proc.pid):
            return proc
        time.sleep(.1)
    exit_code = stop(proc)
    raise RuntimeError(f"strace not ready; exit={exit_code}")


def project(out, dirs, files, threads, pid):
    expected = {file["guid"]: name for name, file in files.items()}
    hits = {name: [] for name in files}
    for trace in sorted(out.glob("rename.[0-9]*")):
        tid = int(trace.suffix[1:])
        if str(tid) not in threads or threads[str(tid)]["status"]["Tgid"] != str(pid):
            continue
        for line in trace.read_text(errors="replace").splitlines():
            paths = re.findall(r'"([^"]+)"', line)
            if not line.startswith("renameat(") or not re.search(r"\)\s+= 0$", line) or len(paths) != 2:
                continue
            name = expected.get(Path(paths[1]).name)
            if name and paths == [str(dirs / (files[name]["guid"]+".crdownload")), str(dirs / files[name]["guid"])]:
                hits[name].append(dict(raw=trace.name, pid=pid, tid=tid, line=line))
    return hits


def capture(args):
    check(platform.system() == "Linux" and platform.machine() == "aarch64" and os.getuid() == 0, "Linux ARM64 root supervisor required")
    check(socket.if_nameindex() == [(1, "lo")], "isolated loopback-only namespace required")
    group = args.cgroup
    check(group.parent == Path("/sys/fs/cgroup") and re.fullmatch(r"a2-cdp-[a-zA-Z0-9]+", group.name)
          and not (group/"cgroup.procs").read_text().strip(), "fresh dedicated cgroup required")
    check(sha(args.chromium) == CHROME_SHA, "Chromium image differs from the lab's pinned hash")
    out = args.out
    out.mkdir(mode=0o700)
    scratch = out.parent/"scratch"
    scratch.mkdir(mode=0o700)
    os.chown(scratch, 1000, 1000)
    files_dir = scratch/"dl"
    files_dir.mkdir(mode=0o700)
    os.chown(files_dir, 1000, 1000)
    bodies = {k: f"AgentProvenance A2 {k} {uuid.uuid4().hex}\n".encode() for k in ("a", "b", "background")}
    tokens = {f"/{k}/{uuid.uuid4().hex}":k for k in bodies}
    paths = {k:p for p,k in tokens.items()}
    landing = "/bootstrap/"+uuid.uuid4().hex
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            kind = tokens.get(self.path)
            if kind:
                body, media = bodies[kind], "application/octet-stream"
            elif self.path == landing:
                body, media = f'<script>location.replace("{paths["background"]}")</script>'.encode(), "text/html"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", media)
            self.send_header("Cache-Control", "no-store")
            if kind:
                self.send_header("Content-Disposition", 'attachment; filename="probe.txt"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            requests.append(dict(path=self.path, kind=kind or "bootstrap", sha256=hashlib.sha256(body).hexdigest()))

    browser = tracer = pipe = None
    result = dict(run="a2-browser-"+uuid.uuid4().hex, boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                  arch=platform.machine(), kernel=platform.release(), chromium_sha256=CHROME_SHA, targets={})
    started = time.monotonic()
    from contextlib import ExitStack
    with ExitStack() as handles:
        server = handles.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Handler))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_port}"
        r, tx = os.pipe()
        rx, w = os.pipe()
        for fd in (tx, rx):
            handles.callback(os.close, fd)
        pipe = Pipe(rx, tx, out)
        # Shell moves only itself and its new descendants into our cgroup.
        argv = ["/bin/bash", "-c", 'echo "$$" > "$1/cgroup.procs"; shift; exec "$@"', "scope", str(group),
                "aa-exec", "-p", "chrome", "--", "/usr/sbin/runuser", "-u", "agentprov", "--", "env", "-i",
                "PATH=/usr/bin:/bin", f"HOME={scratch}", "/usr/bin/python3", "-B", str(Path(__file__).resolve()),
                "--relay", str(r), str(w), str(args.chromium), "--headless", "--remote-debugging-pipe",
                "--disable-background-networking", "--no-first-run", "--disable-sync", "--disable-breakpad",
                "--disable-extensions", f"--user-data-dir={scratch/'profile'}", "about:blank"]
        try:
            errs = handles.enter_context((out/"chromium.stderr").open("wb"))
            browser = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errs,
                                       pass_fds=(r, w), start_new_session=True)
            # Close the supervisor's copies of the browser ends so crash is EOF.
            os.close(r)
            os.close(w)
            deadline = started+34
            result["version"] = pipe.call("Browser.getVersion", {}, min(deadline, time.monotonic()+9))
            native, members = scoped_processes(pipe, group, deadline)
            pid, = [p["id"] for p in native if p["type"] == "browser"]
            check(pid in members and Path(f"/proc/{pid}/exe").resolve() == args.chromium, "wrong CDP browser PID/image/cgroup")
            browser_stat = proc_snapshot(pid)
            label = Path(f"/proc/{pid}/attr/current").read_text().strip()
            check(browser_stat["status"]["Uid"].split()[0] == "1000" and label.startswith("chrome "), "unexpected browser identity")
            result["browser"] = dict(pid=pid, profile=label, exe=str(args.chromium), **browser_stat,
                                     start_ticks=starts(browser_stat["stat"]))
            tracer = begin_trace(pid, out, handles)
            result["trace_backend"] = "strace"
            pipe.call("Browser.setDownloadBehavior", dict(behavior="allowAndName", downloadPath=str(files_dir), eventsEnabled=True), deadline)
            for name in bodies:
                target = pipe.call("Target.createTarget", dict(url="about:blank"), deadline)["targetId"]
                session = pipe.call("Target.attachToTarget", dict(targetId=target, flatten=True), deadline)["sessionId"]
                frame = pipe.call("Page.getFrameTree", {}, deadline, session)["frameTree"]["frame"]["id"]
                result["targets"][name] = dict(target=target, session=session, frame=frame, url=base+paths[name])
            for name, t in result["targets"].items():
                url = t["url"] if name != "background" else base+landing
                t["command_id"] = pipe.send("Page.navigate", dict(url=url), t["session"])
                t["tool"] = name != "background"
            for name, t in result["targets"].items():
                t["reply"] = pipe.reply(t["command_id"], deadline)
                check(t["reply"]["frameId"] == t["frame"] and t["reply"].get("isDownload", False) == t["tool"],
                      f"{name}: unexpected frame or isDownload")
            result["downloads"] = downloads = {}
            while len(downloads) != len(bodies):
                for name, t in result["targets"].items():
                    if name in downloads:
                        continue
                    begins = [m for m in pipe.events if m.get("method") == "Browser.downloadWillBegin"
                              and m["params"]["url"] == t["url"]]
                    check(len(begins) < 2, f"{name}: duplicate download start")
                    if not begins:
                        continue
                    b = begins[0]["params"]
                    guid = b["guid"]
                    check(b["frameId"] == t["frame"] and GUID.fullmatch(guid), f"{name}: wrong frame or GUID")
                    completed = [m["params"] for m in pipe.events if m.get("method") == "Browser.downloadProgress"
                                 and m["params"]["guid"] == guid and m["params"]["state"] == "completed"]
                    if completed:
                        dest = files_dir/guid
                        check(len(completed) == 1 and dest.read_bytes() == bodies[name], f"{name}: wrong completion or readback")
                        (out/(name+".readback")).write_bytes(dest.read_bytes())
                        downloads[name] = dict(guid=guid, will_begin=b, completed=completed[0], bytes=dest.stat().st_size,
                                               sha256=sha(dest), inode=dest.stat().st_ino)
                if len(downloads) < len(bodies):
                    pipe.receive(deadline)
            check(len({d["guid"] for d in downloads.values()}) == 3, "reused download GUID")
            check(starts(proc_snapshot(pid)["stat"]) == result["browser"]["start_ticks"], "browser generation changed")
            result["threads"] = threads = {q.name: proc_snapshot(pid, q.name) for q in Path(f"/proc/{pid}/task").iterdir()}
            result["renderer"] = []
            native, members = scoped_processes(pipe, group, deadline)
            for p in (v["id"] for v in native if v["type"] == "renderer" and v["id"] in members):
                try:
                    result["renderer"].append(proc_snapshot(p))
                except FileNotFoundError:
                    pass
            result["renderer_seccomp_observed"] = any(q["status"].get("Seccomp") == "2" for q in result["renderer"])
            if tracer:
                result["trace_exit"] = stop(tracer)
                tracer = None
                result["renames"] = project(out, files_dir, downloads, threads, pid)
                result["kernel_witness_complete"] = all(len(v) == 1 for v in result["renames"].values())
        except Exception as e:
            result["blocker"] = f"{type(e).__name__}: {e}"
        finally:
            if tracer:
                result["trace_exit"] = stop(tracer)
            if browser and browser.poll() is None and pipe:
                try:
                    pipe.send("Browser.close", {})
                    browser.wait(3)
                except (BrokenPipeError, subprocess.TimeoutExpired):
                    stop(browser, signal.SIGTERM)
            result["browser_exit"] = browser.poll() if browser else None
            result["http"] = requests
            result["calls"] = [dict(request=req, sent_at=ts, reply=pipe.replies.get(i)) for i, (_, req, ts) in pipe.requests.items()]
            result["elapsed_s"] = round(time.monotonic()-started, 2)
            (out/"result.json").write_bytes(encode(result)+b"\n")
    return result


def main():
    if sys.argv[1:2] == ["--relay"]:
        ends = tuple(map(int, sys.argv[2:4]))
        r, w = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 10) for fd in ends]
        for fd in ends:
            os.set_inheritable(fd, False)
        os.dup2(r, 3)
        os.dup2(w, 4)
        os.execv(sys.argv[4], sys.argv[4:])
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--chromium", required=True, type=Path)
    ap.add_argument("--cgroup", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    os.umask(0o077)
    args = ap.parse_args()
    result = capture(args)
    summary = {k: result.get(k) for k in ("browser_exit", "blocker", "trace_backend", "kernel_witness_complete")}
    complete = result.get("kernel_witness_complete") and result["renderer_seccomp_observed"] and result["browser_exit"] == 0
    if complete:
        summary["capture_sha256"] = seal_capture(args.out, result)
    print(json.dumps(summary))
    return 0 if complete else 1


if __name__ == "__main__":
    sys.exit(main())
