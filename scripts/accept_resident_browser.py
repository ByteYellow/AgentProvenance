"""Replay a sealed Linux ARM64 Chromium capture through a local product CLI.

Supply the independently retained SHA-256 of the capture's SHA256SUMS.
This fixture starts neither Chromium nor a guest.
"""
import argparse
from datetime import datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from urllib.parse import urlsplit

sys.dont_write_bytecode = True
from accept_resident_ipc import encode, inspect_zip, sha
from capture_resident_browser import CAPTURE_BASE, DOWNLOADS, RENAME_FILE, capture_file_names


PROTOCOL = "cdp-pipe-download"
RULE = "agentprov.linux_cdp_download/v1"
EFFECT = "resident_file_publish-"
WITNESS = "resident_browser_trace-"
GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def unique(records, description):
    matches = list(records)
    require(len(matches) == 1, f"expected one {description}, got {len(matches)}")
    return matches[0]


def pinned_files(root, pin):
    require(re.fullmatch(r"[0-9a-f]{64}", pin), "expected a lowercase SHA-256 of SHA256SUMS")
    directory = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)

    def read(name, limit):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as f:
            require(stat.S_ISREG(os.fstat(f.fileno()).st_mode), f"nonregular capture input: {name}")
            data = f.read(limit+1)
        require(len(data) <= limit, f"capture input too large: {name}")
        return data

    try:
        manifest = read("SHA256SUMS", 4096)
        require(sha(manifest) == pin, "capture SHA256SUMS differs from the external pin")
        digests = {}
        for line in manifest.decode("ascii").splitlines():
            digest, sep, name = line.partition("  ")
            require(sep and re.fullmatch(r"[0-9a-f]{64}", digest) and
                    (name in CAPTURE_BASE or RENAME_FILE.fullmatch(name)) and name not in digests,
                    "unexpected or duplicate SHA256SUMS entry")
            digests[name] = digest

        def verified(name):
            data = read(name, 2 * 1024 * 1024)
            require(sha(data) == digests[name], f"capture SHA-256 mismatch: {name}")
            return data

        require(CAPTURE_BASE <= digests.keys(), "missing required capture files")
        result = verified("result.json")
        expected = capture_file_names(json.loads(result))
        require(set(digests) == expected, "manifest files do not match the registered rename writers")
        return {"result.json": result, **{n: verified(n) for n in expected-{"result.json"}}}, digests
    finally:
        os.close(directory)


def frames(data):
    chunks = data.split(b"\0")
    require(len(chunks) > 1 and chunks[-1] == b"" and all(chunks[:-1]), "incomplete or empty CDP frame")
    return [(raw, json.loads(raw)) for raw in chunks[:-1]]


def proc_stat(line):
    pid, _ = line.split(" (", 1)
    fields = line.rsplit(") ", 1)[1].split()
    return int(pid), int(fields[1]), int(fields[19])


def project(files):
    capture = json.loads(files["result.json"])
    require(capture["arch"] == "aarch64" and capture["trace_backend"] == "strace"
            and capture["browser_exit"] == 0 and capture["kernel_witness_complete"], "capture did not complete")
    require(any(r["status"].get("Seccomp") == "2" for r in capture["renderer"]), "renderer sandbox was not observed")
    sent, received = frames(files["sent.cdp"]), frames(files["received.cdp"])

    def exchange(i, sid=None):
        require(type(i) is int and i > 0, "CDP command ID must be a positive integer")
        request, req = unique((x for x in sent if x[1].get("id") == i), f"request {i}")
        reply, resp = unique((x for x in received if x[1].get("id") == i), f"reply {i}")
        require(req.get("sessionId") == resp.get("sessionId") == sid and "result" in resp and "error" not in resp,
                f"wrong route or error in CDP exchange {i}")
        return request, req, reply, resp

    def method(name, predicate):
        return unique((m["id"] for _, m in sent if m.get("method") == name and predicate(m)), name)

    policy_id = method("Browser.setDownloadBehavior", lambda _: True)
    _, policy, _, policy_reply = exchange(policy_id)
    params = policy["params"]
    directory = params["downloadPath"]
    require(params["behavior"] == "allowAndName" and params["eventsEnabled"] is True
            and re.fullmatch(r"/[a-zA-Z0-9._/-]+", directory), "wrong download policy")
    browser = capture["browser"]
    pid, ppid, start = proc_stat(browser["stat"])
    require(pid == browser["pid"] and start == browser["start_ticks"] > 0
            and browser["status"]["Tgid"] == str(pid) and browser["status"]["PPid"] == str(ppid)
            and browser["status"]["Uid"].split()[0] == "1000", "browser process identity mismatch")
    system_calls = [m["id"] for _, m in sent if m.get("method") == "SystemInfo.getProcessInfo"]
    require(system_calls, "missing SystemInfo browser PID")
    for i in system_calls:
        _, _, _, reply = exchange(i)
        native = unique((p for p in reply["result"]["processInfo"] if p["type"] == "browser"), "browser PID")
        require(native["id"] == pid, "CDP browser is not the observed Linux process")
    run, boot = capture["run"], capture["boot_id"]
    require(GUID.fullmatch(boot), "invalid Linux boot ID")
    executor = f"linux:{boot}:{pid}:{start}"
    # Browser.close was recorded after readback and strace detachment. It is
    # an observation bound, not a claimed syscall timestamp or a join key.
    closing = unique((c for c in capture["calls"] if c["request"]["method"] == "Browser.close"), "close marker")
    observed = closing["sent_at"]
    require(any(m == closing["request"] for _, m in sent), "close marker missing from raw pipe")
    data, diagnostics = {}, {}
    for name in DOWNLOADS:
        target = capture["targets"][name]
        tool = name != "background"
        sid, frame, url, i = (target[k] for k in ("session", "frame", "url", "command_id"))
        request, req, reply, resp = exchange(i, sid)
        require(target["tool"] is tool and req["method"] == "Page.navigate"
                and resp["result"] == target["reply"] and resp["result"]["frameId"] == frame
                and resp["result"]["isDownload"] is tool, f"{name}: wrong native navigation")
        attach_id = method("Target.attachToTarget", lambda m: m["params"]["targetId"] == target["target"])
        _, attach, _, attach_reply = exchange(attach_id)
        require(attach["params"]["flatten"] is True and attach_reply["result"]["sessionId"] == sid, "wrong flattened session")
        create_id = unique((m["id"] for _,m in received if m.get("result") == {"targetId": target["target"]}),
                           f"{name} target creation")
        _, create, _, _ = exchange(create_id)
        nav_id = method("Page.navigate", lambda m: m.get("sessionId") == sid)
        require(create["method"] == "Target.createTarget" and create_id < attach_id and nav_id == i,
                "expected one navigation on a newly created target")
        frame_id = method("Page.getFrameTree", lambda m: m.get("sessionId") == sid)
        _, _, _, tree = exchange(frame_id, sid)
        require(tree["result"]["frameTree"]["frame"]["id"] == frame and policy_id < i and attach_id < frame_id < i,
                "wrong frame or dispatch order")
        address = urlsplit(url)
        require(address.scheme == "http" and address.hostname == "127.0.0.1" and address.port
                and not (address.username or address.query or address.fragment), "expected controlled loopback URL")
        nav_url = req["params"]["url"]
        if tool:
            require(nav_url == url, f"{name}: wrong CDP URL")
        else:
            require(nav_url != url and not any(m.get("params", {}).get("url") == url for _, m in sent),
                    "background file must not come from a controller command")
        begin = unique((m for _, m in received if m.get("method") == "Browser.downloadWillBegin"
                        and m["params"]["url"] == url), f"{name} download begin")
        guid = begin["params"]["guid"]
        require(GUID.fullmatch(guid) and begin["params"]["frameId"] == frame and "sessionId" not in begin,
                f"{name}: wrong GUID, frame or event route")
        done = unique((m for _, m in received if m.get("method") == "Browser.downloadProgress"
                       and m["params"]["guid"] == guid and m["params"]["state"] == "completed"), f"{name} completion")
        body = files[name+".readback"]
        dest = directory+"/"+guid
        digest = sha(body)
        actual = capture["downloads"][name]
        require(actual["guid"] == guid and actual["will_begin"] == begin["params"] and actual["completed"] == done["params"]
                and actual["sha256"] == digest and actual["bytes"] == len(body) > 0 and "sessionId" not in done
                and done["params"]["filePath"] == dest and done["params"]["receivedBytes"] == done["params"]["totalBytes"] == len(body),
                f"{name}: completion and independent file readback disagree")
        http = unique((h for h in capture["http"] if h["kind"] == name), f"{name} server readback")
        require((http["path"], http["sha256"]) == (address.path, digest), "server bytes and file disagree")
        native_rename = unique(capture["renames"][name], f"{name} successful rename")
        tid = native_rename["tid"]
        thread = capture["threads"][str(tid)]
        thread_id, parent, born = proc_stat(thread["stat"])
        require(native_rename["pid"] == pid and thread_id == tid and parent == ppid and born >= start
                and int(thread["status"]["Tgid"]) == pid and thread["cgroup"] == browser["cgroup"],
                "rename on the wrong browser process lifetime")
        raw = f"rename.{tid}"
        require(native_rename["raw"] == raw, "wrong raw trace file")
        rename = unique((s for s in files[raw].decode().splitlines() if s == native_rename["line"]), f"{name} raw rename")
        require(re.fullmatch(r'renameat\(AT_FDCWD<[^>]+>, "'+re.escape(dest)+r'\.crdownload", '
                             r'AT_FDCWD<[^>]+>, "'+re.escape(dest)+r'"\)\s+= 0', rename),
                f"{name}: not a successful GUID publication")
        diagnostics[name] = dict(target=target["target"], session=sid, command_id=i, frame=frame, guid=guid, url=url,
                                 tool=tool, tid=tid, rename_file=raw, file_sha256=digest, file_bytes=len(body))
        if not tool:
            continue
        call = unique((c for c in capture["calls"] if c["request"]["id"] == i), f"{name} control log")
        require(call["request"] == req and call["reply"][1] == resp, "control log differs from original CDP frames")
        key = f"{sid}:{i}"
        witness = dict(schema=RULE, run=run, boot_id=boot, browser_stat=browser["stat"], thread_stat=thread["stat"],
                       thread_group=pid, request_id=key, observed_at=observed, download_policy=policy, policy_reply=policy_reply,
                       will_begin=begin, completed=done, rename=rename, file_sha256=digest, file_bytes=len(body))
        receipt = dict(schema="agentprov.resident_ipc_exchange/v1", protocol=PROTOCOL, run=run, session=sid, call="call-"+name,
                       executor=executor, request_id=key, sent_at=call["sent_at"], received_at=call["reply"][0],
                       request_sha256=sha(request), reply_sha256=sha(reply), linux_trace_sha256=sha(encode(witness)))
        data[name] = request, reply, witness, receipt

    for key in ("target", "session", "command_id", "frame", "url", "guid"):
        require(len({row[key] for row in diagnostics.values()}) == 3, f"{key} not unique across the three downloads")
    clocks = [tuple(datetime.fromisoformat(row[3][key]) for key in ("sent_at", "received_at")) for row in data.values()]
    require(max(s for s, _ in clocks) < min(r for _, r in clocks) <= max(r for _, r in clocks) < datetime.fromisoformat(observed),
            "expected two in-flight navigation requests before either reply was read")
    return run, data, diagnostics


def accept(binary, out, run, data, diagnostics, pin, digests):
    env = dict(HOME=str(out), PATH=os.defpath, TMPDIR=str(out), AGENTPROV_DAEMON_URL="")

    def cli(label, *args, bad=False, structured=True):
        proc = subprocess.run([binary, "--lang", "en", "--data-dir", out/"store", *map(str, args)],
                              env=env, capture_output=True, timeout=120)
        (out/(label+".stdout")).write_bytes(proc.stdout)
        (out/(label+".stderr")).write_bytes(proc.stderr)
        require(proc.returncode > 0 if bad else proc.returncode == 0,
                f"{label}: exit {proc.returncode}: {proc.stderr.decode(errors='replace')[-1200:]}")
        if not bad and structured:
            return json.loads(proc.stdout)

    for name, (req, reply, _, receipt) in data.items():
        hook = dict(session_id=receipt["session"], tool_use_id=receipt["call"], tool_name="browser_download")
        rows = [
            dict(hook, hook_event_name="PreToolUse", _ts=receipt["sent_at"], tool_input=req.decode("utf-8")),
            dict(hook, hook_event_name="PostToolUse", _ts=receipt["received_at"], tool_response=reply.decode("utf-8")),
        ]
        log = out/f"caller-{name}.jsonl"
        log.write_bytes(b"".join(encode(row)+b"\n" for row in rows))
        cli("import-"+name, "context", "import", "--run", run, "--harness", "claude",
            "--session", receipt["session"], "--file", log)
    cli("project", "context", "project", "--run", run)
    entries = cli("entries", "context", "list", "--run", run)["entries"]
    calls = {e["tool_call_id"]: e for e in entries if e["kind"] == "tool_call"}
    require(set(calls) == {"call-a", "call-b"}, "expected exactly the two recorded tool dispatches")

    def approve(label, witness, receipt, bad=False):
        raw = encode(witness)
        proof, obs = out/(label+".trace.json"), out/(label+".receipt.json")
        proof.write_bytes(raw)
        pinned = encode(dict(receipt, linux_trace_sha256=sha(raw)))
        obs.write_bytes(pinned)
        return cli(label, "telemetry", "resident-ipc", "--run", run, "--observation", obs, "--linux-trace", proof,
                   "--observer-sha256", sha(pinned), bad=bad)

    _, _, a, a_receipt = data["a"]
    _, _, b, b_receipt = data["b"]
    # Re-pin each negative before any valid admission so an expected failure
    # cannot be explained by a stale pin or a previously admitted call.
    approve("swap-proof", b, a_receipt, bad=True)
    approve("swap-reply", a, dict(a_receipt, reply_sha256=b_receipt["reply_sha256"]), bad=True)
    approve("swap-file", dict(a, rename=b["rename"]), a_receipt, bad=True)
    begin = a["will_begin"]
    wrong_frame = dict(begin, params=dict(begin["params"], frameId=b["will_begin"]["params"]["frameId"]))
    approve("swap-frame", dict(a, will_begin=wrong_frame), a_receipt, bad=True)
    failed = re.sub(r"= 0$", "= -1 EACCES (Permission denied)", a["rename"])
    require(failed != a["rename"], "failed-return negative did not change the proof")
    approve("failed-rename", dict(a, rename=failed), a_receipt, bad=True)

    effects, witnesses = {}, {}
    for name, (_, _, witness, receipt) in data.items():
        admitted = approve("approve-"+name, witness, receipt)
        event = effects[name] = admitted["effect_id"]
        require(event.startswith(EFFECT), "unexpected effect type")
        row = unique(cli("query-"+name, "telemetry", "correlations", "--run", run, "--event", event, "--json")
                     ["correlations"], f"{name} effect report")
        entry = calls[receipt["call"]]
        links = cli("links-"+name, "context", "links", "--run", run, "--entry", entry["id"])["links"]
        node = unique((link["node_id"] for link in links if link["relation"] == "context_tool_call"), f"{name} tool node")
        attribution = row["attribution"]
        first, last = attribution["hops"][0], attribution["hops"][-1]
        require(row["event"]["id"] == event and attribution["grade"] == "bound" and first["from"] == "tool/"+node
                and first["to"] == "executor/"+receipt["executor"] and entry["object_hash"] in first["evidence_refs"]
                and last["grade"] == "verified" and last["origin"] == "independently_witnessed"
                and last["rule_version"] == RULE and last["to"] == "event/"+event, f"{name}: wrong tool or OS chain")
        witnesses[name] = unique({ref for h in attribution["hops"] for ref in h["evidence_refs"] if ref.startswith(WITNESS)},
                                 f"{name} retained witness")
    # Re-encoding the same publication with a different observation time
    # must not create a second effect or invalidate the retained file edge.
    later = (datetime.fromisoformat(a["observed_at"]) + timedelta(microseconds=1)).isoformat()
    approve("duplicate-publication", dict(a, observed_at=later), a_receipt, bad=True)
    require(len(set(effects.values())) == len(set(witnesses.values())) == 2, "A and B effects must stay disjoint")
    report = cli("query-all", "telemetry", "correlations", "--run", run, "--json")["correlations"]
    derived = {row["event"]["id"] for row in report if row["event"]["id"].startswith(EFFECT)}
    require(derived == set(effects.values()), "a rejected proof or background write was projected")

    replays = {}
    for label, excluded in (("full", []), ("no-trace-a", ["--exclude-record", "3/"+witnesses["a"]]),
                            ("no-request-a", ["--exclude-record", "entry/"+calls["call-a"]["id"]])):
        archive = out/(label+".zip")
        cli("export-"+label, "dashboard", "export", "--run", run, "--output", archive, *excluded, structured=False)
        grades, edges = inspect_zip(archive, effects.values(), "resident_os_effect")
        expected = {effects["a"]: "unknown" if excluded else "bound", effects["b"]: "bound"}
        require(grades == expected and edges == sorted(e for e, g in expected.items() if g == "bound"),
                f"{label}: wrong ZIP grades/edges: {grades}, {edges}")
        with archive.open("rb") as f:
            zip_sha = hashlib.file_digest(f, "sha256").hexdigest()
        replays[label] = dict(grades=grades, edges=edges, sha256=zip_sha)
    (out/"result.json").write_bytes(encode(dict(run=run, effects=effects, witnesses=witnesses, observer=diagnostics,
                                               capture_sha256=pin, capture_files=digests, replay=replays))+b"\n")
    print(out/"result.json")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("capture", "binary", "out"):
        ap.add_argument("--"+name, required=True, type=Path)
    ap.add_argument("--capture-sha256", required=True, help="independently retained SHA-256 of SHA256SUMS")
    args = ap.parse_args()
    require(__debug__, "run without -O: shared ZIP helper uses assertions")
    os.umask(0o077)
    root, out = args.capture.resolve(strict=True), args.out.resolve()
    require(out != root and root not in out.parents, "--out must be separate from the original capture")
    files, digests = pinned_files(root, args.capture_sha256)
    run, data, diagnostics = project(files)
    binary = args.binary.resolve(strict=True)
    require(binary.is_file() and os.access(binary, os.X_OK), "CLI is not executable")
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    accept(binary, out, run, data, diagnostics, args.capture_sha256, digests)


if __name__ == "__main__":
    main()
