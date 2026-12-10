"""A2: run a local resident process, then inspect the CLI and actual replay ZIPs.

The controller uses the Claude hook *format* for context ingestion. No agent or
model is run. Its independent transport log is recorded before any CLI import.
"""
import argparse
import base64
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import uuid
import zipfile


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def worker():
    # Hold the first request while accepting the second on the same pipe.
    pending = [json.loads(sys.stdin.buffer.readline()) for _ in range(2)]
    print(encode({"jsonrpc": "2.0", "method": "background.ready"}).decode(), flush=True)
    for req in reversed(pending):
        result = sha(bytes.fromhex(req["params"]["hex"]))
        print(encode({"jsonrpc": "2.0", "id": req["id"], "result": result}).decode(), flush=True)


def inspect_zip(path, ids, edge_type="resident_operation"):
    grades, edges = {}, set()

    def visit(item):
        if isinstance(item, list):
            for child in item:
                visit(child)
        elif isinstance(item, dict):
            event = item.get("id")
            if isinstance(event, str) and event in ids and "attribution" in item:
                grade = item["attribution"]["grade"]
                assert grades.setdefault(event, grade) == grade
            if item.get("edge_type") == edge_type:
                edges.add(item["to_id"].removeprefix("runtime_event/"))
            for child in item.values():
                visit(child)

    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            if name.startswith("data/") and name.endswith(".js"):
                wrapper = z.read(name)
                prefix = ('window.AgentProvOffline.accept("' + name[:-3] + '.json.gz","').encode()
                assert wrapper.startswith(prefix) and wrapper.endswith(b'");')
                visit(json.loads(gzip.decompress(base64.b64decode(wrapper[len(prefix):-3]))))
    return grades, sorted(edges)


def store_snapshot(out):
    # Read only this run's controlled store. Hash pre-existing record rows
    # and actual CAS bytes; a schema bump alone is not an upgrade test.
    with sqlite3.connect((out / "store/agentprov.db").as_uri() + "?mode=ro", uri=True) as db:
        version = db.execute("SELECT MAX(version) FROM schema_versions").fetchone()[0]
        has_pins = bool(db.execute("SELECT COUNT(*) FROM sqlite_master WHERE name='local_resident_ipc_pins' AND type='table'").fetchone()[0])
        rows = {table: list(db.execute("SELECT * FROM " + table + " ORDER BY rowid"))
                for table in ("tool_calls", "agent_context_entries", "graph_edges")}
        objects = {}
        for ref, path in db.execute("SELECT hash,path FROM provenance_objects"):
            path = Path(path).resolve(strict=True)
            assert path.is_relative_to(out / "store/provenance")
            objects[ref] = sha(path.read_bytes())
            assert ref == "sha256:" + objects[ref]
        assert objects and len(rows["tool_calls"]) == 2 and len(rows["agent_context_entries"]) == 4
        return dict(schema=version, has_pin_table=has_pins, objects=objects,
                    rows={k:dict(count=len(v), sha256=sha(encode(v))) for k,v in rows.items()})


def accept(binary, out, seed_v29=None):
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    env = {"PATH": os.defpath, "HOME": str(out), "AGENTPROV_DAEMON_URL": ""}
    session, run = "controller-" + uuid.uuid4().hex, "a2-" + uuid.uuid4().hex
    log, calls, receipts, pins = [], {}, {}, {}
    with subprocess.Popen([sys.executable, __file__, "--worker"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, env=env) as child:
        generation = f"pipe-{child.pid}-{uuid.uuid4().hex}"
        with (out / "sent.jsonl").open("xb") as tx, (out / "received.jsonl").open("xb") as rx:
            for n in range(2):
                key, payload = uuid.uuid4().hex, os.urandom(16)
                frame = {"jsonrpc": "2.0", "id": key, "method": "digest", "params": {"hex": payload.hex()}}
                hook = {"session_id": session, "tool_use_id": f"call-{n}", "tool_name": "ipc_digest"}
                log.append(dict(hook, hook_event_name="PreToolUse", _ts=now(), tool_input=frame))
                sent = now()
                wire = encode(frame)
                tx.write(wire + b"\n")
                child.stdin.write(wire + b"\n")
                child.stdin.flush()
                calls[key] = hook, sha(wire), sent, sha(payload)
            child.stdin.close()
            order = []
            for wire in child.stdout:
                received = now()
                rx.write(wire)
                frame = json.loads(wire)
                if "id" not in frame:
                    assert frame["method"] == "background.ready"
                    background = sha(wire.rstrip(b"\n"))
                    continue
                key = frame["id"]
                hook, reqsha, sent, expected = calls[key]
                assert frame["result"] == expected
                order.append(key)
                receipt = dict(schema="agentprov.resident_ipc_exchange/v1", protocol="jsonrpc-stdio", run=run, session=session,
                               call=hook["tool_use_id"], executor=generation, request_id=key,
                               sent_at=sent, received_at=received, request_sha256=reqsha,
                               reply_sha256=sha(wire.rstrip(b"\n")))
                raw = encode(receipt)
                pins[key] = sha(raw)
                receipts[key] = receipt
                (out / (key + ".json")).write_bytes(raw)
                log.append(dict(hook, hook_event_name="PostToolUse", _ts=now(), tool_response=frame))
            assert child.wait(timeout=5) == 0 and order == list(reversed(calls))
    (out / "observer-pins.json").write_bytes(encode(pins))
    hooks = out / "controller-hooks.jsonl"
    hooks.write_bytes(b"".join(encode(row) + b"\n" for row in log))

    def cli(label, *args, negative=False, structured=True, home="store", exe=binary):
        proc = subprocess.run([str(exe), "--lang", "en", "--data-dir", str(out / home), *map(str, args)],
                              env=env, capture_output=True, timeout=120)
        (out / (label + ".stdout")).write_bytes(proc.stdout)
        (out / (label + ".stderr")).write_bytes(proc.stderr)
        assert (proc.returncode != 0) == negative, (label, proc.stderr.decode()[-1000:])
        if structured and not negative:
            return json.loads(proc.stdout)

    cli("context", "context", "import", "--run", run, "--harness", "claude", "--file", hooks, exe=seed_v29 or binary)
    cli("project", "context", "project", "--run", run, exe=seed_v29 or binary)
    if seed_v29:
        before = store_snapshot(out)
        assert before["schema"] == 29 and not before["has_pin_table"], before
        (out/"before-upgrade.json").write_bytes(encode(before))
        cli("reopen", "context", "list", "--run", run)
        after = store_snapshot(out)
        (out/"after-upgrade.json").write_bytes(encode(after))
        assert after == dict(before,schema=30,has_pin_table=True), "v30 initialization or evidence preservation failed"
    def approve(label, path, pin, negative=False):
        return cli(label, "telemetry", "resident-ipc", "--run", run, "--observation", path,
                   "--observer-sha256", pin, negative=negative)
    first = next(iter(calls))
    approve("wrong-pin", out / (first + ".json"), "0" * 64, True)
    # Even independently hash-pinned wrong pairings must fail verification.
    for name, changes in [("background", {"reply_sha256": background}),
                          ("swapped", {"reply_sha256": receipts[order[0]]["reply_sha256"]})]:
        raw = encode(dict(receipts[first], **changes))
        path = out / (name + ".json")
        path.write_bytes(raw)
        approve(name, path, sha(raw), True)
    ids = []
    for key in calls:
        event = approve("approve-" + key, out / (key + ".json"), pins[key])["event_id"]
        ids.append(event)
        a = cli("query-" + key, "telemetry", "correlations", "--run", run, "--event", event, "--json")["correlations"][0]["attribution"]
        assert a["grade"] == "bound" and [h["origin"] for h in a["hops"]] == ["executor_attested", "independently_witnessed"]
    entries = cli("entries", "context", "list", "--run", run)["entries"]
    omitted = next(e["id"] for e in entries if e["kind"] == "tool_result" and e["tool_call_id"] == "call-0")
    result = {}
    for label, excluded in [("full", []), ("partial", ["--exclude-record", "entry/" + omitted])]:
        path = out / (label + ".zip")
        cli("export-" + label, "dashboard", "export", "--run", run, "--output", path, *excluded, structured=False)
        grades, edges = inspect_zip(path, ids)
        assert grades == {ids[0]: "unknown" if excluded else "bound", ids[1]: "bound"}, grades
        assert sorted(ids[1:] if excluded else ids) == edges, (label, edges)
        result[label] = dict(grades=grades, edges=edges, zip_sha256=sha(path.read_bytes()))
    bundle = cli("bundle", "forensics", "export", run, "--json")
    cli("import", "forensics", "import", bundle["path"], "--allow-unverified", "--json", home="recipient")
    recipient = []
    for event in ids:
        a = cli("recipient-" + event, "telemetry", "correlations", "--event", event, "--run", run, "--json", home="recipient")["correlations"][0]["attribution"]
        recipient.append(a["grade"])
    assert recipient == ["unknown", "ambiguous"], recipient
    result.update(run=run, executor=generation, sent=list(calls), received=order, background_untagged=1,
                  unpinned_recipient=recipient, binary_sha256=sha(binary.read_bytes()),
                  sent_sha256=sha((out / "sent.jsonl").read_bytes()), received_sha256=sha((out / "received.jsonl").read_bytes()))
    if seed_v29:
        result["upgrade"] = dict(before=before["schema"], after=after["schema"], preserved_objects=len(after["objects"]),
                                 preserved_rows=after["rows"], seed_binary_sha256=sha(seed_v29.read_bytes()))
    (out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(out / "result.json")


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        worker()
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--binary", required=True, type=Path)
        parser.add_argument("--out", required=True, type=Path)
        parser.add_argument("--seed-v29", type=Path, help="original v29 CLI to write and project the actual calls before upgrade")
        args = parser.parse_args()
        os.umask(0o077)
        accept(args.binary.resolve(strict=True), args.out.resolve(), args.seed_v29.resolve(strict=True) if args.seed_v29 else None)
