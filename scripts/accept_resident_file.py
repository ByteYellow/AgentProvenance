"""Read a real Linux capture; exercise admission, query, ZIP and signed import."""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile

from accept_resident_ipc import encode, inspect_zip, sha


def accept(binary, capture, out):
    out.mkdir(mode=0o700, exist_ok=False)
    obs = json.loads((capture / "observer.json").read_bytes())
    run = obs["run"]

    def cli(label, *args, home="store", bad=False, structured=True):
        proc = subprocess.run([binary, "--lang", "en", "--data-dir", out / home, *map(str, args)],
                              env={"PATH": os.defpath, "HOME": str(out), "AGENTPROV_DAEMON_URL": ""},
                              capture_output=True, timeout=120)
        (out / (label + ".stdout")).write_bytes(proc.stdout)
        (out / (label + ".stderr")).write_bytes(proc.stderr)
        assert (proc.returncode != 0) == bad, (label, proc.stderr.decode()[-1000:])
        if not bad and structured:
            return json.loads(proc.stdout)

    def approve(label, n, home="store", bad=False, witness=None, pin=None, receipt=None):
        return cli(label, "telemetry", "resident-ipc", "--run", run, "--observation",
                   receipt or capture / f"receipt-{n}.json", "--observer-sha256", pin or obs["pins"][n],
                   "--linux-trace", witness or capture / f"witness-{int(n != 0)}.json", home=home, bad=bad)

    def query(label, event, home, expected):
        a = cli(label, "telemetry", "correlations", "--run", run, "--event", event, "--json",
                home=home)["correlations"][0]["attribution"]
        assert a["grade"] == expected, (label, a)
        if expected == "bound":
            assert [h["origin"] for h in a["hops"]] == ["executor_attested", "independently_witnessed", "independently_witnessed"]
            assert [h["grade"] for h in a["hops"]] == ["bound", "verified", "verified"]
        return a

    cli("context", "context", "import", "--run", run, "--harness", "claude", "--file", capture / "hooks.jsonl")
    cli("project", "context", "project", "--run", run)
    approve("wrong-pin", 0, pin="0"*64, bad=True)
    approve("swapped-trace", 0, witness=capture / "witness-1.json", bad=True)
    # Even a pinned receiver statement pointing to a real but unrelated
    # child cannot bind the other request to this effect.
    rec = json.loads((capture / "receipt-0.json").read_bytes())
    raw = encode(dict(rec, linux_trace_sha256=sha((capture / "witness-1.json").read_bytes())))
    wrong = out / "wrong-child.json"
    wrong.write_bytes(raw)
    approve("wrong-child", 0, pin=sha(raw), receipt=wrong, witness=capture / "witness-1.json", bad=True)
    ids = [approve("approve-"+str(n), n)["effect_id"] for n in range(3)]
    assert ids[0] != ids[1] == ids[2]
    unique, shared = ids[:2]
    result = dict(run=run, machine=obs["machine"], kernel=obs["kernel"], tracer=obs["strace"],
                  executor=obs["executor"], binary_sha256=sha(binary.read_bytes()), effects=ids[:2],
                  capture_sha256={p.name: sha(p.read_bytes()) for p in capture.iterdir() if p.is_file()})
    result["query"] = [query("dedicated", unique, "store", "bound"), query("shared", shared, "store", "ambiguous")]
    entries = cli("entries", "context", "list", "--run", run)["entries"]
    omit = next(e["id"] for e in entries if e["tool_call_id"] == "call-1-0" and e["kind"] == "tool_call")
    peer = next(e["id"] for e in entries if e["tool_call_id"] == "call-2-1" and e["kind"] == "tool_result")
    w = "resident_pipe_trace-" + sha((capture / "witness-0.json").read_bytes())
    def replay(label, home, selection, expected):
        dest = out / (label + ".zip")
        cli("export-"+label, "dashboard", "export", "--run", run, "--output", dest, *selection, home=home, structured=False)
        grades, edges = inspect_zip(dest, ids[:2], "resident_os_effect")
        assert grades == dict(zip(ids, expected)) and edges == ([unique] if expected[0]=="bound" else []), (label, grades, edges)
        return dict(grades=grades, edges=edges, sha256=sha(dest.read_bytes()))
    for label, selection, expected in (
        ("full", [], ["bound", "ambiguous"]),
        ("no-trace", ["--exclude-record","3/"+w], ["unknown","ambiguous"]),
        ("no-frame", ["--exclude-record","entry/"+omit], ["unknown","ambiguous"]),
        ("no-peer", ["--exclude-record","entry/"+peer], ["bound","unknown"]),
    ):
        result[label] = replay(label, "store", selection, expected)
    with tempfile.TemporaryDirectory(dir=out) as temp:
        priv, pub = Path(temp)/"test.key", out/"test.pub"
        cli("keygen", "forensics", "keygen", "--priv", priv, "--pub", pub, structured=False)
        bundle = cli("signed", "forensics", "export", run, "--sign-key", priv, "--json")
        verified = cli("import", "forensics", "import", bundle["path"], "--pub-key", pub, "--json", home="receiver")
    assert verified["attestation_verified"] is True
    result["signed"] = verified
    result["unpinned"] = [query("unapproved-"+str(n), event, "receiver", "unknown") for n,event in enumerate(ids[:2])]
    result["unpinned_zip"] = replay("unpinned", "receiver", [], ["unknown","unknown"])
    dbpath = out/"receiver/agentprov.db"
    with sqlite3.connect(dbpath.as_uri()+"?mode=ro", uri=True) as db:
        assert db.execute("SELECT count(*) FROM local_resident_ipc_pins").fetchone()[0] == 0
        for n in range(3):
            # Use only recovered bytes from the authenticated bundle, paired
            # with the separately retained digest from the controlled receiver.
            saved = []
            for id_ in ("resident-ipc-"+obs["pins"][n], ids[n].replace("resident_file_write-", "resident_pipe_trace-", 1)):
                raw, = db.execute("SELECT payload FROM events WHERE id=? AND run_id=?", (id_,run)).fetchone()
                path = out/("imported-"+id_+".json")
                path.write_bytes(raw.encode())
                saved.append(path)
            assert approve("receiver-approve-"+str(n), n, home="receiver", receipt=saved[0], witness=saved[1])["effect_id"] == ids[n]
    result["receiver"] = [query("restored-dedicated", unique, "receiver", "bound"),
                          query("restored-shared", shared, "receiver", "ambiguous")]
    result["restored_zip"] = replay("restored", "receiver", [], ["bound","ambiguous"])
    # Negative controls modify only the throwaway receiver after signed replay.
    # Keep the captured originals intact and restore each field before moving on.
    result["tamper"] = {}
    with sqlite3.connect(dbpath) as db:
        for i, (event, field, value) in enumerate(((unique,"source","agentprov_ebpf"), (unique,"pid",0),
                (w,"source","self_reported"), (w,"pid",0), (unique,"event_type","openat"),
                (unique,"payload",'{"source":"resident_linux_strace","grade":"verified"}'))):
            old, = db.execute("SELECT "+field+" FROM events WHERE id=?",(event,)).fetchone()
            try:
                db.execute("UPDATE events SET "+field+"=? WHERE id=?",(value,event))
                db.commit()
                result["tamper"][str(i)] = query("tamper-"+str(i), unique, "receiver", "unknown")["grade"]
            finally:
                db.execute("UPDATE events SET "+field+"=? WHERE id=?",(old,event))
                db.commit()
    query("restored-after-controls", unique, "receiver", "bound")
    (out/"result.json").write_text(json.dumps(result, indent=2)+"\n")
    print(out/"result.json")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "capture", "out"):
        ap.add_argument("--"+name, type=Path, required=True)
    args = ap.parse_args()
    os.umask(0o077)
    accept(args.binary.resolve(strict=True), args.capture.resolve(strict=True), args.out.resolve())
