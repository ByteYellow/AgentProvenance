"""Drive the shipping CLI; the witness file is read only after the sensor seals."""
import argparse
import base64
import gzip
import hashlib
import json
import os
import sqlite3
from pathlib import Path
import subprocess
import uuid
import zipfile


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inspect_zip(path, ids):
    grades, edges = {}, set()
    def visit(v):
        if isinstance(v, list):
            for x in v:
                visit(x)
        elif isinstance(v, dict):
            ident = v.get("id")
            if isinstance(ident, str) and ident in ids and "attribution" in v:
                grade = v["attribution"]["grade"]
                assert grades.setdefault(ident, grade) == grade
            if v.get("edge_type") == "uv_worker_dispatch":
                edges.add(v["to_id"].removeprefix("runtime_event/"))
            for x in v.values():
                visit(x)
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            if name.startswith("data/") and name.endswith(".js"):
                raw = z.read(name)
                prefix = ('window.AgentProvOffline.accept("' + name[:-3] + '.json.gz","').encode()
                assert raw.startswith(prefix) and raw.endswith(b'");')
                visit(json.loads(gzip.decompress(base64.b64decode(raw[len(prefix):-3]))))
    return grades, sorted(edges)


def main(a):
    out = a.out.resolve()
    out.mkdir(mode=0o711, exist_ok=False)
    work = out/"work"
    work.mkdir(mode=0o755)
    (work/"input").write_bytes(b"local A4 acceptance")
    witness = work/"input.callbacks"
    witness.touch(mode=0o600)
    os.chown(witness, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))
    run, session = "uv-"+uuid.uuid4().hex, "controlled-node"
    env = dict(PATH=os.defpath, HOME=str(out), SUDO_UID=os.environ["SUDO_UID"], SUDO_GID=os.environ["SUDO_GID"])
    def cli(label, *args, store="local", text=False):
        p = subprocess.run([str(a.binary), "--lang","en","--data-dir",str(out/store),*map(str,args)], env=env,
                           capture_output=True, timeout=90)
        (out/(label+".stdout")).write_bytes(p.stdout)
        (out/(label+".stderr")).write_bytes(p.stderr)
        assert p.returncode==0,(label,p.stderr[-1200:])
        return None if text else json.loads(p.stdout)
    def launch(label,node,requests):
        flags=[v for req in requests for v in ["--request",req]]
        return cli(label,"telemetry","node-worker","--run",run,"--session",session,"--node",node,"--marker",a.marker,
                   "--file","input","--workspace",work,"--module",a.module,*flags)
    def query(label,event,store="local"):
        return cli(label,"telemetry","correlations","--run",run,"--event",event,"--json",store=store)["correlations"][0]["attribution"]
    result=launch("dispatch",a.node,["left","right"])
    assert result["status"]=="sealed" and len(result["Events"])==4,result
    with sqlite3.connect((out/"local/agentprov.db").as_uri()+"?mode=ro",uri=True) as db:
        seal,body=db.execute("SELECT sha256,body FROM local_uv_batches WHERE run_id=? AND epoch=?",(run,result["epoch"])).fetchone()
    assert hashlib.sha256(body.encode()).hexdigest()==seal
    (out/"sealed-batch.json").write_bytes(body.encode())
    batch=json.loads(body)
    ids=set(result["Events"])
    recorded=cli("operations","telemetry","list","--run",run,"--type","uv_worker_openat","--json")["events"]
    truth={(w["pid"],w["fd"]):w["call"] for w in map(json.loads,witness.read_text().splitlines())}
    assert len(truth)==len(recorded)==4
    grades, bound, by_call={},set(),{}
    for row in recorded:
        op=row["payload"];op=json.loads(op) if isinstance(op,str) else op
        event=row["id"]
        detail=cli("q-"+event,"telemetry","correlations","--run",run,"--event",event,"--json")["correlations"][0]
        at=detail["attribution"]; checked=detail["worker_observation"]
        assert checked["operation"]=="openat" and checked["tid"]==op["worker_tid"] and checked["request_generation"]==op["request_generation"]
        owner=truth.pop((op["pid"],op["installed_fd"]))
        assert op["worker_birth_boottime_ns"] and op["openat_start_monotonic_ns"] and op["batch_sha256"]==seal
        assert at["hops"][-1]["grade"]=="verified" and at["hops"][-1]["origin"]=="independently_witnessed"
        assert all(h["rule_version"]=="agentprov.resident_executor/v1" for h in at["hops"])
        grades[event]=at["grade"]
        if owner=="main-thread":
            assert op["worker_tid"]==op["pid"] and at["grade"]=="unknown" and "shared_worker" not in at["reasons"],at
        elif owner is not None:
            assert op["worker_tid"]!=op["pid"] and detail["resolved_context"]["tool_call_id"]==owner
            assert at["grade"]=="bound" and at["hops"][0]["from"]=="tool/"+owner and at["hops"][0]["origin"]=="executor_attested"
            assert op["request_generation"]>0
            bound.add(event);by_call[op["registration_refs"][0]]=event
        else:
            assert at["grade"]=="ambiguous" and "shared_worker" in at["reasons"] and detail["match"]["candidate_count"]==len(op["registration_refs"])==2
            ambiguous=event
    assert not truth and set(grades)==ids and len(bound)==2
    for label,node,req in [("unsupported",a.unsupported,"unsupported"),("metadata",a.node,"metadata")]:
        gap=launch(label,node,[req])
        assert gap["status"]=="degraded"
        at=query("q-"+label,gap["Events"][0])
        assert at["grade"]=="unknown" and "telemetry_degraded" in at["reasons"]
    drop=result["Registrations"][0]
    zips={}
    for label,args in [("full",[]),("partial",["--exclude-record","3/"+drop])]:
        z=out/(label+".zip")
        cli("export-"+label,"dashboard","export","--run",run,"--output",z,*args,text=True)
        actual,edges=inspect_zip(z,ids)
        want=grades.copy()
        if args:
            want[by_call[drop]]=want[ambiguous]="unknown"
        assert actual==want and set(edges)=={k for k,v in want.items() if v=="bound"},(label,actual,edges,want)
        zips[label]=dict(grades=actual,edges=edges,sha256=sha(z))
    bundle=cli("bundle","forensics","export",run,"--json")
    cli("import","forensics","import",bundle["path"],"--allow-unverified","--json",store="recipient")
    for event in sorted(ids):
        assert query("imported-"+event,event,"recipient")["grade"]=="unknown"
    summary=dict(run=run,node=batch["NodeVersion"],image_sha256=batch["ImageSHA256"],sealed_batch_sha256=seal,
                 command_sha256=sha(a.binary),independent_held_fds=4,witness_sha256=sha(witness),
                 grades=grades,replays=zips,bundle_sha256=sha(Path(bundle["path"])),recipient="unknown",
                 unsupported="telemetry_degraded",metadata_only="telemetry_degraded")
    (out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print(out/"summary.json")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ["binary","node","unsupported","module","marker","out"]:
        p.add_argument("--"+arg,type=Path,required=True)
    main(p.parse_args())
