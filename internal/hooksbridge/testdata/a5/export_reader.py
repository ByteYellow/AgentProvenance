"""Build two selective reading copies: python3 export_reader.py AGENTPROV NEW_DIR."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import ZipFile

from replay import check, replay


def export(binary, root, view, signer, policy):
    capture = json.loads(Path(__file__).with_name("arm64.json").read_text())
    run = capture["harness"]["run"]
    if view == "scope_only":
        del capture["harness"]["dispatch"]
    zip_path = root / (view + ".zip")
    with tempfile.TemporaryDirectory(dir=root) as store:
        report, candidates = replay(binary, store, capture, view == "dispatch")
        cli = [binary, "--data-dir", store]
        # A real local exporter-process observation, outside the ARM64 call windows.
        pid = os.getpid()
        control = subprocess.check_output(cli + [
            "telemetry", "ingest", "--run", run, "--source", "a5_export_control", "--pid", str(pid),
            "--type", "process_observed", "--payload", json.dumps({"pid": pid, "purpose": "export control"}),
        ], text=True).split()[0]
        check(control.startswith("event_id=evt-"), "missing export control")
        excluded = "3/" + control.split("=", 1)[1]
        subprocess.run(cli + ["dashboard", "export", "--delivery", "derived", "--run", run,
                              "--exporter-id", "a5-test", "--sign-key", signer,
                              "--exclude-record", excluded, "--output", zip_path], check=True)
    def verify(path):
        v = json.loads(subprocess.check_output([binary, "evidence", "verify-view", path,
                                               "--trust-policy", policy]))
        check(v["file_integrity"] == "passed" and v["derived_signature"]["trusted"] is True,
              "untrusted or damaged reader")
        return v

    verification = verify(zip_path)
    with ZipFile(zip_path) as archive:
        inv = json.loads(archive.read("export-inventory.json"))
        raw = archive.read("record-selection.json")
        check(hashlib.sha256(raw).hexdigest() == inv["record_selection"]["sha256"], "selection digest")
        sel = json.loads(raw)
        records = sel["records"]
        wanted = {"3/" + i["event"]["id"] for i in report} | {"2/" + c for c in capture["harness"]["proposed"]}
        check(sel["selection"]["exclude_records"] == [excluded] and len(records) == 5
              and {r["id"] for r in records if r["included"]} == wanted
              and [r["id"] for r in records if not r["included"]] == [excluded]
              and inv["events"] == 2 and inv["delivery_mode"] == "derived", "wrong export selection")
        archive.extractall(root / view)  # ZIP just produced by the local CLI.
    verify(root / view)
    check(verification["manifest"]["projection"]["implementation_sha256"] ==
          hashlib.sha256(binary.read_bytes()).hexdigest(), "manifest does not bind the tested binary")
    (root / (view + "-verification.json")).write_text(json.dumps(verification, indent=2) + "\n")
    return dict(zip_sha256=hashlib.sha256(zip_path.read_bytes()).hexdigest(), excluded=excluded,
                rows=[dict(event=i["event"]["id"], grade=i["attribution"]["grade"],
                           pid=i["raw_identity"]["pid"], process=i["raw_identity"]["process_id"],
                           owner=i["resolved_context"].get("tool_call_id"),
                           candidates={k: candidates[k] for k in i["match"].get("candidate_binding_ids", [])})
                      for i in report])


if __name__ == "__main__":
    binary, root = map(Path, sys.argv[1:])
    root.mkdir()
    with tempfile.TemporaryDirectory(dir=root) as temp:
        signer, pub = Path(temp) / "exporter.key", Path(temp) / "exporter.pub"
        subprocess.run([binary.resolve(), "forensics", "keygen", "--priv", signer, "--pub", pub],
                       check=True, stdout=subprocess.DEVNULL)
        key = bytes.fromhex(pub.read_text().strip())
        policy = root / "recipient-trust.json"
        policy.write_text(json.dumps(dict(schema_version="agentprovenance.reader_trust/v1", id="a5-test",
                              keys=[dict(public_key_hex=key.hex(), key_id=hashlib.sha256(key).hexdigest()[:16],
                                         roles=["exporter"])])))
        expected = {v: export(binary.resolve(), root, v, signer, policy) for v in ("dispatch", "scope_only")}
    (root / "cli-oracle.json").write_text(json.dumps(expected, indent=2) + "\n")
