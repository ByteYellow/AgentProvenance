"""Offline acceptance: python3 replay.py /path/to/agentprov [capture.json]."""

import json
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path


def check(ok, message):
    if not ok:
        raise ValueError(message)


def check_generation(row):
    boot, pid, ticks = row["process"].split(":")
    check(boot and int(pid) == row["pid"] and int(ticks) > 0, "inconsistent OS generation")


def replay(binary, directory, capture, with_dispatch):
    h = capture["harness"]
    run = h["run"]

    def cli(*args, stdin=None):
        return subprocess.run([binary, "--data-dir", directory, *args], check=True,
                              input=stdin, stdout=subprocess.PIPE, text=True).stdout

    calls = set(h["proposed"])
    check(len(calls) == len(h["proposed"]) == len(h["returned"]) == 2
          and set(h["returned"]) == calls, "expected two completed native calls")
    hooks = h["hooks"]
    starts = {e["tool_use_id"]: e["timestamp"] for e in hooks if e["hook_event_name"] == "PreToolUse"}
    ends = {e["tool_use_id"]: e["timestamp"] for e in hooks if e["hook_event_name"] == "PostToolUse"}
    check(len(hooks) == 4 and calls == starts.keys() == ends.keys(), "missing callback pair")
    summary = json.loads(cli("hooks", "bridge", "--run", run, "--correlate=false",
                             stdin="".join(json.dumps(e) + "\n" for e in hooks)))
    check(summary["summary"]["tool_calls"] == 2, "bridge lost a tool call")

    expected = {}
    if with_dispatch:
        receipts = {r["call"]: r for r in h["dispatch"]}
        check(len(h["dispatch"]) == 2 and receipts.keys() == calls, "invalid dispatch set")
    for call in sorted(calls):
        args = ["telemetry", "bind", "--run", run, "--tool-call", call,
                "--cgroup-id", h["cgroup"], "--ended-at", ends[call]]
        cli(*args, "--started-at", starts[call], "--source", "harness_tool_call_scope")
        if with_dispatch:
            r = receipts[call]
            check_generation(r)
            check(datetime.fromisoformat(starts[call]) <= datetime.fromisoformat(r["timestamp"]),
                  "dispatch precedes tool entry")
            expected[r["process"]] = call
            cli(*args, "--started-at", r["timestamp"], "--source", "control_exec",
                "--process", r["process"], "--pid", str(r["pid"]))

    peers = capture["witnesses"]
    generations = {w["process"] for w in peers}
    check(len(peers) == len(generations) == 2, "expected two distinct OS peers")
    for w in peers:
        check_generation(w)
        check(w["cgroup"] == h["cgroup"], "witness outside capture scope")
        check(all(datetime.fromisoformat(starts[c]) <= datetime.fromisoformat(w["timestamp"])
                  <= datetime.fromisoformat(ends[c]) for c in calls), "calls did not overlap witness")
        cli("telemetry", "ingest", "--run", run, "--source", "a5_unix_peercred",
            "--type", "network_connect", "--pid", str(w["pid"]), "--process", w["process"],
            "--cgroup-id", w["cgroup"], "--timestamp", w["timestamp"],
            "--payload", json.dumps({"dst": w["dst"]}))
    bindings = json.loads(cli("telemetry", "bindings", "--run", run, "--json"))["bindings"]
    candidates = {b["id"]: b["tool_call_id"] for b in bindings}
    report = json.loads(cli("telemetry", "correlations", "--run", run, "--json"))["correlations"]
    check(len(report) == 2 and {i["raw_identity"]["process_id"] for i in report} == generations,
          "offline report lost a witness")
    for item in sorted(report, key=lambda i: i["raw_identity"]["pid"]):
        key = item["raw_identity"]["process_id"]
        grade = item["attribution"]["grade"]
        owner = item["resolved_context"].get("tool_call_id")
        match = item["match"]
        alternatives = sorted(candidates[b] for b in match.get("candidate_binding_ids", []))
        if with_dispatch:
            check(grade == "bound" and owner == expected[key] and
                  item["binding"]["binding_source"] == "control_exec", f"wrong dispatch: {item}")
        else:
            check(grade == "ambiguous" and not owner and match["candidate_count"] == 2
                  and alternatives == sorted(calls), f"guessed call: {item}")
        print(json.dumps(dict(view="dispatch" if with_dispatch else "scope_only",
                              process=key, grade=grade, call=owner, candidates=alternatives)))
    return report, candidates


if __name__ == "__main__":
    capture = json.loads((Path(sys.argv[2]) if len(sys.argv) > 2 else
                          Path(__file__).with_name("arm64.json")).read_text())
    for with_dispatch in [True, False]:
        if not with_dispatch:
            del capture["harness"]["dispatch"]
        with tempfile.TemporaryDirectory() as store:
            replay(Path(sys.argv[1]).resolve(), store, capture, with_dispatch)
