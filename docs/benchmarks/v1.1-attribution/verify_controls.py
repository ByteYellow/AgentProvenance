"""Recompute the published control summaries using only the shipped counters."""

import json
from pathlib import Path
from statistics import median


INPUT = Path(__file__).resolve().parent / "inputs"


def load(name):
    return json.loads((INPUT / name).read_bytes())


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def ratio(seen, truth):
    require(0 <= seen <= truth and truth > 0, "Invalid retention count")
    return {"retained": seen, "truth": truth, "rate": seen / truth}


def main():
    controls = load("fixed-budgets.json")
    first, slots, cost = (controls[k] for k in ("encoding", "slots", "wire13"))
    require([x["trial"].split("-")[-1] for x in first["trials"]] == list("ABBA"),
            "Incorrect encoding run order")
    encoding = [
        {"run": t["trial"], "enoent": ratio(t["retained"][1], t["truth"][1])}
        for t in first["trials"]
    ]
    require([t["arm"] for t in slots["trials"]] == list("ABCCBA"), "Incorrect slot run order")
    pooled = {}
    for arm in "ABC":
        rows = [t for t in slots["trials"] if t["arm"] == arm]
        pooled[arm] = {
            kind: ratio(sum(t[kind]["retained"] for t in rows), sum(t[kind]["truth"] for t in rows))
            for kind in ("open", "missing")
        }
    require(all(t[k]["monotonic_mismatches"] == 0 for t in slots["trials"] for k in ("open", "missing")),
            "A retained operation changed its original time")

    pairs = cost["pairs"]
    require([p["block"] for p in pairs] == list(range(12)), "Incorrect wire13 blocks")
    cpu = median(p["default_cpu_s"] / p["release_cpu_s"] for p in pairs)
    output = median(p["default_bytes"] / p["release_bytes"] for p in pairs)
    flood = cost["flood"]
    require(all(flood[k] == 0 for k in ("duplicate", "identity_conflict", "wrong_result")),
            "Flood evidence does not match its operation identities and outcomes")

    claude = load("recount.json")
    call, launch = claude["call"], claude["launch"]
    require(call["truth_known"] == call["correct"] + sum(call["loss"].values()),
            "Call counter does not reconcile")
    require(sum(x["call_grade"] == "abstain" and x["frozen_run_only"] for x in claude["loss_rows"])
            == call["loss"]["abstain"], "Missing Run-only loss rows")
    require(sum(x["physical_grade"] == "no_claim" for x in claude["loss_rows"])
            == launch["dispositions"]["no_claim"], "Missing launch loss rows")

    print(json.dumps({
        "encoding_enoent": encoding,
        "short_batch_and_slots": pooled,
        "wire13": {"cpu": cpu, "output_bytes": output, "flood": ratio(flood["seen"], flood["truth"]),
                   "gate_pass": cpu <= 1.05 and output < 2 and flood["seen"] == flood["truth"] == 600},
        "historical_claude_processes": {"call": call, "launch": launch},
    }, indent=2))


if __name__ == "__main__":
    main()
