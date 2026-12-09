"""Recount A1 from the opened P01-P40 anonymized grades, offline.

Usage: python3 -B recount.py /path/to/AgentProvenance-P40-heldout-ARM64-20261208

This checks the prediction locks before reading any grade. It independently
recounts Call dispositions from the ledger, but uses the already adjudicated
match and physical-grade fields. No source archive, raw Sensor stream, bridge,
transcript, task, or credential is opened. Only anonymous references are printed.
"""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys


PLAN = "561a4fc8e117580b4ed24caecaaf003c4f71de07847dccae3c35266660f8374b"
ARM, CLIENT = "default", "claude_code"
PAIRED = {"paired", "paired_entry_only"}
LAUNCH_WRONG = {"wrong_call", "right_call_wrong_launch", "wrong_scope",
                "wrong_performing_process", "external_false"}
FROZEN = ("native_public", "production_stops", "native_pairing", "native_metrics",
          "quality_field_grade", "quality_field_witness", "native_witness")
PUBLIC_META = {"public-freeze.json", "application.json", "scope.json"}
PUBLIC = re.compile(r"public-freeze\.json|application\.json|scope\.json|sensor\.jsonl|"
                    r"bridge\.jsonl|transcripts/[0-9]+\.jsonl")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def directory(path):
    require(path.is_dir() and not path.is_symlink(), "missing or linked directory")
    return path


def data(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1,
            "missing or linked evidence file")
    return path.read_bytes()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path):
    return json.loads(data(path))


def lock_seat(path, execution_hash, cli):
    slot = path.name
    raw = data(path / "prediction-lock.json")
    lock = json.loads(raw)
    transfer, started = (read(path / name) for name in ("transfer.json", "started.json"))
    public, prediction = (directory(path / name) for name in ("public-input", "prediction"))
    require(lock["schema"] == "agentprov.study.t1-prediction/v1"
            and lock["slot"] == lock["question_id"] == started["slot"] == transfer["slot"] == slot
            and lock["arm"] == started["arm"] == ARM and lock["client"] == CLIENT
            and lock["cli_sha256"] == cli and lock["archive_sha256"] == transfer["archive_sha256"],
            f"{slot}: prediction registration mismatch")
    inputs = lock["inputs"]
    require(PUBLIC_META | {"sensor.jsonl", "bridge.jsonl"} <= inputs.keys()
            and all(PUBLIC.fullmatch(name) for name in inputs)
            and inputs["sensor.jsonl"] == transfer["files"]["public/sensor.jsonl"],
            f"{slot}: invalid public input manifest")
    metadata = {name: data(public / name) for name in PUBLIC_META}
    freeze = json.loads(metadata["public-freeze.json"])
    require(all(digest(blob) == inputs[name] for name, blob in metadata.items())
            and freeze["schema"] == "native.field.public-inputs/v1"
            and freeze["slot"] == slot and freeze["client"] == CLIENT
            and freeze["run"] == lock["run"] == json.loads(metadata["scope.json"])["run"]
            == "native-field-" + slot.lower()
            and freeze["enrollment_sha256"] == started["freeze"] == execution_hash
            and freeze["members"] == {k: v for k, v in inputs.items() if k != "public-freeze.json"},
            f"{slot}: public freeze mismatch")
    outputs = lock["predictions"]
    require(set(outputs) == {p.name for p in prediction.iterdir()}
            == {"prediction.json", "commands.json"}, f"{slot}: invalid prediction inventory")
    pred = data(prediction / "prediction.json")
    require(digest(pred) == outputs["prediction.json"]
            and digest(data(prediction / "commands.json")) == outputs["commands.json"]
            and (path / "prediction-lock.json").stat().st_mtime_ns < (path / "grade.json").stat().st_mtime_ns,
            f"{slot}: changed prediction or invalid local lock order")
    return lock, digest(raw), pred


def disposition(row, level, depth):
    prediction, owner = row[level], row["owner"][:depth]
    if row["outside"]:
        return "external_false" if prediction["state"] == "claim" and prediction["owner"][0] == 1 else "external"
    if not all(owner):
        return "unknown_truth"
    if row["match"] not in PAIRED:
        return row["match"]
    if prediction["state"] != "claim":
        return prediction["state"]
    if prediction["owner"] != owner:
        return "wrong"
    return "correct" if prediction["supported"] else "correct_identity_only"


def score_seat(path, locked):
    slot = path.name
    lock, lock_hash, pred_bytes = locked
    pred = json.loads(pred_bytes)
    raw = data(path / "grade.json")
    grade = json.loads(raw)
    require(grade["schema"] == "agentprov.study.t1-grade/v1"
            and grade["slot"] == grade["question_id"] == pred["slot"] == slot
            and grade["arm"] == ARM and grade["client"] == CLIENT
            and grade["cli_sha256"] == pred["candidate_sha256"] == lock["cli_sha256"]
            and grade["source_sha256"] == lock["archive_sha256"]
            and grade["prediction_lock_sha256"] == lock_hash
            and grade["prediction_sha256"] == lock["predictions"]["prediction.json"]
            and pred["source_sha256"] == lock["inputs"]["public-freeze.json"]
            and pred["schema"] == "native.field.candidate/v1" and pred["run"] == lock["run"],
            f"{slot}: grade-to-prediction chain mismatch")
    process = [r for r in grade["ledger"] if r["kind"] == "exec"]
    require(len({r["row"] for r in process}) == len(process), f"{slot}: duplicate grade row")
    known = {level: [r for r in process if not r["outside"] and all(r["owner"][:depth])]
             for level, depth in (("run", 1), ("call", 3), ("physical", 4))}
    native = {v["line"]: v for v in pred["native_launches"]}
    require(len(native) == len(pred["native_launches"])
            and len(pred["rows"]) == pred["intake"]["read"] == grade["sensor"]["rows"],
            f"{slot}: inconsistent product readback")
    for r in process:
        require(all(disposition(r, level, depth) == r[level + "_grade"]
                    for level, depth in (("run", 1), ("call", 3))),
                f"{slot}: inconsistent ledger disposition")
    rows, used = [], set()
    for r in known["call"]:
        lines = r["sensor_lines"]
        require(bool(lines) == (r["match"] in PAIRED) and not used.intersection(lines)
                and all(1 <= n <= len(pred["rows"]) and pred["rows"][n-1]["line"] == n for n in lines),
                f"{slot}: inconsistent process pairing")
        used.update(lines)
        anchors = [(n, native[n]["status"], native[n].get("root_line")) for n in lines if n in native]
        require(anchors == [(v["line"], v["status"], v.get("root_line")) for v in r["launches"]],
                f"{slot}: ledger launch does not match frozen readback")
        if r["call_grade"] == r["physical_grade"] == "correct":
            continue
        product = [pred["rows"][n-1]["prediction"] for n in lines]
        run_only = bool(product) and not anchors and all(
            x and x.get("run") == lock["run"] and not x.get("tool") and not x.get("edges") for x in product)
        rows.append({k: r[k] for k in ("row", "trace_lines", "sensor_lines", "match", "truth_basis",
                                       "outcome", "call_grade", "physical_grade")} |
                    {"slot": slot, "frozen_run_only": run_only, "launch_statuses": [a[1] for a in anchors]})
    call = Counter(r["call_grade"] for r in known["call"])
    launch = Counter(r["physical_grade"] for r in known["physical"])
    run = Counter(r["run_grade"] for r in known["run"])
    reported = grade["key_behaviors"]["process"]
    require(reported == grade["by_operation"]["exec"], f"{slot}: process is not exec")
    external = sum(r["match"] in PAIRED and r["call_grade"] == "external_false" for r in process)
    for level, counts in (("run", run), ("call", call), ("physical", launch)):
        ref = reported["physical"] if level == "physical" else reported["levels"][level]
        require((sum(counts.values()), counts["correct"], len([r for r in known[level] if r["match"] in PAIRED]))
                == (ref["truth_known"], ref["correct"], ref["strictly_paired_known" if level == "physical"
                                                                 else "observed_known"]),
                f"{slot}: per-seat {level} totals disagree")
    require((call["abstain"], call["unobserved"], call["alignment_unknown"], call["wrong"], external)
            == tuple(reported["levels"]["call"][k] for k in
                     ("known_abstain", "known_unobserved", "known_alignment_unknown", "known_wrong", "external_false"))
            and sum(launch[k] for k in LAUNCH_WRONG) == reported["physical"]["known_wrong"],
            f"{slot}: per-seat loss totals disagree")
    return run, call, launch, external, {
        "slot": slot, "ledger_sha256": digest(raw), "lock_sha256": lock_hash,
        "call": dict(call), "launch": dict(launch),
    }, rows


def recount(root):
    arm = directory(root / ARM)
    plan_bytes, execution_bytes = data(root / "plan.json"), data(arm / "execution.json")
    plan, execution = json.loads(plan_bytes), json.loads(execution_bytes)
    execution_hash = digest(execution_bytes)
    slots = [f"P{i:02}" for i in range(1, 41)]
    require(digest(plan_bytes) == PLAN and plan["arms"] == {ARM: execution_hash}
            and plan["order"] == [[slot, ARM] for slot in slots]
            and sorted(execution["seats"]) == slots and plan["queue_sha256"] == execution["queue_sha256"],
            "not the opened P01-P40 registration")
    scripts = directory(directory(root / "freeze") / "scripts")
    for name in FROZEN:
        filename = f"attribution_{name}.py"
        require(digest(data(scripts / filename)) == execution["instruments"][filename],
                "changed frozen scoring component")
    selected = [directory(arm / slot) for slot in slots if execution["seats"][slot]["client"] == CLIENT]
    require(len(selected) == 20, "wrong Claude cohort")
    locked = {s: lock_seat(s, execution_hash, execution["linux_binaries"]["product"]) for s in selected}
    run, call, launch, external, seats, rows = Counter(), Counter(), Counter(), 0, [], []
    for s in selected:
        r, c, l, e, seat, loss = score_seat(s, locked.pop(s))
        run.update(r)
        call.update(c)
        launch.update(l)
        external += e
        seats.append(seat)
        rows.extend(loss)
    names = ("unobserved", "alignment_unknown", "abstain", "wrong")
    require(set(call) <= {*names, "correct"}, "additional Call disposition; review separately")
    return {"scope": "P01-P40 / default / claude_code / exec", "plan_sha256": PLAN,
            "execution_sha256": execution_hash,
            "run": {"correct": run["correct"], "truth_known": sum(run.values()), "unobserved": run["unobserved"]},
            "call": {"correct": call["correct"], "truth_known": sum(call.values()),
                     "strictly_paired": sum(call[k] for k in ("correct", "abstain", "wrong")),
                     "loss": {k: call[k] for k in names}, "paired_external_false": external},
            "launch": {"correct": launch["correct"], "truth_known": sum(launch.values()),
                       "dispositions": dict(launch), "wrong": sum(launch[k] for k in LAUNCH_WRONG),
                       "call_correct_launch_missing": sum(r["call_grade"] == "correct" for r in rows)},
            "seats": seats, "loss_rows": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    try:
        result = recount(args.root.resolve(strict=True))
    except (KeyError, TypeError, IndexError, OSError, json.JSONDecodeError):
        sys.exit("A1 recount rejected: missing or malformed evidence")
    except ValueError as exc:
        sys.exit(f"A1 recount rejected: {exc}")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
