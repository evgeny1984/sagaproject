#!/usr/bin/env python3
"""P2-R01 regression control (offline, at review): the comparator's functional observation of the P1 attempt 5 evidence
equals the frozen observations minus the legacy technical keys.

usage: p1_regression.py COMPARE_PY V38_EVALUATE_PY P1_EVIDENCE_DIR FROZEN_OBSERVATIONS_JSON
The P1 evidence uses the Camunda.Worker 0.12.0 log wording, so the 0.12.0 fetch-failure pattern is applied for this run.
"""
import importlib.util, json, sys


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cmp_, v38 = load("compare", sys.argv[1]), load("evaluate_v38", sys.argv[2])
ev, frozen = sys.argv[3], json.load(open(sys.argv[4], encoding="utf-8"))
cmp_.WORKER_FETCH_FAILURE = r'Failed receiving of external tasks\. Reason: "([^"]*)"'
cmp_.WORKER_FETCH_FAILURE_ANY = "Failed receiving of external tasks"
oracle = json.load(open(v38.os.path.join(v38.HERE, "oracle.json"), encoding="utf-8"))
kv = {n: dict(l.split("=", 1) for l in open(f"{ev}/{n}", encoding="utf-8").read().splitlines() if "=" in l)
      for n in ("phase-a.ok", "phase-b.ok")}
window = (int(kv["phase-b.ok"]["start_epoch"]), int(kv["phase-b.ok"]["end_epoch"]))
got = cmp_.observe(ev, oracle, {}, kv, window)
want = {k: v for k, v in frozen.items() if k not in ("build", "closure", "D10", "D11")}
same = json.dumps(got, sort_keys=True) == json.dumps(want, sort_keys=True)
print("P1_REGRESSION", "EQUAL" if same else "DIFFERENT", sorted(set(got) ^ set(want)))
if not same:
    for k in want:
        if got.get(k) != want[k]:
            print("  differs:", k)
sys.exit(0 if same else 1)
