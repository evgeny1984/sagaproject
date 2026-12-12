#!/usr/bin/env python3
"""AI-CICD-01 isolated deployment smoke verdict (AC-15; stdlib only; run with python3 -I).

usage: deploy_smoke.py ORACLE_JSON COMPARE_PY EVIDENCE_DIR
EVIDENCE_DIR holds the driver output of the deployment smoke: q03.txt, q04.txt, q05.txt (start + wait), dump.txt (driver
dump) and worker.log. The business results of Q03, Q04 and Q05 are judged against the reviewed oracle with the parsing
helpers of the EQUIV comparator (start/wait records, engine history), so the smoke and the qualification share one
definition of "correct". Exit 0 PASS, 1 FAIL, 2 INCOMPLETE.
"""
import importlib.util, json, sys

CASES = ("Q03", "Q04", "Q05")


def load_compare(path):
    spec = importlib.util.spec_from_file_location("compare", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def judge(c, oracle, ev):
    h = c.History(c.sections(c.read(ev, "dump.txt"), "smoke dump", c.DUMP_SECTIONS), "smoke dump")
    log = c.read(ev, "worker.log")
    diffs = {}
    for case in CASES:
        t = c.read(ev, case.lower() + ".txt")
        pid = c.started(t, case)
        c.need(pid, f"{case}: start rejected")
        i = h.get(case, pid, case)
        c.need(c.consistent_wait(t, case, i), f"{case}: not finished")
        e, d = oracle["cases"][case], []
        if c.outcome(i) != e["D3"]:
            d.append(f"D3 {c.outcome(i)}")
        if i["path"] != oracle["paths"][e["D6"]]:
            d.append(f"D6 {i['path']}")
        for k, v in {**e.get("D4", {}), **e.get("D5a", {})}.items():
            if i["vars"].get(k) != v:
                d.append(f"{k} {i['vars'].get(k)}")
        d += [f"{k} present" for k in e.get("absent", []) if k in i["vars"]]
        if "worker_stdout_contains" in e and e["worker_stdout_contains"] not in log:
            d.append("worker stdout marker missing")
        diffs[case] = d
    return diffs


def main(argv):
    if len(argv) != 4:
        print(__doc__); return 2
    try:
        c = load_compare(argv[2])
        oracle = json.load(open(argv[1], encoding="utf-8"))
        diffs = judge(c, oracle, argv[3])
    except Exception as x:  # any unreadable or inconsistent evidence is INCOMPLETE, never a pass
        print(f"SMOKE INCOMPLETE: {type(x).__name__}: {x}"); return 2
    for case, d in diffs.items():
        print(("ok   " if not d else "FAIL ") + case + ("" if not d else ": " + "; ".join(d)))
    bad = [k for k, d in diffs.items() if d]
    print("SMOKE " + ("PASS" if not bad else "FAIL: " + ", ".join(bad)))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
