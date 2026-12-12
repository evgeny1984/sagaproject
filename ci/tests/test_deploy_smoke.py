#!/usr/bin/env python3
"""AC-15 (E-OFF): deployment smoke verdict on synthetic driver evidence (P2-PR04). No deployment is executed."""
import copy, contextlib, importlib.util, io, json, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..")
spec = importlib.util.spec_from_file_location("smoke", os.path.join(HERE, "..", "deploy_smoke.py"))
sm = importlib.util.module_from_spec(spec); spec.loader.exec_module(sm)
ORACLE = os.path.join(ROOT, "test", "equiv", "oracle.json")
COMPARE = os.path.join(ROOT, "test", "equiv", "compare.py")
KEY = "aicicd01_car_booking_fixture"
BOOKED = ["Start_Booking", "Task_BookCar", "End_Booked"]
CANCELLED = ["Start_Booking", "Task_BookCar", "Boundary_BookingFailed", "Task_CancelCar", "End_Cancelled"]
S = lambda v: {"type": "String", "value": v}
GOOD = {
    "Q03": {"path": BOOKED, "vars": {"CARTYPE": S("SYNTH-COMPACT"), "CAR-MESSAGE": S("Reserving car now: SYNTH-COMPACT!")}},
    "Q04": {"path": CANCELLED, "vars": {"errCode": S("BookingFailed"), "CANCEL-CAR-MESSAGE": S("Cancelling car now.")}},
    "Q05": {"path": CANCELLED, "vars": {"errCode": S("BookingFailed"), "CANCEL-CAR-MESSAGE": S("Cancelling car now.")}},
}


def write(d, cases, started=None, finished=None, log="info: Program[0]\n      Cancelling car now...\n", dump_ok=True):
    pi, act, var = [], [], []
    for bk, c in cases.items():
        pid = "pi-" + bk
        pi.append({"id": pid, "businessKey": bk, "processDefinitionKey": KEY, "state": "COMPLETED", "endTime": "t"})
        act += [{"processInstanceId": pid, "activityId": a, "durationInMillis": 1} for a in c["path"]]
        var += [{"processInstanceId": pid, "name": k, **v} for k, v in c["vars"].items()]
        st = (started or {}).get(bk, "ok"); fin = (finished or {}).get(bk, True)
        body = json.dumps({"id": pid, "businessKey": bk})
        rec = f"HTTP 200\n{body}\nSTARTED {bk} {pid} 2026-12-12T00:00:00Z\n" if st == "ok" else \
              f"HTTP 500\nerror\nSTART_REJECTED {bk} 500 2026-12-12T00:00:00Z\n"
        rec += (f"FINISHED {bk} 1 s\n" if fin else f"NOT_FINISHED {bk} 60 s\n")
        open(os.path.join(d, bk.lower() + ".txt"), "w").write(rec)
    secs = {"process-instance": pi, "activity-instance": act, "variable-instance": var, "external-task-log": [],
            "incident": [], "locked-external-tasks": {"count": 0}}
    dump = "".join(f"### {k}\nHTTP 200\n{json.dumps(v)}\n" for k, v in secs.items()) + "### end\n"
    if dump_ok:
        open(os.path.join(d, "dump.txt"), "w").write(dump)
    open(os.path.join(d, "worker.log"), "w").write(log)


def run(**kw):
    d = tempfile.mkdtemp()
    cases = kw.pop("cases", GOOD)
    write(d, cases, **kw)
    with contextlib.redirect_stdout(io.StringIO()):
        return sm.main(["x", ORACLE, COMPARE, d])


def mut(case, field, value):
    c = copy.deepcopy(GOOD)
    if field == "path":
        c[case]["path"] = value
    else:
        c[case]["vars"][field] = value
    return c


def drop(case, var):
    c = copy.deepcopy(GOOD); del c[case]["vars"][var]; return c


CASES = [("valid smoke", {}, 0),
         ("Q03 wrong path", {"cases": mut("Q03", "path", CANCELLED)}, 1),
         ("Q03 wrong business message", {"cases": mut("Q03", "CAR-MESSAGE", S("other"))}, 1),
         ("Q03 forbidden variable present", {"cases": mut("Q03", "errCode", S("BookingFailed"))}, 1),
         ("Q04 error code missing", {"cases": drop("Q04", "errCode")}, 1),
         ("Q05 cancel message missing", {"cases": drop("Q05", "CANCEL-CAR-MESSAGE")}, 1),
         ("Q05 worker stdout marker missing", {"log": "nothing\n"}, 1),
         ("Q04 start rejected (INCOMPLETE)", {"started": {"Q04": "rejected"}}, 2),
         ("Q03 not finished (INCOMPLETE)", {"finished": {"Q03": False}}, 2),
         ("dump missing (INCOMPLETE)", {"dump_ok": False}, 2),
         ("case missing from the dump (INCOMPLETE)", {"cases": {k: v for k, v in GOOD.items() if k != "Q05"}}, 2)]

if __name__ == "__main__":
    ok = 0
    for n, kw, want in CASES:
        try:
            got = run(**copy.deepcopy(kw))
        except Exception as x:
            got = f"exception {type(x).__name__}"
        good = got == want; ok += good
        print(("ok   " if good else "FAIL ") + f"{n} (rc {got})")
    print(f"deploy smoke E-OFF: {ok}/{len(CASES)} cases as expected")
    sys.exit(0 if ok == len(CASES) else 1)
