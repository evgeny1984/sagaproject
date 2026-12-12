#!/usr/bin/env python3
"""AC-15, P3-AC5/6/7 (E-OFF): deployment smoke, isolation and teardown verdicts on synthetic evidence (P2-PR04, P3 MP-1).
No deployment is executed."""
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


def write(d, cases, started=None, finished=None, log="info: Program[0]\n      Cancelling car now...\n", dump_ok=True,
          q01="HTTP 200\nHealthy\n", book_ms=1500):
    pi, act, var = [], [], []
    for bk, c in cases.items():
        pid = "pi-" + bk
        pi.append({"id": pid, "businessKey": bk, "processDefinitionKey": KEY, "state": "COMPLETED", "endTime": "t"})
        act += [{"processInstanceId": pid, "activityId": a,
                 "durationInMillis": (book_ms if a == "Task_BookCar" else 1)} for a in c["path"]]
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
    if q01 is not None:
        open(os.path.join(d, "q01.txt"), "w").write(q01)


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
         ("case missing from the dump (INCOMPLETE)", {"cases": {k: v for k, v in GOOD.items() if k != "Q05"}}, 2),
         # P3 MP-1 (P3-ARCH-01): Q01 status and body against the oracle, Q03 min_duration_ms
         ("Q01 HTTP 200 with a wrong body", {"q01": "HTTP 200\nUnhealthy\n"}, 1),
         ("Q01 HTTP 500", {"q01": "HTTP 500\nHealthy\n"}, 1),
         ("Q01 transport error (INCOMPLETE)", {"q01": "TRANSPORT_ERROR 7 connection refused\n"}, 2),
         ("Q01 malformed observation (INCOMPLETE)", {"q01": "Healthy\n"}, 2),
         ("Q01 empty observation (INCOMPLETE)", {"q01": ""}, 2),
         ("Q01 observation missing (INCOMPLETE)", {"q01": None}, 2),
         ("Q03 Task_BookCar 999 ms", {"book_ms": 999}, 1),
         ("Q03 Task_BookCar exactly 1000 ms", {"book_ms": 1000}, 0),
         ("Q03 Task_BookCar without duration", {"book_ms": None}, 1),
         # MP1-PR02: non-finite or non-numeric durations
         ("Q03 Task_BookCar NaN", {"book_ms": float("nan")}, 1),
         ("Q03 Task_BookCar Infinity", {"book_ms": float("inf")}, 1),
         ("Q03 Task_BookCar boolean", {"book_ms": True}, 1),
         ("Q03 Task_BookCar string", {"book_ms": "1500"}, 1)]

# ---------- isolation and teardown (P3-ARCH-05, ARCH precision 1) ----------
NET = "aicicd01-9_isolated"
APPROVED = "sha256:" + "a" * 64


def container(svc, networks=(NET,), ports=None, bindings=None, image="sha256:" + "b" * 64, user="", mode=NET, project="aicicd01-9"):
    return {"Image": image, "Config": {"User": user, "Labels": {"com.docker.compose.service": svc, "com.docker.compose.project": project}},
            "HostConfig": {"NetworkMode": mode, "PortBindings": bindings if bindings is not None else {}},
            "NetworkSettings": {"Networks": {n: {} for n in networks}, "Ports": ports if ports is not None else {}}}


def iso_good():
    return {"network.json": [{"Name": NET, "Internal": True, "Labels": {"com.docker.compose.project": "aicicd01-9"}}],
            "containers.json": [container("camunda"), container("worker", image=APPROVED, user="1654", ports={"8080/tcp": None}),
                                container("driver")],
            "top.txt": "PID USER UID COMMAND\n4242 1654 1654 dotnet\n"}


def iso(mutate=None):
    f = iso_good()
    if mutate:
        mutate(f)
    d = tempfile.mkdtemp()
    for k, v in f.items():
        if v is not None:
            open(os.path.join(d, k), "w").write(v if isinstance(v, str) else json.dumps(v))
    with contextlib.redirect_stdout(io.StringIO()):
        return sm.main(["x", "isolation", d, APPROVED])


def wk(f):
    return f["containers.json"][1]


ISO = [("isolation valid (exposed port without host binding)", None, 0),
       ("network not internal", lambda f: f["network.json"][0].__setitem__("Internal", False), 1),
       ("two project networks (INCOMPLETE)", lambda f: f["network.json"].append(dict(f["network.json"][0], Name="x")), 2),
       ("worker also on a second network", lambda f: wk(f)["NetworkSettings"]["Networks"].__setitem__("bridge", {}), 1),
       ("probe driver on another network", lambda f: f["containers.json"].__setitem__(2, container("driver", networks=("bridge",))), 1),
       ("host network mode", lambda f: f["containers.json"].__setitem__(0, container("camunda", mode="host")), 1),
       ("published port on loopback", lambda f: wk(f)["NetworkSettings"].__setitem__(
           "Ports", {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]}), 1),
       ("port binding in host config", lambda f: wk(f)["HostConfig"].__setitem__(
           "PortBindings", {"8080/tcp": [{"HostIp": "", "HostPort": "18080"}]}), 1),
       ("worker image not the approved digest", lambda f: wk(f).__setitem__("Image", "sha256:" + "c" * 64), 1),
       ("worker user root", lambda f: wk(f)["Config"].__setitem__("User", "root"), 1),
       ("worker user 0:0", lambda f: wk(f)["Config"].__setitem__("User", "0:0"), 1),
       ("worker user unset", lambda f: wk(f)["Config"].__setitem__("User", ""), 1),
       ("worker process with UID 0", lambda f: f.__setitem__("top.txt", "PID USER UID COMMAND\n1 root 0 sh\n4242 1654 1654 dotnet\n"), 1),
       ("docker top without processes (INCOMPLETE)", lambda f: f.__setitem__("top.txt", "PID USER UID COMMAND\n"), 2),
       ("docker top missing (INCOMPLETE)", lambda f: f.__setitem__("top.txt", None), 2),
       ("probe driver container missing (INCOMPLETE)", lambda f: f["containers.json"].pop(2), 2),
       ("unexpected extra container (INCOMPLETE)", lambda f: f["containers.json"].append(container("other")), 2),
       ("container of another project", lambda f: f["containers.json"].__setitem__(0, container("camunda", project="x")), 1),
       ("malformed inspect JSON (INCOMPLETE)", lambda f: f.__setitem__("containers.json", "[{"), 2),
       # MP1-PR01: the port maps must be observed; explicit empty/null maps stay valid
       ("worker NetworkSettings.Ports missing (INCOMPLETE)", lambda f: wk(f)["NetworkSettings"].pop("Ports"), 2),
       ("worker HostConfig.PortBindings missing (INCOMPLETE)", lambda f: wk(f)["HostConfig"].pop("PortBindings"), 2),
       ("worker both port maps missing (INCOMPLETE)", lambda f: (wk(f)["NetworkSettings"].pop("Ports"),
                                                                 wk(f)["HostConfig"].pop("PortBindings")), 2),
       ("probe both port maps missing (INCOMPLETE)", lambda f: (f["containers.json"][2]["NetworkSettings"].pop("Ports"),
                                                                f["containers.json"][2]["HostConfig"].pop("PortBindings")), 2),
       ("port maps explicitly null", lambda f: (wk(f)["NetworkSettings"].__setitem__("Ports", None),
                                                wk(f)["HostConfig"].__setitem__("PortBindings", None)), 0),
       ("exposed port with empty binding list", lambda f: wk(f)["NetworkSettings"].__setitem__("Ports", {"8080/tcp": []}), 0),
       ("port map of a wrong type (INCOMPLETE)", lambda f: wk(f)["NetworkSettings"].__setitem__("Ports", ["8080/tcp"]), 2),
       ("HostConfig missing (INCOMPLETE)", lambda f: wk(f).pop("HostConfig"), 2)]


def td(line):
    p = tempfile.mktemp()
    if line is not None:
        open(p, "w").write(line)
    with contextlib.redirect_stdout(io.StringIO()):
        return sm.main(["x", "teardown", p])


TD = [("teardown clean", "down_exit=0 containers=0 networks=0 volumes=0 listing_ok=true\n", 0),
      ("teardown left a container", "down_exit=0 containers=1 networks=0 volumes=0 listing_ok=true\n", 1),
      ("teardown left a network", "down_exit=0 containers=0 networks=1 volumes=0 listing_ok=true\n", 1),
      ("teardown left a volume", "down_exit=0 containers=0 networks=0 volumes=1 listing_ok=true\n", 1),
      ("compose down failed", "down_exit=1 containers=0 networks=0 volumes=0 listing_ok=true\n", 1),
      ("listing command failed", "down_exit=0 containers=0 networks=0 volumes=0 listing_ok=false\n", 1),
      ("teardown field missing (INCOMPLETE)", "down_exit=0 containers=0 networks=0 listing_ok=true\n", 2),
      ("teardown record missing (INCOMPLETE)", None, 2)]

if __name__ == "__main__":
    ok = 0
    for n, kw, want in CASES:
        try:
            got = run(**copy.deepcopy(kw))
        except Exception as x:
            got = f"exception {type(x).__name__}"
        good = got == want; ok += good
        print(("ok   " if good else "FAIL ") + f"{n} (rc {got})")
    for n, m, want in ISO:
        got = iso(m); good = got == want; ok += good
        print(("ok   " if good else "FAIL ") + f"{n} (rc {got})")
    for n, line, want in TD:
        got = td(line); good = got == want; ok += good
        print(("ok   " if good else "FAIL ") + f"{n} (rc {got})")
    total = len(CASES) + len(ISO) + len(TD)
    print(f"deploy smoke E-OFF: {ok}/{total} cases as expected")
    sys.exit(0 if ok == total else 1)
