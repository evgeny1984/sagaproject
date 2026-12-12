#!/usr/bin/env python3
"""AI-CICD-01 P2 candidate technical validator (stdlib only; run with python3 -I).

Readiness delta 1, P2-R01 (T1-T6) and P2-R03 (bounded Q09b drain). Runs before the functional comparator.

usage:
  validate_candidate.py drain-bound SRC_DIR PINS_ENV
      prints A_ms, L_ms, D_s and their sources; exit 2 if A or L cannot be determined or D > 60 s
  validate_candidate.py validate EVIDENCE_DIR SRC_DIR PINS_ENV CLOSURE_TXT OUT_DIR
      writes technical.json; exit 0 PASS, 1 FAIL (contract violated), 2 INCOMPLETE (evidence missing or invalid)
  validate_candidate.py drain-check EVIDENCE_DIR SRC_DIR PINS_ENV
      only the bounded-drain check (offline control NC-H5)
  validate_candidate.py closure EVIDENCE_DIR
      prints the sorted restore and runtime closure (to review and commit as candidate-closure.txt)
"""
import hashlib, json, os, re, sys
from datetime import datetime


class Incomplete(Exception):
    pass


class Fail(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise Incomplete(msg)


def check(cond, msg):
    if not cond:
        raise Fail(msg)


def read(d, name):
    p = os.path.join(d, name)
    need(os.path.isfile(p), f"missing evidence file {name}")
    with open(p, encoding="utf-8", errors="strict") as f:
        return f.read()


def jload(d, name):
    try:
        return json.loads(read(d, name))
    except ValueError:
        raise Incomplete(f"{name}: malformed JSON")


def pins_of(path):
    pins = {}
    for line in open(path, encoding="utf-8"):
        m = re.match(r"([A-Z0-9_]+)=(.*)$", line.strip())
        if m:
            pins[m.group(1)] = m.group(2)
    return pins


HANDLERS = ("Sp.CarBooking.Api/TaskHandlers/BookCarHandler.cs", "Sp.CarBooking.Api/TaskHandlers/CancelCarHandler.cs")


def drain_bound(src, pins):
    """A: the library default unless the source configures it; L: the largest handler LockDuration; D = A + L + 5 s."""
    app = os.path.join(src, "src/Sp.Services/Sp.CarBooking")
    need(os.path.isdir(app), "source directory does not contain the CarBooking service")
    sources = []
    for root, _, files in os.walk(app):
        for f in files:
            if f.endswith(".cs"):
                sources.append(os.path.join(root, f))
    need(sources, "no C# sources found")
    text = {p: open(p, encoding="utf-8").read() for p in sources}
    # A configured anywhere (FetchAndLockOptions.AsyncResponseTimeout) is not supported by this bound: fail closed
    need(not any("AsyncResponseTimeout" in t for t in text.values()),
         "source configures AsyncResponseTimeout; the drain bound must be re-derived and reviewed")
    lib = pins.get("WORKER_LIBRARY", "")
    a_ms = pins.get("WORKER_ASYNC_RESPONSE_TIMEOUT_MS", "")
    need(re.match(r"^\d+$", a_ms), "library async response timeout not pinned")
    a_ms = int(a_ms)
    locks = []
    for rel in HANDLERS:
        p = os.path.join(app, rel)
        need(p in text, f"handler {rel} missing")
        m = re.findall(r"\[HandlerTopics\([^\]]*LockDuration\s*=\s*([0-9_]+)", text[p])
        need(len(m) == 1, f"{rel}: LockDuration not found exactly once")
        locks.append(int(m[0].replace("_", "")))
    l_ms = max(locks)
    d_s = -(-(a_ms + l_ms) // 1000) + 5
    need(d_s <= 60, f"drain bound {d_s} s exceeds 60 s")
    return {"A_ms": a_ms, "A_source": f"{lib} default FetchAndLockOptions.AsyncResponseTimeout (not set in source)",
            "L_ms": l_ms, "L_source": "max HandlerTopics LockDuration in " + ", ".join(HANDLERS), "D_s": d_s}


def kv_lines(text):
    return dict(l.split("=", 1) for l in text.splitlines() if "=" in l and not l.startswith("#"))


def http_first(text, what):
    lines = text.strip("\n").splitlines()
    need(lines, f"{what}: empty observation")
    if lines[0].startswith("TRANSPORT_ERROR"):
        return ("transport", int(lines[0].split()[1]))
    m = re.match(r"HTTP (\d{3})$", lines[0])
    need(m, f"{what}: unparseable HTTP observation")
    return int(m.group(1))


ANSI = re.compile(r"\x1b\[[0-9;]*m")


def log_ts(s):
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z$", s)
    need(m, "malformed log timestamp")
    return datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").timestamp() + float("0." + (m.group(2) or "0")[:6])


def closure(ev):
    assets = jload(ev, "project.assets.json")
    deps = jload(ev, "cand-deps.json")
    need(isinstance(assets.get("libraries"), dict) and isinstance(deps.get("libraries"), dict), "closure files malformed")
    need(isinstance(assets.get("targets"), dict) and assets["targets"], "assets targets missing")
    return sorted(assets["libraries"]), sorted(deps["libraries"]), sorted(assets["targets"])


def check_drain(ev, src, pins, w1):
    """P2-R03: Q09b starts at least D after w1 stopped, no lock is left, and A matches the observed idle long polls."""
    bound = drain_bound(src, pins)
    rec = kv_lines(read(ev, "drain-bound.txt"))
    need(rec.get("D_s") == str(bound["D_s"]) and rec.get("A_ms") == str(bound["A_ms"]) and rec.get("L_ms") == str(bound["L_ms"]),
         "Q09b drain: recorded bound differs from the source-derived bound")
    dr = read(ev, "q09b-drain.txt")
    kd = kv_lines("\n".join(dr.splitlines()[:3]))
    t_stop, t_check = int(kd["t_stop_epoch"]), int(kd["t_check_epoch"])
    m = re.search(r"^STARTED Q09b \S+ (\S+)$", read(ev, "q09b.txt"), re.M)
    need(m, "Q09b: start record missing")
    t_start = log_ts(m.group(1))
    check(t_check - t_stop >= bound["D_s"] and t_start - t_stop >= bound["D_s"],
          f"Q09b drain: Q09b started {t_start - t_stop:.0f} s after w1 stopped, bound {bound['D_s']} s")
    lk = re.search(r"### locked-external-tasks\nHTTP 200\n(\{[^\n]*\})", dr)
    need(lk, "Q09b drain: locked count missing")
    locked = json.loads(lk.group(1)).get("count")
    check(locked == 0, f"Q09b drain: {locked} locked external tasks before Q09b")
    # cross-check A against idle long polls of w1: none longer than A + 1 s, at least one of about A
    durs, cur = [], None
    for line in w1.splitlines():
        line = ANSI.sub("", line)
        h = re.match(r"\S+\s+(?:trce|dbug|info|warn|fail|crit): (\S+)\[\d+\]\s*$", line)
        if h:
            cur = h.group(1); continue
        r = re.match(r"\S+\s+Received HTTP response headers after ([0-9.]+)ms - (\d{3})\s*$", line)
        if r and cur and cur.startswith("System.Net.Http.HttpClient.IExternalTaskClient"):
            durs.append(float(r.group(1)))
    need(durs, "Q09b drain: no fetch-and-lock response durations in the w1 log")
    check(max(durs) <= bound["A_ms"] + 1000, f"Q09b drain: a w1 long poll took {max(durs):.0f} ms > A + 1 s")
    check(any(d >= bound["A_ms"] - 1000 for d in durs), "Q09b drain: no idle long poll of about A observed")
    return {**bound, "waited_s": t_check - t_stop, "q09b_start_after_s": round(t_start - t_stop, 1),
                       "locked_before": locked, "w1_responses": len(durs), "w1_max_response_ms": round(max(durs))}


def validate(ev, src, pins, closure_txt):
    res, t = {}, {}
    # T1 build provenance: only the pinned SDK (build) and runtime (final) images are image materials
    meta = jload(ev, "build-final.meta.json")
    prov = meta.get("buildx.build.provenance")
    need(isinstance(prov, dict), "final build provenance missing")
    mats = prov.get("materials") or prov.get("buildDefinition", {}).get("resolvedDependencies") or []
    docker = [m for m in mats if str(m.get("uri", "")).startswith("pkg:docker/")]
    need(docker, "no image material recorded")
    seen = set()
    for m in docker:
        dg = "sha256:" + m.get("digest", {}).get("sha256", "")
        if re.match(r"pkg:docker/mcr\.microsoft\.com/dotnet/sdk[@?]", m["uri"]):
            check(dg == pins["SDK_AMD64"], f"T1: SDK material digest {dg} differs from the pin"); seen.add("sdk")
        elif re.match(r"pkg:docker/mcr\.microsoft\.com/dotnet/aspnet[@?]", m["uri"]):
            check(dg == pins["RUNTIME_AMD64"], f"T1: runtime material digest {dg} differs from the pin"); seen.add("aspnet")
        else:
            check(False, f"T1: unexpected image material {m['uri']}")
    check(seen == {"sdk", "aspnet"}, f"T1: expected SDK and runtime materials, found {sorted(seen)}")
    t["T1"] = {"materials": sorted(m["uri"].split("?")[0] for m in docker)}
    # T2 no SDK in the final image: its layers start with exactly the pinned runtime layers; the build adds only the app
    base = [l for l in read(ev, "layers-base.txt").splitlines() if l]
    cand = [l for l in read(ev, "layers-cand.txt").splitlines() if l]
    need(base and cand, "layer lists empty")
    check(cand[:len(base)] == base, "T2: candidate is not layered on the pinned runtime image")
    # app layers (WORKDIR, COPY) plus at most one pinned OS security patch layer
    check(1 <= len(cand) - len(base) <= 3, f"T2: unexpected number of added layers ({len(cand) - len(base)})")
    t["T2"] = {"base_layers": len(base), "added_layers": len(cand) - len(base)}
    # T3 non-root (D11)
    cfg = jload(ev, "image-config.json")
    need(isinstance(cfg, dict), "image config is not an object")
    user = cfg.get("User") or ""
    check(user not in ("", "0", "root") and not user.startswith("0:") and not user.startswith("root"), f"T3: image user is '{user}'")
    d11 = read(ev, "d11-user.txt").splitlines()
    need(d11 and d11[0].startswith("config.user=") and len(d11) >= 3 and d11[1].split()[:1] == ["PID"], "D11: incomplete")
    procs = [l.split() for l in d11[2:] if l.strip()]
    need(procs and all(len(p) >= 4 for p in procs), "D11: malformed process row")
    check(all(p[2] != "0" for p in procs), "T3: a worker process runs as UID 0")
    t["T3"] = {"config_user": user, "processes": sorted({tuple(p[1:3]) for p in procs})}
    # T4 port 8080 without a runtime override (D10)
    env = cfg.get("Env") or []
    check("ASPNETCORE_HTTP_PORTS=8080" in env, "T4: image does not default to port 8080")
    check(not any(e.startswith("ASPNETCORE_URLS=") for e in env), "T4: image sets ASPNETCORE_URLS")
    workers = read(ev, "workers.txt").splitlines()
    need(len(workers) == 4, "workers.txt incomplete")
    check(all(" urls=" not in w for w in workers), "T4: a worker was started with a runtime URL override")
    w1 = read(ev, next((f for f in sorted(os.listdir(ev)) if re.match(r"log-.*-w1\.log$", f)), "log-w1-missing"))
    listening = sorted(set(re.findall(r"Now listening on: (\S+)", w1)))
    check(listening == ["http://[::]:8080"], f"T4: worker listens on {listening}")
    q01 = http_first(read(ev, "q01-health.txt"), "Q01")
    check(q01 == 200, f"T4: health on 8080 returned {q01}")
    p80 = http_first(read(ev, "d10-port80.txt"), "D10")
    check(p80 == ("transport", 7), f"T4: port 80 is not refused ({p80})")
    t["T4"] = {"listening": listening, "port8080_health": q01, "port80": "refused"}
    # T5 dependency closure
    restore, runtime, targets = closure(ev)
    check("Camunda.Worker/0.16.0" in restore and "Camunda.Worker/0.16.0" in runtime, "T5: Camunda.Worker 0.16.0 missing")
    check(not any(x.startswith("Microsoft.VisualStudio.Azure.Containers.Tools.Targets/") for x in restore + runtime),
          "T5: VS container tools package present")
    check(all(x.startswith("net10.0") for x in targets), f"T5: unexpected target frameworks {targets}")
    expected = [l for l in open(closure_txt, encoding="utf-8").read().splitlines() if l and not l.startswith("#")]
    actual = [f"restore {x}" for x in restore] + [f"runtime {x}" for x in runtime] + [f"target {x}" for x in targets]
    check(actual == expected, "T5: closure differs from the reviewed candidate-closure.txt: "
          + str(sorted(set(actual) ^ set(expected))[:6]))
    t["T5"] = {"restore": len(restore), "runtime": len(runtime), "targets": targets}
    # T6 image identity: the tested image is the I3 subject
    subj = jload(ev, "subjects.json")
    ref = kv_lines(read(ev, "phase-a.ok")).get("ref_image_id")
    check(ref == subj.get("i3", {}).get("config_digest") and all(f"image={ref} " in w + " " for w in workers),
          "T6: tested image differs from the I3 subject")
    t["T6"] = {"i3_config_digest": ref, "commit": subj.get("commit")}
    t["Q09b_drain"] = check_drain(ev, src, pins, w1)
    res["checks"] = t
    res["D10"] = {"port8080_health": q01, "port80": "refused", "listening": listening, "runtime_urls": None,
                  "deviation": "approved: port 80 -> 8080 (B4 option B)"}
    res["D11"] = {"config_user": user, "processes": t["T3"]["processes"], "deviation": "approved: root -> non-root"}
    return res


def main(argv):
    if len(argv) >= 2 and argv[1] == "drain-bound" and len(argv) == 4:
        try:
            b = drain_bound(argv[2], pins_of(argv[3]))
        except Incomplete as x:
            print(f"INCOMPLETE: {x}", file=sys.stderr); return 2
        for k, v in b.items():
            print(f"{k}={v}")
        return 0
    if len(argv) >= 2 and argv[1] == "drain-check" and len(argv) == 5:
        ev = argv[2]
        try:
            w1 = read(ev, next((f for f in sorted(os.listdir(ev)) if re.match(r"log-.*-w1\.log$", f)), "log-w1-missing"))
            print(json.dumps(check_drain(ev, argv[3], pins_of(argv[4]), w1), sort_keys=True))
        except Fail as x:
            print(f"FAIL: {x}", file=sys.stderr); return 1
        except (Incomplete, KeyError, ValueError) as x:
            print(f"INCOMPLETE: {x}", file=sys.stderr); return 2
        return 0
    if len(argv) >= 2 and argv[1] == "closure" and len(argv) == 3:
        r, rt, tg = closure(argv[2])
        print("\n".join([f"restore {x}" for x in r] + [f"runtime {x}" for x in rt] + [f"target {x}" for x in tg]))
        return 0
    if len(argv) != 7 or argv[1] != "validate":
        print(__doc__); return 3
    ev, src, pins_path, closure_txt, out = argv[2:]
    os.makedirs(out, exist_ok=True)
    result = {"mode": "P2 candidate technical validation"}
    try:
        result.update(validate(ev, src, pins_of(pins_path), closure_txt))
        result["overall"], rc = "PASS", 0
    except Fail as x:
        result.update({"overall": "FAIL", "reason": str(x)}); rc = 1
    except Incomplete as x:
        result.update({"overall": "INCOMPLETE", "reason": str(x)}); rc = 2
    except (KeyError, IndexError, TypeError, ValueError, AttributeError, UnicodeDecodeError, OSError, StopIteration) as x:
        result.update({"overall": "INCOMPLETE", "reason": f"invalid evidence ({type(x).__name__}: {x})"}); rc = 2
    p = os.path.join(out, "technical.json")
    with open(p, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False, sort_keys=True)
    print(result["overall"] + (f": {result['reason']}" if "reason" in result else ""))
    print("technical.json " + hashlib.sha256(open(p, "rb").read()).hexdigest())
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
