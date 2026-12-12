#!/usr/bin/env python3
"""AI-CICD-01 P2 common functional comparator (stdlib only; run with python3 -I).

usage: compare.py --manifest SHA256 ORACLE EVIDENCE_DIR OUT_DIR --frozen FROZEN_OBSERVATIONS_JSON --frozen-sha256 SHA256

Derived from the P1 evaluator (H1 v3.8 evaluate.py, sha256 ea908e81...) by readiness delta 1 (P2-R01/R02):
- the functional observation of Q01-Q09b, Q06 and Q07, the engine-demo exclusion and the judgement are kept; every
  helper listed in moved-functions.sha256 is byte-identical to v3.8 (checked by verify-harness.sh);
- the legacy technical checks (SDK 5 provenance, port 80 runtime binding, Camunda.Worker 0.12.0 and VS Tools closure,
  D10/D11) are removed; candidate technical evidence is validated by validate_candidate.py before this comparator runs;
- the harness binding is the reviewed P2 manifest (MANIFEST-P2.sha256) instead of the H1 v3.8 hash list;
- the frozen reference observations must match --frozen-sha256 (fail closed, exit 2);
- the Q09b negative-connectivity log rule recognises the Camunda.Worker 0.16.0 message (see WORKER_FETCH_FAILURE) and,
  because of the approved port change, a 404 answered by the worker's own listener at localhost:8080 (WORKER_SELF_404).

1. Verifies MANIFEST-P2.sha256 next to this file against --manifest, every listed file, and the oracle against it.
2. Verifies the evidence bundle: MANIFEST.sha256 complete and matching, phase markers, clean secret scan, verified teardown.
3. Normalizes the observations (volatile IDs and timestamps removed) and judges them against the oracle and the frozen
   P1 reference.

Exit codes and aggregate verdict (verdict.json "overall"):
  0  PASS
  1  FAIL (any FAIL or mismatch)
  2  INCOMPLETE (missing, invalid or inconsistent evidence; never a pass)
"""
import hashlib, json, os, re, sys
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE_KEY = "aicicd01_car_booking_fixture"
# H1-12: the pinned CIB seven Tomcat image deploys its bundled camunda-invoice example at every engine boot (attempt 5).
# Only these definition keys are recognised and excluded; any other non-fixture instance stays INCOMPLETE.
ENGINE_DEMO_KEYS = ("invoice", "ReviewInvoice")
# Camunda.Worker 0.16.0 logs a failed fetch-and-lock as "Failed locking of external tasks. Reason: <message>"
# (0.12.0: 'Failed receiving of external tasks. Reason: "<message>"'). Observed in the 0.16.0 package strings.
WORKER_FETCH_FAILURE = r"Failed locking of external tasks\. Reason: (.*?)\s*$"
WORKER_FETCH_FAILURE_ANY = "Failed locking of external tasks"
WORKER_SELF_404 = "Response status code does not indicate success: 404 (Not Found)."
MANIFEST = "MANIFEST-P2.sha256"
DUMP_SECTIONS = ("process-instance", "activity-instance", "variable-instance",
                 "external-task-log", "incident", "locked-external-tasks")


class Incomplete(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise Incomplete(msg)


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------- H1 and bundle integrity (H1-07) ----------

def verify_harness(manifest_expected, oracle_path):
    man = os.path.join(HERE, MANIFEST)
    need(os.path.isfile(man), "P2 harness manifest missing")
    need(sha256_file(man) == manifest_expected, "MANIFEST-P2.sha256 hash differs from the approved hash")
    listed = sums_entries(open(man, encoding="utf-8").read(), MANIFEST)
    for rel, h in listed.items():
        p = os.path.join(HERE, rel)
        need(os.path.isfile(p) and sha256_file(p) == h, f"harness file {rel} differs from {MANIFEST}")
    need(sha256_file(oracle_path) == listed.get("oracle.json"), "oracle differs from the approved oracle.json")
    pins = {}
    for line in open(os.path.join(HERE, "pins-p2.env"), encoding="utf-8"):
        m = re.match(r"([A-Z0-9_]+)=(.*)$", line.strip())
        if m:
            pins[m.group(1)] = m.group(2)
    return pins


def sums_entries(text, what):
    out = {}
    for line in text.splitlines():
        m = re.match(r"([0-9a-f]{64})  (.+)$", line)
        need(m, f"malformed {what} line")
        out[m.group(2)] = m.group(1)
    return out


def verify_bundle(ev, sums_expected):
    bound = sums_expected
    man = os.path.join(ev, "MANIFEST.sha256")
    need(os.path.isfile(man), "MANIFEST.sha256 missing")
    listed = {}
    for line in open(man, encoding="utf-8"):
        m = re.match(r"([0-9a-f]{64})  (.+)$", line.rstrip("\n"))
        need(m, "malformed MANIFEST line")
        listed[m.group(2)] = m.group(1)
    actual = set()
    for root, _, files in os.walk(ev):
        for f in files:
            rel = os.path.relpath(os.path.join(root, f), ev)
            if rel != "MANIFEST.sha256":
                actual.add(rel)
    need(actual == set(listed), f"MANIFEST does not cover exactly the bundle ({sorted(actual ^ set(listed))[:5]})")
    for rel, h in listed.items():
        need(sha256_file(os.path.join(ev, rel)) == h, f"evidence file {rel} differs from MANIFEST")
    kv = {}
    for name in ("phase-a.ok", "phase-b.ok", "scan/scan.ok"):
        t = read(ev, name)
        need(f"sums={bound}" in t.splitlines(), f"{name} not bound to the approved H1 hash list")
        kv[name] = dict(l.split("=", 1) for l in t.splitlines() if "=" in l)
    need(kv["scan/scan.ok"].get("gitleaks_exit") == "0", "secret scan not clean")
    need(kv["phase-b.ok"].get("deadline_s") == "1800", "phase B did not run under the 30 min deadline")
    b0, b1 = int(kv["phase-b.ok"]["start_epoch"]), int(kv["phase-b.ok"]["end_epoch"])
    need(0 < b1 - b0 <= 1800 and kv["phase-b.ok"].get("elapsed_s") == str(b1 - b0),
         "phase B elapsed runtime missing or above 30 min")
    # Secret scan: the actual report, bound to the exact scanned bytes
    rep_ = json_body(read(ev, "scan/gitleaks.json"), "gitleaks report")
    need(isinstance(rep_, list) and len(rep_) == 0, "gitleaks report is not an empty finding list")
    need(kv["scan/scan.ok"].get("report_sha256") == sha256_file(os.path.join(ev, "scan/gitleaks.json")), "scan report not bound")
    need(kv["scan/scan.ok"].get("scanned_sha256") == sha256_file(os.path.join(ev, "scan/scanned.sha256")), "scanned list not bound")
    scanned = {}
    for line in read(ev, "scan/scanned.sha256").splitlines():
        m = re.match(r"([0-9a-f]{64})  (.+)$", line)
        need(m, "malformed scanned list")
        scanned[m.group(2)] = m.group(1)
    post_scan = {"scan/gitleaks.json", "scan/scan.ok", "scan/scanned.sha256", "h1-SHA256SUMS"}
    need(set(scanned) == set(listed) - post_scan and all(listed[f] == h for f, h in scanned.items()),
         "evidence bytes differ from the bytes that were secret-scanned")
    td = read(ev, "teardown.txt")
    for k in ("containers", "networks", "volumes"):
        need(re.search(rf"^{k}: 0$", td, re.M), f"teardown not verified ({k})")
    need(not re.search(r"^(errors|unresolved):", td, re.M), "teardown recorded errors or unresolved resources")
    own = open(os.path.join(HERE, MANIFEST), encoding="utf-8").read()
    need(read(ev, "h1-SHA256SUMS") == own, "bundle was produced with a different P2 harness manifest")
    return sha256_file(man), kv, (b0, b1)


# ---------- parsing helpers (H1-04: strict) ----------

def read(ev, name):
    p = os.path.join(ev, name)
    need(os.path.isfile(p), f"missing evidence file {name}")
    with open(p, encoding="utf-8", errors="strict") as f:
        return f.read()


def http_block(text, what, allow_transport=False):
    lines = text.strip("\n").splitlines()
    need(lines, f"{what}: empty observation")
    if lines[0].startswith("TRANSPORT_ERROR"):
        need(allow_transport, f"{what}: transport error")
        return ("transport", int(lines[0].split()[1])), None
    m = re.match(r"HTTP (\d{3})$", lines[0])
    need(m, f"{what}: unparseable HTTP observation")
    return int(m.group(1)), "\n".join(lines[1:]).strip()


def json_body(body, what):
    try:
        return json.loads(body)
    except (TypeError, ValueError):
        raise Incomplete(f"{what}: malformed JSON")


def sections(text, what, names):
    out, cur, buf = {}, None, []
    for line in text.splitlines() + ["### __eof__"]:
        if line.startswith("### "):
            if cur is not None and cur not in ("end", "__eof__"):
                code, body = http_block("\n".join(buf), f"{what}/{cur}")
                need(code == 200, f"{what}/{cur}: HTTP {code}")
                out[cur] = json_body(body, f"{what}/{cur}")
            cur, buf = line[4:].strip(), []
        elif cur is not None:
            buf.append(line)
    for n in names:
        need(n in out, f"{what}: section {n} missing")
    return out


def start_record(text, bk):
    """Return (http_code, instance_id or None, body); the marker must agree with the raw response before it."""
    lines = text.splitlines()
    hits = [k for k, l in enumerate(lines) if re.match(rf"(STARTED|START_REJECTED) {re.escape(bk)} \S+ ", l)]
    if not hits:
        need(not any(l.startswith("TRANSPORT_ERROR") for l in lines), f"{bk}: transport error")
        raise Incomplete(f"{bk}: no start record")
    need(len(hits) == 1, f"{bk}: more than one start record")
    k = hits[0]
    kind, val = lines[k].split()[0], lines[k].split()[2]
    need(k >= 2 and re.match(r"HTTP \d{3}$", lines[k - 2]), f"{bk}: raw start response missing")
    code, body = int(lines[k - 2][5:]), lines[k - 1]
    if kind == "STARTED":
        need(code == 200, f"{bk}: STARTED marker with HTTP {code}")
        j = json_body(body, bk)
        need(isinstance(j, dict) and j.get("id") == val and j.get("businessKey") == bk,
             f"{bk}: start response does not match the STARTED marker")
        return code, val, j
    need(code != 200 and val == str(code), f"{bk}: START_REJECTED marker contradicts HTTP {code}")
    return code, None, body


def started(text, bk):
    return start_record(text, bk)[1]


def completed(i):
    return i["state"] == "COMPLETED" and bool(i["end"])


def consistent_wait(text, bk, inst):
    fin = wait_record(text, bk)
    need(fin == completed(inst), f"{bk}: completion marker contradicts engine history")
    return fin


def line_index(text, pattern):
    for k, l in enumerate(text.splitlines()):
        if re.match(pattern, l):
            return k
    raise Incomplete(f"record {pattern} missing")


def wait_record(text, bk):
    if re.search(rf"^FINISHED {re.escape(bk)} ", text, re.M):
        return True
    need(re.search(rf"^NOT_FINISHED {re.escape(bk)} ", text, re.M), f"{bk}: no completion record")
    return False


def marks(text):
    return {m.group(1): int(m.group(2)) for m in re.finditer(r"^MARK (\S+) (\d+) ", text, re.M)}


def state_line(text, what):
    m = re.search(r"running=(true|false) exit=(-?\d+)", text)
    need(m, f"{what}: no container state")
    return m.group(1) == "true", int(m.group(2))


def ts(s):
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z$", s)
    need(m, "malformed log timestamp")
    return datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").timestamp() + float("0." + (m.group(2) or "0"))


# ---------- engine history ----------

class History:
    def __init__(self, dump, what):
        for n in DUMP_SECTIONS[:-1]:
            need(isinstance(dump[n], list), f"{what}/{n}: not a list")
        self.by_id, self.by_bk = {}, {}
        self.demo, demo_ids = {"instances": {}, "activity": 0, "variable": 0}, set()
        for p in dump["process-instance"]:
            need(isinstance(p, dict) and p.get("id"), f"{what}: foreign or malformed process instance")
            key = p.get("processDefinitionKey", FIXTURE_KEY)
            if key in ENGINE_DEMO_KEYS:
                need(not p.get("businessKey"), f"{what}: engine demo instance carries a business key")
                demo_ids.add(p["id"]); self.demo["instances"][key] = self.demo["instances"].get(key, 0) + 1
                continue
            need(key == FIXTURE_KEY, f"{what}: foreign or malformed process instance")
            i = {"id": p["id"], "bk": p.get("businessKey"), "state": p.get("state"), "end": p.get("endTime"),
                 "path": [], "dur": {}, "vars": {}, "etl": [], "incidents": []}
            self.by_id[p["id"]] = i
            if i["bk"]:
                need(i["bk"] not in self.by_bk, f"{what}: duplicate business key {i['bk']}")
                self.by_bk[i["bk"]] = i
        for a in dump["activity-instance"]:
            if a.get("processInstanceId") in demo_ids:
                self.demo["activity"] += 1; continue
            i = self.by_id.get(a.get("processInstanceId"))
            need(i is not None, f"{what}: activity of unknown instance")
            i["path"].append(a["activityId"])
            if a.get("durationInMillis") is not None:
                i["dur"][a["activityId"]] = a["durationInMillis"]
        for v in dump["variable-instance"]:
            if v.get("processInstanceId") in demo_ids:
                self.demo["variable"] += 1; continue
            i = self.by_id.get(v.get("processInstanceId"))
            need(i is not None, f"{what}: variable of unknown instance")
            i["vars"][v["name"]] = {"type": v.get("type"), "value": v.get("value")}
        for e in dump["external-task-log"]:
            need(e.get("processInstanceId") not in demo_ids, f"{what}: engine demo instance has external task records")
            i = self.by_id.get(e.get("processInstanceId"))
            need(i is not None and e.get("externalTaskId"), f"{what}: malformed external task log")
            i["etl"].append(e)
        for x in dump["incident"]:
            need(x.get("processInstanceId") not in demo_ids, f"{what}: engine demo instance has an incident")
            i = self.by_id.get(x.get("processInstanceId"))
            need(i is not None, f"{what}: incident of unknown instance")
            i["incidents"].append({"type": x.get("incidentType"), "message": x.get("incidentMessage")})
        need(isinstance(dump["locked-external-tasks"], dict) and "count" in dump["locked-external-tasks"],
             f"{what}: locked count missing")
        self.locked = dump["locked-external-tasks"]["count"]

    def get(self, bk, pid, what):
        i = self.by_bk.get(bk)
        need(i is not None, f"{what}: instance {bk} missing from history")
        need(i["id"] == pid, f"{what}: instance id of {bk} differs from the start record")
        return i


def outcome(i):
    if i["incidents"] or any(e.get("failureLog") for e in i["etl"]):
        return "failure"
    if "Boundary_BookingFailed" in i["path"]:
        return "bpmnError" if i["state"] == "COMPLETED" else "bpmnError-unfinished"
    if "End_Booked" in i["path"] and i["state"] == "COMPLETED":
        return "complete"
    return "unfinished"


ANSI = re.compile(r"\x1b\[[0-9;]*m")


def handler_log(text):
    """Map external task id -> list of (start, finish) from docker --timestamps worker logs.

    H1-12: only the application's own pipeline logger (category ...Program) is counted. Camunda.Worker's
    ExternalTaskRouter logs an identical "Started/Finished processing of task" message for the same execution
    (attempt 5), which would double every handler execution and its overlap."""
    ev, cat = [], None
    for line in text.splitlines():
        h = re.match(r"\S+\s+(?:trce|dbug|info|warn|fail|crit): (\S+)\[\d+\]\s*$", ANSI.sub("", line))
        if h:
            cat = h.group(1); continue
        m = re.match(r"(\S+)\s+(Started|Finished) processing of task (\S+)\s*$", line)
        if m and cat is not None and cat.split(".")[-1] == "Program" and not cat.startswith("Camunda."):
            ev.append((ts(m.group(1)), m.group(2), m.group(3)))
    ev.sort(key=lambda e: (e[0], 0 if e[1] == "Started" else 1))
    open_, pairs = {}, {}
    for t, kind, tid in ev:
        if kind == "Started":
            open_.setdefault(tid, []).append(t)
        else:
            need(open_.get(tid), f"handler finish without start for task {tid}")
            pairs.setdefault(tid, []).append((open_[tid].pop(0), t))
    return pairs, {k for k, v in open_.items() if v}


def max_overlap(intervals):
    pts = sorted([(s, 1) for s, _ in intervals] + [(f, -1) for _, f in intervals], key=lambda p: (p[0], p[1]))
    cur = peak = 0
    for _, d in pts:
        cur += d
        peak = max(peak, cur)
    return peak


# ---------- observation ----------

def dev_connectivity(w2):
    """Q09b negative connectivity of the Development worker (H1-12d, P2 self-404 rule); INCOMPLETE if not affirmative."""
    fetch_urls = re.findall(r"Sending HTTP request POST (\S+/external-task/fetchAndLock)\s*$", w2, re.M)
    fail_reasons = re.findall(WORKER_FETCH_FAILURE, w2, re.M)
    need(fetch_urls and all(u == "http://localhost:8080/engine-rest/external-task/fetchAndLock" for u in fetch_urls),
         "Q09b: no fetch attempt of the Development worker to localhost:8080 recorded, or a fetch to another host")
    # P2 (port 80 -> 8080): the Development worker's hard-coded engine address localhost:8080 is now the worker's own
    # listener inside its container, so a fetch is answered 404 by the worker itself instead of being refused. Both are
    # negative connectivity to the engine. A 404 is accepted only if every fetch response the worker received was 404;
    # any 2xx response counts as reaching the engine.
    responses = re.findall(r"Received HTTP response headers after [0-9.]+ms - (\d{3})\s*$", w2, re.M)
    refused = sum(1 for r in fail_reasons if r == "Connection refused (localhost:8080)")
    self404 = sum(1 for r in fail_reasons if r == WORKER_SELF_404)
    need(fail_reasons and refused + self404 == len(fail_reasons)
         and w2.count(WORKER_FETCH_FAILURE_ANY) == len(fail_reasons),
         "Q09b: Development worker fetch failures are not all connection refusals or self-404s of localhost:8080")
    if self404:
        # P2-PR03: consistent accounting. Every response marker parses; every response is 404 and has exactly one
        # library failure; each fetch has a response or a refusal, except at most one fetch outstanding at shutdown.
        need(w2.count("Received HTTP response headers") == len(responses),
             "Q09b: unparsed HTTP response marker in the Development worker log")
        need(all(c == "404" for c in responses), "Q09b: a self-404 is claimed but a fetch response other than 404 was received")
        need(len(responses) == self404, "Q09b: number of 404 responses differs from the number of self-404 failures")
        need(len(fetch_urls) - len(responses) - refused in (0, 1),
             "Q09b: fetch attempts are not accounted for by responses and refusals")
    dev_reached = any(c.startswith("2") for c in responses) if self404 else "Received HTTP response" in w2
    return fetch_urls, refused, self404, dev_reached


def observe(ev, oracle, pins, bundle_kv, window):
    obs = {}
    # Candidate build identity, base images, closure, port and user are validated by validate_candidate.py (P2-R01).
    ref_id = bundle_kv["phase-a.ok"].get("ref_image_id", "")
    need(re.match(r"sha256:[0-9a-f]{64}$", ref_id), "candidate image id missing")
    workers = read(ev, "workers.txt").splitlines()
    need(len(workers) == 4 and all(f"image={ref_id} " in w + " " for w in workers), "worker not bound to the candidate image")

    # Isolation evidence (H1-05)
    run = bundle_kv["phase-b.ok"].get("run", "")
    net = f"{run}-net"
    nj = json_body(read(ev, "b0-network.json"), "network")
    need(isinstance(nj, dict) and nj.get("Name") == net and nj.get("Internal") is True
         and (nj.get("Labels") or {}).get("aicicd01.run") == run, "network is not the labelled internal run network")
    eg = read(ev, "b0-egress.txt").splitlines()
    need(sum(1 for l in eg if l.startswith("EGRESS_BLOCKED ")) == 4 and "EGRESS_DONE" in eg
         and not any("EGRESS_OPEN" in l for l in eg), "egress negative check incomplete")
    iso = {}
    for line in read(ev, "isolation.txt").splitlines():
        parts = line.split("|")
        need(len(parts) == 5, "malformed isolation record")
        name, mode, nets, ports, priv = parts
        nets_j = json_body(nets, "isolation networks")
        need(mode == net and isinstance(nets_j, dict) and list(nets_j) == [net], f"{name}: not only on the internal network")
        need(ports in ("{}", "null", "map[]") and priv == "false", f"{name}: published ports or privileged")
        iso[name.lstrip("/")] = True
    # H1-10: unnamed driver containers caught at teardown are isolation-checked above but are not run roles
    need({n for n in iso if n.startswith(f"{run}-")} == {f"{run}-{n}" for n in ("engine", "engine2", "w1", "w2", "w3", "w4")},
         "isolation evidence incomplete")

    code, body = http_block(read(ev, "q01-health.txt"), "Q01")
    obs["Q01"] = {"D1": {"status": code, "body": body}}
    obs["Q02"] = {"D2": {p: http_block(read(ev, f), "Q02")[0] for p, f in (("/", "q02-root.txt"), ("/api/camunda", "q02-api.txt"))}}

    dm = sections(read(ev, "dump-main.txt"), "dump-main", DUMP_SECTIONS)
    h = History(dm, "dump-main")
    obs["engine_demo"] = {"dump-main": h.demo}
    w1 = read(ev, next((f for f in sorted(os.listdir(ev)) if re.match(r"log-.*-w1\.log$", f)), "log-w1-missing"))
    need(w1.strip(), "worker w1 log empty")

    for case in ("Q03", "Q04", "Q05"):
        t = read(ev, case.lower() + ".txt")
        pid = started(t, case)
        need(pid, f"{case}: start rejected")
        i = h.get(case, pid, case)
        need(consistent_wait(t, case, i), f"{case}: timeout")
        obs[case] = {"D3": outcome(i), "D6": i["path"], "vars": dict(sorted(i["vars"].items())),
                     "dur_Task_BookCar_ge_1000": (i["dur"].get("Task_BookCar") or 0) >= 1000}
    obs["Q05"]["stdout_marker"] = "Cancelling car now..." in w1

    q06 = {}
    for v in oracle["cases"]["Q06"]["inputs"]:
        bk, t = f"Q06-{v}", read(ev, f"q06-{v}.txt")
        code, pid, body = start_record(t, bk)    # transport error -> INCOMPLETE
        if pid is None:
            need(bk not in h.by_bk, f"{bk}: rejected start but instance in history")
            err = json_body(body, bk)
            # only an engine rejection is a characterization; gateway or availability errors are infrastructure
            need(code in (400, 500) and isinstance(err, dict) and isinstance(err.get("type"), str)
                 and "message" in err, f"{bk}: HTTP {code} is not an engine rejection")
            q06[v] = {"start_http_status": code, "error_type": err["type"]}
            continue
        i = h.get(bk, pid, bk)
        fin = consistent_wait(t, bk, i)
        o = outcome(i)
        need(fin or o == "failure", f"{bk}: neither finished nor failed")
        q06[v] = {"start_http_status": code, "D3": o, "D6": i["path"], "incidents": i["incidents"],
                  "D4": {k: x for k, x in sorted(i["vars"].items()) if k != "CARTYPE"}}
    obs["Q06"] = q06

    pairs, unmatched = handler_log(w1)
    exp_msg = oracle["cases"]["Q03"]["D4"]["CAR-MESSAGE"]
    runs = []
    for r in (1, 2, 3):
        st = read(ev, f"q08-r{r}-start.txt")
        need(re.search(rf"^BATCH_DONE Q08-r{r}- 30 ", st, re.M), f"Q08 run {r}: batch incomplete")
        ids = {}
        for n in range(1, 31):
            bk = f"Q08-r{r}-{n:02d}"
            pid = started(st, bk)
            need(pid, f"{bk}: start rejected")
            ids[bk] = pid
        need(len(set(ids.values())) == 30, f"Q08 run {r}: instance ids not unique")
        wt = read(ev, f"q08-r{r}.txt")
        m = re.search(rf"^(FINISHED_ALL|NOT_FINISHED_ALL) Q08-r{r}- (-?\d+)/30 ", wt, re.M)
        need(m, f"Q08 run {r}: no completion record")
        need(m.group(1) == "FINISHED_ALL", f"Q08 run {r}: timeout")
        need(m.group(2) == "30", f"Q08 run {r}: FINISHED_ALL reports {m.group(2)}/30")
        correct, tasks, succ, fail, intervals = 0, set(), [], 0, []
        for bk, pid in ids.items():
            i = h.get(bk, pid, f"Q08 run {r}")
            need(completed(i), f"{bk}: FINISHED_ALL contradicts engine history")
            if outcome(i) == "complete" and i["path"] == oracle["paths"]["booked"] and i["vars"].get("CAR-MESSAGE") == exp_msg:
                correct += 1
            tids = {e["externalTaskId"] for e in i["etl"]}
            need(len(tids) == 1, f"{bk}: expected exactly one external task")
            tid = tids.pop()
            need(tid not in tasks, f"{bk}: external task shared between instances")
            tasks.add(tid)
            need(all(e.get("activityId") == "Task_BookCar" for e in i["etl"]), f"{bk}: unexpected task activity")
            succ.append(sum(1 for e in i["etl"] if e.get("successLog")))
            fail += sum(1 for e in i["etl"] if e.get("failureLog"))
            need(tid in pairs, f"{bk}: no matched handler start/finish in the worker log")
            need(tid not in unmatched, f"{bk}: handler start without finish in the worker log")
            intervals += pairs[tid]
        runs.append({"instances": 30, "correct": correct, "tasks": len(tasks),
                     "success_logs_per_task": sorted(set(succ)), "failure_logs": fail,
                     "handler_executions": len(intervals), "max_overlap": max_overlap(intervals)})
    obs["Q08"] = {"runs": runs, "locked_after": h.locked}

    net = json_body(read(ev, "q09a-engine-network.json"), "Q09a network")
    aliases = sorted({a for n in net.values() for a in (n.get("Aliases") or [])})
    obs["Q09a"] = {"engine_alias_camunda": "camunda" in aliases, "Q03_complete": obs["Q03"]["D3"] == "complete",
                   "worker_env_release": any(w.split()[0].endswith("-w1") and "env=Release" in w.split() for w in workers)}

    t = read(ev, "q09b.txt")
    pid = started(t, "Q09b")
    need(pid, "Q09b: instance not created")
    s = sections(t[t.index("### "):] if "### " in t else "", "Q09b", ("process-instance", "external-task", "external-task-log"))
    pi, et, etl = s["process-instance"], s["external-task"], s["external-task-log"]
    need(isinstance(pi, list) and len(pi) == 1 and pi[0].get("id") == pid, "Q09b: created instance not observed")
    need(isinstance(et, list) and len(et) == 1, "Q09b: expected exactly one external task")
    need(et[0].get("processInstanceId") == pid and et[0].get("activityId") == "Task_BookCar"
         and et[0].get("topicName") == "book-car", "Q09b: external task is not the expected book-car task")
    need(et[0].get("id"), "Q09b: external task id missing")
    need(isinstance(etl, list) and all(x.get("processInstanceId") == pid and x.get("externalTaskId") == et[0]["id"]
                                       for x in etl), "Q09b: task log belongs to a foreign instance or task")
    need(sum(1 for x in etl if x.get("creationLog")) == 1, "Q09b: creation log missing")
    # H1-12: a lock is only attributed to the Development worker if it is still active at the observation, or if that
    # worker ever reached the engine. A stale lock left by a long-polling fetch of the stopped Release worker w1
    # (same workerId, served by the engine after w1 had stopped; attempt 5) expires before the observation.
    hold_s = oracle["cases"]["Q09b"]["hold_s"]
    st = re.search(r"^STARTED Q09b \S+ (\S+)$", t, re.M)
    need(st, "Q09b: start time missing")
    observed_after = ts(st.group(1)) + hold_s
    lock = None
    if et[0].get("workerId") or et[0].get("lockExpirationTime"):
        le = et[0].get("lockExpirationTime")
        lm = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?\+0000$", le or "")
        expired = bool(lm) and (datetime.strptime(lm.group(1), "%Y-%m-%dT%H:%M:%S").timestamp()
                                + float("0." + (lm.group(2) or "0"))) < observed_after
        lock = {"worker_id": et[0].get("workerId"), "expired_before_observation": expired}
    w2 = read(ev, next((f for f in sorted(os.listdir(ev)) if re.match(r"log-.*-w2\.log$", f)), "log-w2-missing"))
    # H1-12d: affirmative negative-connectivity evidence: fetch attempts only to localhost:8080, at least one, and every
    # recorded fetch failure is a connection refusal of localhost:8080. Generic or other failures are insufficient.
    fetch_urls, refused, self404, dev_reached = dev_connectivity(w2)
    obs["Q09b_lock"] = {"stale_lock": lock, "dev_worker_reached_engine": dev_reached,
                        "dev_fetch_attempts": len(fetch_urls), "dev_connection_refused": refused}
    if self404:
        obs["Q09b_lock"]["dev_self_404"] = self404
    wt = read(ev, "q09b-worker.txt")
    running, _ = state_line(wt, "Q09b worker")
    hc, hb = http_block(wt.split("\n", 1)[1] if "\n" in wt else "", "Q09b health")
    obs["Q09b"] = {"instance_finished": bool(pi[0].get("endTime")) or pi[0].get("state") != "ACTIVE",
                   "external_task_locked": dev_reached or (lock is not None and not lock["expired_before_observation"]),
                   "worker_log_entries": sum(1 for x in etl if not x.get("creationLog")),
                   "worker_running": running, "health": hc,
                   "worker_env_development": any(w.split()[0].endswith("-w2") and "env=Development" in w.split() for w in workers)}

    q07 = {}
    t = read(ev, "q07b.txt")
    mk = marks(t)
    for k in ("outage_start", "engine_stopped", "outage_end", "t120"):
        need(k in mk, f"S7b: mark {k} missing")
    need(mk["outage_start"] <= mk["engine_stopped"] <= mk["outage_end"] <= mk["t120"], "S7b: outage marks out of order")
    need(30 <= mk["outage_end"] - mk["outage_start"] <= 45, "S7b: outage duration outside 30-45 s")
    need(mk["t120"] - mk["outage_start"] >= 120, "S7b: T+120 observed too early")
    need(line_index(t, r"MARK outage_end ") < line_index(t, r"READY ") < line_index(t, r"STARTED S7b-post ")
         < line_index(t, r"MARK t120 "), "S7b: records out of order")
    need(re.search(r"^BATCH_DONE S7b-pre- 3 ", t, re.M), "S7b: pre-outage batch incomplete")
    pre_ids = [started(t, f"S7b-pre-{n}") for n in (1, 2, 3)]
    need(all(pre_ids), "S7b: pre-outage start rejected")
    post = started(t, "S7b-post")
    need(post, "S7b: post-outage start rejected")
    alive, code = state_line(t[t.index("MARK t120"):], "S7b worker")
    m = re.search(r"^(FINISHED_ALL|NOT_FINISHED_ALL) S7b-pre- (\d+)/3 ", t, re.M)
    need(m, "S7b: pre-outage completion record missing")
    need((m.group(1) == "FINISHED_ALL") == (m.group(2) == "3"), "S7b: completion marker contradicts its count")
    hb7 = History(sections(read(ev, "dump-s7b.txt"), "dump-s7b", DUMP_SECTIONS), "dump-s7b")
    obs["engine_demo"]["dump-s7b"] = hb7.demo
    done_pre = sum(1 for n, pid7 in zip((1, 2, 3), pre_ids) if completed(hb7.get(f"S7b-pre-{n}", pid7, "S7b")))
    need(done_pre == int(m.group(2)), "S7b: pre-outage completion count contradicts engine history")
    rec = consistent_wait(t, "S7b-post", hb7.get("S7b-post", post, "S7b"))
    q07["S7b"] = {"alive_at_T120": alive, "exit_code": None if alive else code,
                  "recovered_within_60s": rec, "pre_outage_completed": done_pre}
    t = read(ev, "q07a.txt")
    mk = marks(t)
    for k in ("worker_start", "engine_start", "t120"):
        need(k in mk, f"S7a: mark {k} missing")
    need(mk["worker_start"] <= mk["engine_start"] <= mk["t120"], "S7a: marks out of order")
    need(mk["engine_start"] - mk["worker_start"] >= 60, "S7a: engine started before 60 s")
    need(mk["t120"] - mk["worker_start"] >= 120, "S7a: T+120 observed too early")
    lines = t.splitlines()
    kr, ks = line_index(t, r"READY "), line_index(t, r"STARTED S7a-post ")
    need(line_index(t, r"MARK engine_start ") < kr < ks < line_index(t, r"MARK t120 "), "S7a: records out of order")
    need("HTTP 200" in lines[kr + 1:ks - 2], "S7a: fixture deployment not confirmed")
    post = started(t, "S7a-post")
    need(post, "S7a: post start rejected")
    alive, code = state_line(t[t.index("MARK t120"):], "S7a worker")
    h7a = History(sections(read(ev, "dump-s7a.txt"), "dump-s7a", DUMP_SECTIONS), "dump-s7a")
    obs["engine_demo"]["dump-s7a"] = h7a.demo
    rec = consistent_wait(t, "S7a-post", h7a.get("S7a-post", post, "S7a"))
    q07["S7a"] = {"alive_at_T120": alive, "exit_code": None if alive else code, "recovered_within_60s": rec}
    obs["Q07"] = q07
    for f in ("q07a.txt", "q07b.txt"):
        for k, v in marks(read(ev, f)).items():
            need(window[0] <= v <= window[1], f"{f}: mark {k} outside the phase B window")
    return obs


# ---------- judgement ----------

def check_oracle(o, obs):
    c, res = o["cases"], {}

    def put(case, diffs):
        res[case] = diffs

    put("Q01", [] if obs["Q01"]["D1"] == c["Q01"]["D1"] else [f"D1 {obs['Q01']['D1']}"])
    put("Q02", [] if obs["Q02"]["D2"] == c["Q02"]["D2"] else [f"D2 {obs['Q02']['D2']}"])
    for case in ("Q03", "Q04", "Q05"):
        e, a, d = c[case], obs[case], []
        if a["D3"] != e["D3"]:
            d.append(f"D3 {a['D3']}")
        if a["D6"] != o["paths"][e["D6"]]:
            d.append(f"D6 {a['D6']}")
        for k, v in {**e.get("D4", {}), **e.get("D5a", {})}.items():
            if a["vars"].get(k) != v:
                d.append(f"{k} {a['vars'].get(k)}")
        for k in e.get("absent", []):
            if k in a["vars"]:
                d.append(f"{k} present")
        if "min_duration_ms" in e and not a["dur_Task_BookCar_ge_1000"]:
            d.append("handler duration < 1000 ms")
        if "worker_stdout_contains" in e and not a["stdout_marker"]:
            d.append("stdout marker missing")
        put(case, d)
    e, a, d = c["Q08"], obs["Q08"], []
    for n, r in enumerate(a["runs"], 1):
        if r["correct"] != e["finished"] or r["tasks"] != e["instances"] or r["success_logs_per_task"] != [e["success_logs_per_task"]] \
                or r["failure_logs"] != e["failure_logs"] or not 1 <= r["max_overlap"] <= e["max_handler_overlap_le"]:
            d.append(f"run {n} {r}")
    if a["locked_after"] != e["locked_after"]:
        d.append(f"locked_after {a['locked_after']}")
    put("Q08", d)
    put("Q09a", [k for k, v in obs["Q09a"].items() if v is not True])
    e = c["Q09b"]
    d = [f"{k} {obs['Q09b'][k]}" for k in ("instance_finished", "external_task_locked", "worker_log_entries",
                                             "worker_running", "health") if obs["Q09b"][k] != e[k]]
    if not obs["Q09b"]["worker_env_development"]:
        d.append("worker not in Development")
    put("Q09b", d)
    return res


# Reported but not compared across arms (B3.3/B3.4)
NOT_COMPARED = {"Q08": ("handler_executions", "max_overlap")}


def comparable(case, value):
    if case == "Q08" and isinstance(value, dict):
        return {**value, "runs": [{k: v for k, v in r.items() if k not in NOT_COMPARED["Q08"]} for r in value["runs"]]}
    return value


def judge(oracle, obs, frozen):
    cases, bad = {}, False
    for case, diffs in check_oracle(oracle, obs).items():
        ok = not diffs
        if frozen is None:
            cases[case] = {"verdict": "REF=ORACLE" if ok else "REF!=ORACLE", "diffs": diffs}
            bad |= not ok
        else:
            need(case in frozen, f"frozen reference lacks {case}")
            same = comparable(case, obs[case]) == comparable(case, frozen[case])
            v = "PASS" if ok and same else "FAIL"
            cases[case] = {"verdict": v, "diffs": diffs, "equal_to_frozen": same, "equal_failure": (not ok) and same}
            bad |= v != "PASS"
    for case in ("Q06", "Q07"):
        if frozen is None:
            cases[case] = {"verdict": "RECORDED (characterization, reviewer approval required)"}
        else:
            need(case in frozen, f"frozen reference lacks {case}")
            same = obs[case] == frozen[case]
            cases[case] = {"verdict": "PASS" if same else "MISMATCH (PO decision)"}
            bad |= not same
    for case in ("D10", "D11"):
        cases[case] = {"verdict": "RECORDED (approved deviation in P2)"}
    if frozen is None:
        return ("REFERENCE_DEVIATION" if bad else "REFERENCE_MATCHES_ORACLE"), (1 if bad else 0), cases
    return ("FAIL" if bad else "PASS"), (1 if bad else 0), cases


def opt(args, name):
    i = args.index(name)
    need(i + 1 < len(args), f"{name} needs a value")
    v = args[i + 1]; del args[i:i + 2]
    return v


def main(argv):
    args = argv[1:]
    try:
        manifest, frozen_path, frozen_expected = opt(args, "--manifest"), opt(args, "--frozen"), opt(args, "--frozen-sha256")
    except (ValueError, Incomplete):
        print(__doc__); return 3
    if len(args) != 3:
        print(__doc__); return 3
    oracle_path, ev, out = args
    os.makedirs(out, exist_ok=True)
    result = {"mode": "P2 candidate", "manifest": manifest, "frozen_expected_sha256": frozen_expected}
    try:
        pins = verify_harness(manifest, oracle_path)
        oracle = json.load(open(oracle_path, encoding="utf-8"))
        # P2-R02: the frozen P1 reference is accepted only with the approved hash, before any evaluation
        result["frozen_sha256"] = sha256_file(frozen_path)
        need(result["frozen_sha256"] == frozen_expected, "frozen reference observations differ from the approved hash")
        frozen = json.load(open(frozen_path, encoding="utf-8"))
        result["manifest_sha256"], kv, window = verify_bundle(ev, manifest)
        result["teardown_sha256"] = sha256_file(os.path.join(ev, "teardown.txt"))
        obs = observe(ev, oracle, pins, kv, window)
        op = os.path.join(out, "observations.json")
        with open(op, "w", encoding="utf-8") as f:
            json.dump(obs, f, indent=2, ensure_ascii=False, sort_keys=True)
        result["observations_sha256"] = sha256_file(op)
        result["overall"], rc, result["cases"] = judge(oracle, obs, frozen)
    except Incomplete as x:
        result.update({"overall": "INCOMPLETE", "reason": str(x)}); rc = 2
    except (KeyError, IndexError, TypeError, ValueError, AttributeError, UnicodeDecodeError, OSError) as x:
        result.update({"overall": "INCOMPLETE", "reason": f"invalid evidence ({type(x).__name__}: {x})"}); rc = 2
    vp = os.path.join(out, "verdict.json")
    with open(vp, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    # Final binding for handoff: one hash over manifest, teardown, observations and verdict
    final = [(result.get("manifest_sha256"), "evidence/MANIFEST.sha256"), (result.get("teardown_sha256"), "evidence/teardown.txt"),
             (result.get("observations_sha256"), "out/observations.json"), (sha256_file(vp), "out/verdict.json")]
    with open(os.path.join(out, "FINAL.sha256"), "w") as f:
        for hsh, name in final:
            if hsh:
                f.write(f"{hsh}  {name}\n")
    print(result["overall"] + (f": {result['reason']}" if "reason" in result else ""))
    for k, v in result.get("cases", {}).items():
        print(f"  {k} {v['verdict']}")
    print("FINAL.sha256 " + sha256_file(os.path.join(out, "FINAL.sha256")))
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
