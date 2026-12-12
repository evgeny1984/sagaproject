#!/usr/bin/env python3
"""AI-CICD-01 isolated deployment verdicts (AC-15, P3-AC5/6/7; stdlib only; run with python3 -I).

usage:
  deploy_smoke.py ORACLE_JSON COMPARE_PY EVIDENCE_DIR          smoke Q01, Q03, Q04, Q05 against the frozen oracle
  deploy_smoke.py isolation EVIDENCE_DIR APPROVED_CONFIG_DIGEST identity, non-root and network isolation
  deploy_smoke.py teardown TEARDOWN_TXT                         teardown counts

Smoke: EVIDENCE_DIR holds the driver output of the deployment smoke: q01.txt (final /health observation, stdout only),
q03.txt, q04.txt, q05.txt (start + wait), dump.txt (driver dump) and worker.log. Q01 is parsed with the comparator's
http_block and compared with oracle Q01.D1 (status and body). The business results of Q03-Q05 are judged with the
comparator's start/wait/history helpers, including the oracle's min_duration_ms. The smoke covers only these dimensions;
it does not claim full EQUIV equivalence.

Isolation: EVIDENCE_DIR holds containers.json (docker inspect of the camunda, worker and egress-probe driver containers),
network.json (docker network inspect of the project's networks) and top.txt (docker top <worker> -eo pid,user,uid,comm).
Teardown: one line "down_exit=N containers=N networks=N volumes=N listing_ok=true|false".
Each mode prints sanitized evidence lines (identifiers and counts only). Exit 0 PASS, 1 FAIL, 2 INCOMPLETE.
"""
import importlib.util, json, math, os, re, sys

CASES = ("Q03", "Q04", "Q05")
SERVICES = ("camunda", "worker", "driver")


class Incomplete(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise Incomplete(msg)


def load_compare(path):
    spec = importlib.util.spec_from_file_location("compare", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------- smoke ----------

def judge(c, oracle, ev):
    diffs = {}
    code, body = c.http_block(c.read(ev, "q01.txt"), "Q01")
    want = oracle["cases"]["Q01"]["D1"]
    diffs["Q01"] = [] if (code, body) == (want["status"], want["body"]) else [f"D1 status={code} body={body!r}"]
    h = c.History(c.sections(c.read(ev, "dump.txt"), "smoke dump", c.DUMP_SECTIONS), "smoke dump")
    log = c.read(ev, "worker.log")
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
        for act, ms in e.get("min_duration_ms", {}).items():
            dur = i["dur"].get(act)
            # finite number only (json.loads accepts NaN/Infinity; bool is an int subclass)
            if isinstance(dur, bool) or not isinstance(dur, (int, float)) or not math.isfinite(dur) or dur < ms:
                d.append(f"{act} duration {dur!r} is not a finite number >= {ms} ms")
        if "worker_stdout_contains" in e and e["worker_stdout_contains"] not in log:
            d.append("worker stdout marker missing")
        diffs[case] = d
    return diffs


def smoke(argv):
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


# ---------- isolation ----------

def load_json(ev, name):
    p = os.path.join(ev, name)
    need(os.path.isfile(p), f"missing evidence file {name}")
    try:
        return json.load(open(p, encoding="utf-8"))
    except ValueError:
        raise Incomplete(f"{name}: malformed JSON")


def host_bindings(ports):
    """Return the actual host bindings in a NetworkSettings.Ports / HostConfig.PortBindings map.
    An exposed port without a binding (null or []) is not a published port."""
    need(ports is None or isinstance(ports, dict), "port map is not an object")
    out = []
    for port, binds in (ports or {}).items():
        need(binds is None or isinstance(binds, list), f"port {port}: malformed bindings")
        for b in binds or []:
            out.append(f"{port}->{(b or {}).get('HostIp', '')}:{(b or {}).get('HostPort', '')}")
    return out


def uid_of(user):
    return user.split(":", 1)[0].strip()


def isolation(ev, approved):
    need(re.match(r"^sha256:[0-9a-f]{64}$", approved or ""), "approved config digest malformed")
    nets, cons = load_json(ev, "network.json"), load_json(ev, "containers.json")
    need(isinstance(nets, list) and isinstance(cons, list), "inspect output is not a list")
    fails, lines = [], []
    need(len(nets) == 1, f"expected exactly one project network, got {len(nets)}")
    net = nets[0]
    name, project = net.get("Name"), (net.get("Labels") or {}).get("com.docker.compose.project")
    need(name and project, "network name or project label missing")
    lines.append(f"network {name} internal={net.get('Internal')} project={project}")
    if net.get("Internal") is not True:
        fails.append(f"network {name} is not internal")
    by_service = {}
    for c in cons:
        labels = (c.get("Config") or {}).get("Labels") or {}
        svc = labels.get("com.docker.compose.service")
        need(svc in SERVICES, f"unexpected container service {svc!r}")
        need(svc not in by_service, f"more than one {svc} container in the evidence")
        by_service[svc] = c
        if labels.get("com.docker.compose.project") != project:
            fails.append(f"{svc}: project label differs from the network")
        ns, hc = c.get("NetworkSettings"), c.get("HostConfig")
        need(isinstance(ns, dict) and isinstance(hc, dict), f"{svc}: NetworkSettings or HostConfig missing")
        # both port maps must be observed (present; null or an object); absence is not evidence of no bindings
        need("Ports" in ns, f"{svc}: NetworkSettings.Ports missing")
        need("PortBindings" in hc, f"{svc}: HostConfig.PortBindings missing")
        nets_of = sorted((ns.get("Networks") or {}).keys())
        mode = hc.get("NetworkMode")
        published = host_bindings(ns["Ports"]) + host_bindings(hc["PortBindings"])
        lines.append(f"{svc} networks={nets_of} mode={mode} host_bindings={len(published)}")
        if nets_of != [name]:
            fails.append(f"{svc}: networks {nets_of} instead of exactly [{name}]")
        if not mode or mode in ("host", "bridge", "default", "none") or str(mode).startswith("container:"):
            fails.append(f"{svc}: network mode {mode}")
        if published:
            fails.append(f"{svc}: published host ports {published}")
    need(set(by_service) == set(SERVICES), f"containers missing from the evidence: {sorted(set(SERVICES) - set(by_service))}")
    w = by_service["worker"]
    image, user = w.get("Image"), uid_of((w.get("Config") or {}).get("User") or "")
    lines.append(f"worker image={image} approved={approved} user={user or '<unset>'}")
    if image != approved:
        fails.append("worker image differs from the approved config digest")
    if user in ("", "0", "root"):
        fails.append(f"worker configured user is {user or 'unset'}")
    top = open(os.path.join(ev, "top.txt"), encoding="utf-8").read().splitlines() \
        if os.path.isfile(os.path.join(ev, "top.txt")) else []
    need(len(top) >= 2, "docker top output missing or without processes")
    head = top[0].split()
    need("UID" in head, "docker top output has no UID column")
    k = head.index("UID")
    uids = []
    for row in top[1:]:
        cols = row.split()
        need(len(cols) > k and cols[k].isdigit(), f"malformed docker top row {row!r}")
        uids.append(int(cols[k]))
    lines.append(f"worker process uids={sorted(set(uids))} processes={len(uids)}")
    if 0 in uids:
        fails.append("a worker process runs as UID 0")
    return fails, lines


def teardown(path):
    need(os.path.isfile(path), "teardown record missing")
    lines = [l for l in open(path, encoding="utf-8").read().splitlines() if l.strip()]
    need(len(lines) == 1, "teardown record must be exactly one line")
    kv = dict(p.split("=", 1) for p in lines[0].split() if "=" in p)
    for k in ("down_exit", "containers", "networks", "volumes", "listing_ok"):
        need(k in kv, f"teardown field {k} missing")
    for k in ("down_exit", "containers", "networks", "volumes"):
        need(kv[k].isdigit(), f"teardown field {k} not a count")
    fails = [f"{k}={kv[k]}" for k in ("down_exit", "containers", "networks", "volumes") if kv[k] != "0"]
    if kv["listing_ok"] != "true":
        fails.append("a listing command failed")
    return fails, [lines[0]]


def verdict(tag, fn, *args):
    try:
        fails, lines = fn(*args)
    except (Incomplete, OSError, ValueError, KeyError, TypeError, AttributeError) as x:
        print(f"{tag} INCOMPLETE: {type(x).__name__}: {x}"); return 2
    for l in lines:
        print(f"evidence {l}")
    print(f"{tag} " + ("PASS" if not fails else "FAIL: " + "; ".join(fails)))
    return 0 if not fails else 1


def main(argv):
    if len(argv) == 4 and argv[1] == "isolation":
        return verdict("ISOLATION", isolation, argv[2], argv[3])
    if len(argv) == 3 and argv[1] == "teardown":
        return verdict("TEARDOWN", teardown, argv[2])
    if len(argv) == 4:
        return smoke(argv)
    print(__doc__); return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
