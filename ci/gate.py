#!/usr/bin/env python3
"""AI-CICD-01 fail-closed gate predicate (B5.4; stdlib only; run with python3 -I).

usage: gate.py --needs NEEDS_JSON --reports DIR --policy POLICY_JSON --exceptions EXCEPTIONS_JSON --now EPOCH
             --closure CANDIDATE_CLOSURE_TXT [--out FILE]

Passes only if every required job succeeded, every required report exists and parses, every report names the subject
of subjects.json, the Trivy database is fresh, no blocking finding is left without a valid exception, I1 holds, and
both EQUIV verdicts are PASS. Anything else fails, including skipped, cancelled or missing jobs. Exit 0 PASS, 1 FAIL.
"""
import json, os, re, sys
from datetime import datetime, timezone


class GateFail(Exception):
    pass


def load(path, what):
    if not os.path.isfile(path):
        raise GateFail(f"{what}: report missing")
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except ValueError:
        raise GateFail(f"{what}: report malformed")


def epoch(s, what):
    try:
        s = re.sub(r"\.\d+", "", s.strip()).replace("Z", "+00:00")
        if re.match(r"^\d{4}-\d\d-\d\d$", s):
            s += "T00:00:00+00:00"
        return datetime.fromisoformat(s).astimezone(timezone.utc).timestamp()
    except (AttributeError, ValueError):
        raise GateFail(f"{what}: invalid timestamp {s!r}")


EXC_FIELDS = ("id", "component", "version", "scanner", "scope", "severity", "reason", "compensating_control",
              "owner_acceptance", "owner_remediation", "created", "expires", "fix_available", "decision")


SCANNERS = ("trivy", "nuget", "codeql")
STR_FIELDS = tuple(k for k in EXC_FIELDS if k != "fix_available")


def valid_exceptions(doc, policy, now):
    """Every entry must be complete, non-blank, exact, PO-accepted, dated in the past and unexpired (B5.3, P2-PR02)."""
    if not isinstance(doc, dict) or not isinstance(doc.get("exceptions"), list):
        raise GateFail("exceptions: malformed file")
    out = []
    for e in doc["exceptions"]:
        if not isinstance(e, dict) or any(k not in e for k in EXC_FIELDS):
            raise GateFail(f"exceptions: incomplete entry {e!r:.80}")
        if any(not isinstance(e[k], str) or not e[k].strip() for k in STR_FIELDS) or not isinstance(e["fix_available"], bool):
            raise GateFail(f"exceptions: blank or mistyped field in {e.get('id')!r:.60}")
        if any(("*" in e[k] or "?" in e[k]) for k in ("id", "component", "version", "scope")):
            raise GateFail(f"exceptions: wildcard in {e['id']}")
        if e["scanner"] not in SCANNERS or e["severity"] not in policy["block_severities"]:
            raise GateFail(f"exceptions: {e['id']} has an unknown scanner or a non-blocking severity")
        allowed_scope = {"trivy": e["scope"] == "I3", "nuget": e["scope"] in policy["expected_projects"],
                         "codeql": e["scope"] == e["component"]}[e["scanner"]]
        if not allowed_scope:
            raise GateFail(f"exceptions: {e['id']} scope is not the exact approved identity")
        if e["owner_acceptance"] != "PO":
            raise GateFail(f"exceptions: {e['id']} is not accepted by the PO")
        created, expires = epoch(e["created"], "exceptions"), epoch(e["expires"], "exceptions")
        if created > now or expires <= created:
            raise GateFail(f"exceptions: {e['id']} has a future creation date or an invalid lifetime")
        if expires < now:
            raise GateFail(f"exceptions: {e['id']} expired")
        limit = policy["exception_max_days_fix_available"] if e["fix_available"] else policy["exception_max_days_no_fix"]
        if expires - created > limit * 86400:
            raise GateFail(f"exceptions: {e['id']} exceeds the {limit} day limit")
        out.append(e)
    return out


def excepted(exc, scanner, vid, component, version, severity, scope, fix=None):
    """An exception applies only to its exact identity and severity. An observed fix forbids a no-fix exception."""
    for e in exc:
        if (e["scanner"], e["id"], e["component"], e["version"], e["severity"], e["scope"]) == \
                (scanner, vid, component, version, severity, scope):
            if fix and not e["fix_available"]:
                raise GateFail(f"exceptions: {vid} is declared without a fix, but a fix ({fix}) is observed")
            return True
    return False


def check_jobs(needs, policy):
    if not isinstance(needs, dict):
        raise GateFail("needs: malformed")
    for job in policy["required_jobs"]:
        r = (needs.get(job) or {}).get("result")
        if r != "success":
            raise GateFail(f"job {job}: {r or 'missing'}")


def check_subjects(rep):
    subj = load(os.path.join(rep, "build/subjects.json"), "subjects.json")
    commit, i3 = subj.get("commit"), (subj.get("i3") or {}).get("config_digest")
    if not (isinstance(commit, str) and re.match(r"^[0-9a-f]{40}$", commit)):
        raise GateFail("subjects.json: commit missing")
    if not (isinstance(i3, str) and re.match(r"^sha256:[0-9a-f]{64}$", i3)):
        raise GateFail("subjects.json: I3 digest missing")
    return subj


def check_bindings(rep, subj):
    commit, i3 = subj["commit"], subj["i3"]["config_digest"]
    for job, needs_i3 in (("dotnet", False), ("scan", True), ("equiv", True)):
        s = load(os.path.join(rep, f"{job}/subject.json"), f"{job} subject")
        if s.get("commit") != commit or (needs_i3 and s.get("i3_config_digest") != i3):
            raise GateFail(f"{job}: report subject differs from subjects.json")


def check_i1(rep):
    i1 = load(os.path.join(rep, "build/i1.json"), "I1")
    h = i1.get("dll_sha256")
    if not (isinstance(h, list) and len(h) == 2 and re.match(r"^[0-9a-f]{64}$", str(h[0])) and h[0] == h[1]
            and i1.get("file_list_equal") is True):
        raise GateFail("I1: Sp.CarBooking.Api.dll differs between the two clean builds")


def check_sca(rep, policy, exc):
    found, blocking = [], []
    projects = policy["expected_projects"]
    for n, proj in enumerate(projects):
        doc = load(os.path.join(rep, f"dotnet/sca-{n}.json"), f"SCA {proj}")
        if doc.get("problems"):
            raise GateFail(f"SCA {proj}: problems reported")
        ps = doc.get("projects")
        if not isinstance(ps, list) or not any(str(p.get("path", "")).replace("\\", "/").endswith(proj) for p in ps):
            raise GateFail(f"SCA {proj}: project missing from the listing")
        # Coverage: the full package listing must resolve every project for at least one framework. In the
        # --vulnerable listing a project without vulnerable packages has no "frameworks" key (observed, SDK 10.0.405).
        full = load(os.path.join(rep, f"dotnet/sca-all-{n}.json"), f"SCA listing {proj}")
        fps = full.get("projects")
        if full.get("problems") or not isinstance(fps, list) or not any(
                str(p.get("path", "")).replace("\\", "/").endswith(proj) for p in fps):
            raise GateFail(f"SCA {proj}: full package listing incomplete")
        for p in fps:
            if not isinstance(p.get("frameworks"), list) or not p["frameworks"]:
                raise GateFail(f"SCA {proj}: no framework listed")
        for p in ps:
            fws = p.get("frameworks", [])
            if not isinstance(fws, list):
                raise GateFail(f"SCA {proj}: malformed vulnerability listing")
            for fw in fws:
                for kind in ("topLevelPackages", "transitivePackages"):
                    for pkg in fw.get(kind) or []:
                        for v in pkg.get("vulnerabilities") or []:
                            sev = str(v.get("severity", "")).upper()
                            vid = str(v.get("advisoryurl", "")).rstrip("/").rsplit("/", 1)[-1]
                            item = {"id": vid, "component": pkg.get("id"), "version": pkg.get("resolvedVersion"), "severity": sev}
                            found.append(item)
                            if sev in policy["block_severities"] and not excepted(exc, "nuget", vid, item["component"], item["version"], sev, proj):
                                blocking.append(item)
    props = open(os.path.join(rep, "dotnet/audit-props.txt"), encoding="utf-8").read() \
        if os.path.isfile(os.path.join(rep, "dotnet/audit-props.txt")) else ""
    if props.count("NuGetAudit=true") != len(projects) or props.count("NuGetAuditMode=all") != len(projects):
        raise GateFail("SCA: NuGetAudit/NuGetAuditMode=all not verified for every project")
    return found, blocking


def check_sast(rep, policy, exc):
    sarif = load(os.path.join(rep, "dotnet/codeql/csharp.sarif"), "SARIF")
    runs = sarif.get("runs")
    if not isinstance(runs, list) or not runs:
        raise GateFail("SARIF: no run")
    for run in runs:
        for inv in run.get("invocations") or []:
            if inv.get("executionSuccessful") is False:
                raise GateFail("SARIF: extractor or analysis error")
    exp_p, got_p = os.path.join(rep, "dotnet/expected-files.txt"), os.path.join(rep, "dotnet/codeql-files.txt")
    if not (os.path.isfile(exp_p) and os.path.isfile(got_p)):
        raise GateFail("SAST: extraction file lists missing")
    expected = {l.strip() for l in open(exp_p, encoding="utf-8") if l.strip()}
    got = {l.strip() for l in open(got_p, encoding="utf-8") if l.strip()}
    dirs = {os.path.dirname(p) + "/" for p in policy["expected_projects"]}
    if not expected or any(not any(f.startswith(d) for f in expected) for d in dirs):
        raise GateFail("SAST: expected extraction misses a project in scope")
    if expected - got:
        raise GateFail(f"SAST: not extracted {sorted(expected - got)[:3]}")
    found, blocking = [], []
    for run in runs:
        rules = {}
        for comp in [run.get("tool", {}).get("driver", {})] + list(run.get("tool", {}).get("extensions") or []):
            for r in comp.get("rules") or []:
                rules[r.get("id")] = r
        for res in run.get("results") or []:
            rule = rules.get(res.get("ruleId"), {})
            raw = (rule.get("properties") or {}).get("security-severity")
            try:
                sev = float(raw) if raw is not None else None
            except ValueError:
                raise GateFail(f"SARIF: invalid security-severity {raw!r}")
            loc = ((res.get("locations") or [{}])[0].get("physicalLocation") or {}).get("artifactLocation", {}).get("uri", "")
            item = {"id": res.get("ruleId"), "file": loc, "security_severity": sev}
            found.append(item)
            if sev is not None and sev >= policy["sast_block_min_security_severity"] \
                    and not excepted(exc, "codeql", str(res.get("ruleId")), loc, "source", "HIGH" if sev < 9.0 else "CRITICAL", loc):
                blocking.append(item)
    return found, blocking


def check_secrets(rep, policy):
    for name in ("gitleaks-head.json", "gitleaks-history.json"):
        doc = load(os.path.join(rep, f"scan/{name}"), name)
        if not isinstance(doc, list):
            raise GateFail(f"{name}: malformed")
        if doc:
            raise GateFail(f"{name}: {len(doc)} finding(s) " + ", ".join(sorted({f.get('RuleID', '?') for f in doc})))
    ign = os.path.join(rep, "scan/gitleaksignore.txt")
    lines = [l for l in open(ign, encoding="utf-8").read().splitlines() if l.strip() and not l.startswith("#")] \
        if os.path.isfile(ign) else None
    if lines is None or len(lines) > policy["history_allowlist_max_entries"]:
        raise GateFail("secrets: history allowlist missing or above the approved size")
    if not {l.strip() for l in lines} <= set(policy["approved_history_allowlist"]):
        raise GateFail("secrets: history allowlist entry is not the approved S1 identity")
    raw = load(os.path.join(rep, "scan/gitleaks-history-raw.json"), "gitleaks-history-raw.json")
    if not isinstance(raw, list):
        raise GateFail("gitleaks-history-raw.json: malformed")
    found = {str(f.get("Fingerprint", "")) for f in raw}
    allow = {l.strip() for l in lines}
    if not allow <= found:
        raise GateFail(f"secrets: {len(allow - found)} allowlist entr(y/ies) not matched by any finding (stale or undetected)")
    if len(found - allow) != 0:
        raise GateFail("secrets: history findings outside the allowlist")
    head = load(os.path.join(rep, "scan/gitleaks-head-meta.json"), "gitleaks HEAD meta")
    if head.get("ignore_file_used") is not False:
        raise GateFail("secrets: the HEAD scan must not use any exception")


def check_container(rep, policy, exc, subj, now, closure):
    ver = load(os.path.join(rep, "scan/trivy-version.json"), "Trivy version")
    db = (ver.get("VulnerabilityDB") or {})
    if not db.get("UpdatedAt"):
        raise GateFail("Trivy: database metadata missing")
    scanned = load(os.path.join(rep, "scan/scan-time.json"), "scan time").get("epoch")
    if not isinstance(scanned, (int, float)) or scanned > now:
        raise GateFail("Trivy: scan time missing")
    if scanned - epoch(db["UpdatedAt"], "Trivy DB") > policy["trivy_db_max_age_hours"] * 3600:
        raise GateFail("Trivy: vulnerability database older than 24 h at scan time")
    if os.path.isfile(os.path.join(rep, "scan/trivyignore-present")):
        raise GateFail("Trivy: .trivyignore present")
    doc = load(os.path.join(rep, "scan/trivy-os.json"), "Trivy report")
    meta = doc.get("Metadata") or {}
    if meta.get("ImageID") != subj["i3"]["config_digest"]:
        raise GateFail("Trivy: scanned image differs from the I3 subject")
    os_ = meta.get("OS") or {}
    if not os_.get("Family") or os_.get("EOSL") is True:
        raise GateFail("Trivy: unknown or end-of-life OS")
    results = doc.get("Results")
    if not isinstance(results, list):
        raise GateFail("Trivy: no results")
    os_res = [r for r in results if r.get("Class") == "os-pkgs"]
    if len(os_res) != 1 or not isinstance(os_res[0].get("Packages"), list) or not os_res[0]["Packages"]:
        raise GateFail("Trivy: no OS package inventory (os-pkgs result with packages)")
    inventory = {}
    for pk in os_res[0]["Packages"]:
        if not pk.get("Name") or not pk.get("Version"):
            raise GateFail("Trivy: OS package without name or version")
        inventory[pk["Name"]] = pk["Version"] + (f"-{pk['Release']}" if pk.get("Release") else "")
    found, blocking = [], []
    for r in results:
        for v in r.get("Vulnerabilities") or []:
            sev = str(v.get("Severity", "")).upper()
            item = {"id": v.get("VulnerabilityID"), "component": v.get("PkgName"), "version": v.get("InstalledVersion"),
                    "severity": sev, "fix": v.get("FixedVersion") or None}
            found.append(item)
            if sev in policy["block_severities"] and not excepted(exc, "trivy", item["id"], item["component"], item["version"], sev, "I3", item["fix"]):
                blocking.append(item)
    sbom = load(os.path.join(rep, "scan/sbom.cdx.json"), "SBOM")
    if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("specVersion") or not isinstance(sbom.get("components"), list):
        raise GateFail("SBOM: not a CycloneDX document")
    props = {p.get("name"): p.get("value") for p in ((sbom.get("metadata") or {}).get("component") or {}).get("properties") or []}
    if props.get("aquasecurity:trivy:ImageID") != subj["i3"]["config_digest"]:
        raise GateFail("SBOM: subject differs from the I3 subject")
    deb, nuget = {}, {}
    for c in sbom["components"]:
        purl = str(c.get("purl") or "")
        if purl.startswith("pkg:deb/"):
            deb[c.get("name")] = re.sub(r"^\d+:", "", str(c.get("version") or ""))
        elif purl.startswith("pkg:nuget/"):
            nuget[c.get("name")] = str(c.get("version") or "")
    if deb != inventory:
        diff = sorted(set(deb.items()) ^ set(inventory.items()))[:3]
        raise GateFail(f"SBOM: OS packages differ from the scanned inventory {diff}")
    for line in closure:
        name, _, ver = line.partition("/")
        if nuget.get(name) != ver:
            raise GateFail(f"SBOM: NuGet closure entry {line} missing or with another version")
    return found, blocking


def check_equiv(rep):
    for name, what in (("equiv/out/verdict.json", "EQUIV comparator"), ("equiv/out/technical.json", "candidate validator")):
        v = load(os.path.join(rep, name), what)
        if v.get("overall") != "PASS":
            raise GateFail(f"{what}: {v.get('overall', 'missing')}" + (f" ({v['reason']})" if v.get("reason") else ""))


def evaluate(needs, rep, policy, exc_doc, now, closure):
    """Every domain is evaluated (fail closed); the report lists all failures, the first one is the reason."""
    report = {"checks": [], "failures": []}
    def ok(name, **extra):
        report["checks"].append({"check": name, "result": "pass", **extra})
    def domain(fn):
        try:
            fn()
        except GateFail as x:
            report["failures"].append(str(x))
        except (KeyError, TypeError, AttributeError, OSError, UnicodeDecodeError, ValueError) as x:
            report["failures"].append(f"invalid gate input ({type(x).__name__}: {x})")
    st = {}
    def jobs():
        check_jobs(needs, policy); ok("required jobs")
    def exceptions():
        st["exc"] = valid_exceptions(exc_doc, policy, now); ok("exceptions", entries=len(st["exc"]))
    def subjects():
        st["subj"] = check_subjects(rep); ok("subjects", commit=st["subj"]["commit"], i3=st["subj"]["i3"]["config_digest"])
    def bindings():
        check_bindings(rep, st["subj"]); ok("report subjects")
    def i1():
        check_i1(rep); ok("I1 determinism")
    def sca():
        f, b = check_sca(rep, policy, st["exc"])
        if b:
            raise GateFail(f"SCA: {len(b)} blocking finding(s) {b[:3]}")
        ok("SCA", findings=f)
    def sast():
        f, b = check_sast(rep, policy, st["exc"])
        if b:
            raise GateFail(f"SAST: {len(b)} blocking finding(s) {b[:3]}")
        ok("SAST", findings=len(f))
    def secrets():
        check_secrets(rep, policy); ok("secrets")
    def container():
        f, b = check_container(rep, policy, st["exc"], st["subj"], now, closure)
        if b:
            raise GateFail(f"container: {len(b)} blocking finding(s) {b[:3]}")
        ok("container and SBOM", findings=len(f))
    def equiv():
        check_equiv(rep); ok("EQUIV")
    for fn in (jobs, exceptions, subjects, i1):
        domain(fn)
    for fn, deps in ((bindings, ("subj",)), (sca, ("exc",)), (sast, ("exc",)), (secrets, ()), (container, ("exc", "subj")), (equiv, ())):
        missing = [d for d in deps if d not in st]
        if missing:
            report["failures"].append(f"{fn.__name__}: not evaluated (prerequisite {', '.join(missing)} failed)")
        else:
            domain(fn)
    if report["failures"]:
        raise GateFail(report["failures"][0], report)
    return report


def main(argv):
    a = argv[1:]
    def opt(n):
        i = a.index(n); return a[i + 1]
    try:
        needs_p, rep, pol_p, exc_p, now = opt("--needs"), opt("--reports"), opt("--policy"), opt("--exceptions"), int(opt("--now"))
        out = opt("--out") if "--out" in a else None
        closure_p = opt("--closure")
    except (ValueError, IndexError):
        print(__doc__); return 2
    try:
        closure = [l.split(" ", 1)[1] for l in open(closure_p, encoding="utf-8").read().splitlines() if l.startswith("runtime ")]
        if not closure:
            raise GateFail("closure: reviewed runtime closure missing")
        report = evaluate(load(needs_p, "needs"), rep, load(pol_p, "policy"), load(exc_p, "exceptions"), now, closure)
        report["gate"] = "PASS"
    except GateFail as x:
        report = {"gate": "FAIL", "reason": str(x.args[0])}
        if len(x.args) > 1:
            report.update({"failures": x.args[1]["failures"], "checks": x.args[1]["checks"]})
    except (KeyError, TypeError, AttributeError, OSError, UnicodeDecodeError) as x:
        report = {"gate": "FAIL", "reason": f"invalid gate input ({type(x).__name__}: {x})"}
    if out:
        with open(out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, sort_keys=True)
    print("GATE " + report["gate"] + (f": {report['reason']}" if "reason" in report else ""))
    for r in report.get("failures", [])[1:]:
        print("  also: " + r)
    return 0 if report["gate"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
