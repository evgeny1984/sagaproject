#!/usr/bin/env python3
"""NC-01 (E-OFF): truth table of ci/gate.py on synthetic inputs. Every case except all-success must fail.

Run: python3 -I ci/tests/test_gate.py   (exit 0 only if every case gives the expected verdict)
"""
import copy, importlib.util, json, os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("gate", os.path.join(HERE, "..", "gate.py"))
gate = importlib.util.module_from_spec(spec); spec.loader.exec_module(gate)
POLICY = json.load(open(os.path.join(HERE, "..", "gate-policy.json"), encoding="utf-8"))

NOW = 1765540000           # synthetic clock
C = "a" * 40
I3 = "sha256:" + "b" * 64
DAY = 86400


def iso(t):
    return gate.datetime.fromtimestamp(t, gate.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def base():
    sca = lambda path: {"version": 1, "projects": [{"path": f"/w/{path}", "frameworks": [{"framework": "net10.0",
              "topLevelPackages": [{"id": "Camunda.Worker", "resolvedVersion": "0.16.0"}], "transitivePackages": []}]}]}
    clean = lambda path: {"version": 1, "parameters": "--vulnerable --include-transitive", "projects": [{"path": f"/w/{path}"}]}
    return {
        "needs.json": {j: {"result": "success"} for j in POLICY["required_jobs"]},
        "build/subjects.json": {"commit": C, "run_id": 1, "i2": {"sha256": "c" * 64}, "i3": {"config_digest": I3, "archive_sha256": "d" * 64}},
        "build/i1.json": {"dll_sha256": ["e" * 64, "e" * 64], "file_list_equal": True},
        "dotnet/subject.json": {"commit": C},
        "scan/subject.json": {"commit": C, "i3_config_digest": I3},
        "equiv/subject.json": {"commit": C, "i3_config_digest": I3},
        "dotnet/sca-0.json": clean(POLICY["expected_projects"][0]),
        "dotnet/sca-1.json": clean(POLICY["expected_projects"][1]),
        "dotnet/sca-all-0.json": sca(POLICY["expected_projects"][0]),
        "dotnet/sca-all-1.json": sca(POLICY["expected_projects"][1]),
        "dotnet/audit-props.txt": "NuGetAudit=true NuGetAuditMode=all\nNuGetAudit=true NuGetAuditMode=all\n",
        "dotnet/codeql/csharp.sarif": {"runs": [{"tool": {"driver": {"rules": [{"id": "cs/x", "properties": {"security-severity": "6.9"}}]}},
                                                "invocations": [{"executionSuccessful": True}], "results": []}]},
        "dotnet/expected-files.txt": "src/Sp.Services/Sp.CarBooking/Sp.CarBooking.Api/Program.cs\ntest/Sp.CarBooking.Api.Tests/TaskHandlerTests.cs\n",
        "dotnet/codeql-files.txt": "src/Sp.Services/Sp.CarBooking/Sp.CarBooking.Api/Program.cs\ntest/Sp.CarBooking.Api.Tests/TaskHandlerTests.cs\n",
        "scan/gitleaks-head.json": [], "scan/gitleaks-history.json": [],
        "scan/gitleaks-head-meta.json": {"ignore_file_used": False},
        "scan/gitleaksignore.txt": "# comment\n" + POLICY["approved_history_allowlist"][0] + "\n",
        "scan/gitleaks-history-raw.json": [{"RuleID": "aicicd01-kubeconfig-token", "Fingerprint": POLICY["approved_history_allowlist"][0]}],
        "scan/trivy-version.json": {"VulnerabilityDB": {"UpdatedAt": iso(NOW - 3600)}},
        "scan/scan-time.json": {"epoch": NOW - 60},
        "scan/trivy-os.json": {"Metadata": {"ImageID": I3, "OS": {"Family": "ubuntu", "Name": "24.04"}}, "Results": [
            {"Class": "os-pkgs", "Packages": [{"Name": "libx", "Version": "1.0"}, {"Name": "libc6", "Version": "2.39", "Release": "0ubuntu8.13"}],
             "Vulnerabilities": []}]},
        "scan/sbom.cdx.json": {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {"properties": [
            {"name": "aquasecurity:trivy:ImageID", "value": I3}]}}, "components": [
            {"name": "Camunda.Worker", "version": "0.16.0", "purl": "pkg:nuget/Camunda.Worker@0.16.0"},
            {"name": "Sp.CarBooking.Api", "version": "1.0.0", "purl": "pkg:nuget/Sp.CarBooking.Api@1.0.0"},
            {"name": "libx", "version": "1.0", "purl": "pkg:deb/ubuntu/libx@1.0?arch=amd64"},
            {"name": "libc6", "version": "2.39-0ubuntu8.13", "purl": "pkg:deb/ubuntu/libc6@2.39-0ubuntu8.13?arch=amd64"}]},
        "equiv/out/verdict.json": {"overall": "PASS"},
        "equiv/out/technical.json": {"overall": "PASS"},
        "exceptions.json": {"exceptions": []},
        "closure.txt": "# reviewed\nrestore Camunda.Worker/0.16.0\nruntime Camunda.Worker/0.16.0\nruntime Sp.CarBooking.Api/1.0.0\ntarget net10.0\n",
    }


def exc(**kw):
    e = {"id": "CVE-2099-0001", "component": "libx", "version": "1.0", "scanner": "trivy", "scope": "I3",
         "severity": "CRITICAL", "reason": "synthetic", "compensating_control": "synthetic", "owner_acceptance": "PO",
         "owner_remediation": "ENG", "created": iso(NOW - DAY), "expires": iso(NOW + 5 * DAY), "fix_available": False,
         "decision": "https://example.invalid/decision"}
    e.update(kw)
    return e


def vuln(sev, fix=None, vid="CVE-2099-0001", pkg="libx", ver="1.0"):
    return {"VulnerabilityID": vid, "PkgName": pkg, "InstalledVersion": ver, "Severity": sev, "FixedVersion": fix}


def run(files):
    d = tempfile.mkdtemp()
    try:
        for rel, v in files.items():
            if v is None:
                continue
            p = os.path.join(d, rel); os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(v if isinstance(v, str) else json.dumps(v))
        args = ["gate.py", "--needs", f"{d}/needs.json", "--reports", d, "--policy", os.path.join(HERE, "..", "gate-policy.json"),
                "--exceptions", f"{d}/exceptions.json", "--now", str(NOW), "--closure", f"{d}/closure.txt"]
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = gate.main(args)
        return rc, buf.getvalue().strip()
    finally:
        shutil.rmtree(d)


def case(name, mutate, expect_pass=False):
    f = base(); mutate(f)
    rc, out = run(f)
    ok = (rc == 0) == expect_pass
    print(("ok   " if ok else "FAIL ") + name + " -> " + out)
    return ok


def setp(path, *keys_value):
    def m(f):
        obj = f[path]
        *keys, value = keys_value
        for k in keys[:-1]:
            obj = obj[k]
        obj[keys[-1]] = value
    return m


CASES = [("all success", lambda f: None, True)]
for j in POLICY["required_jobs"]:
    for r in ("failure", "cancelled", "skipped"):
        CASES.append((f"job {j} {r}", setp("needs.json", j, "result", r), False))
    CASES.append((f"job {j} missing", lambda f, j=j: f["needs.json"].pop(j), False))
for rel in ("build/subjects.json", "build/i1.json", "dotnet/sca-1.json", "dotnet/sca-all-1.json", "scan/gitleaks-history-raw.json", "dotnet/codeql/csharp.sarif", "scan/gitleaks-history.json",
            "scan/trivy-os.json", "scan/sbom.cdx.json", "equiv/out/verdict.json", "equiv/out/technical.json", "scan/trivy-version.json"):
    CASES.append((f"missing report {rel}", lambda f, rel=rel: f.__setitem__(rel, None), False))
    CASES.append((f"malformed report {rel}", lambda f, rel=rel: f.__setitem__(rel, "{not json"), False))
CASES += [
    ("subject mismatch (scan)", setp("scan/subject.json", "i3_config_digest", "sha256:" + "f" * 64), False),
    ("subject mismatch (equiv commit)", setp("equiv/subject.json", "commit", "f" * 40), False),
    ("subject mismatch (Trivy ImageID)", setp("scan/trivy-os.json", "Metadata", "ImageID", "sha256:" + "f" * 64), False),
    ("subject mismatch (SBOM)", lambda f: f["scan/sbom.cdx.json"]["metadata"]["component"].__setitem__("properties", []), False),
    ("stale Trivy DB (25 h)", setp("scan/trivy-version.json", "VulnerabilityDB", "UpdatedAt", iso(NOW - 60 - 25 * 3600)), False),
    ("Trivy DB metadata missing", setp("scan/trivy-version.json", "VulnerabilityDB", {}), False),
    (".trivyignore present", lambda f: f.__setitem__("scan/trivyignore-present", "yes"), False),
    ("end-of-life OS", setp("scan/trivy-os.json", "Metadata", "OS", "EOSL", True), False),
    ("Critical unfixed, no exception", lambda f: f["scan/trivy-os.json"]["Results"][0].__setitem__("Vulnerabilities", [vuln("CRITICAL")]), False),
    ("Critical unfixed, valid exception", lambda f: (f["scan/trivy-os.json"]["Results"][0].__setitem__("Vulnerabilities", [vuln("CRITICAL")]),
                                                     f["exceptions.json"]["exceptions"].append(exc())), True),
    ("Critical, mismatched exception (version)", lambda f: (f["scan/trivy-os.json"]["Results"][0].__setitem__("Vulnerabilities", [vuln("CRITICAL")]),
                                                            f["exceptions.json"]["exceptions"].append(exc(version="1.1"))), False),
    ("expired exception", lambda f: f["exceptions.json"]["exceptions"].append(exc(expires=iso(NOW - 1))), False),
    ("wildcard exception", lambda f: f["exceptions.json"]["exceptions"].append(exc(component="lib*")), False),
    ("exception above 14 days with fix", lambda f: f["exceptions.json"]["exceptions"].append(exc(fix_available=True, expires=iso(NOW + 20 * DAY))), False),
    # P2-PR02 targeted controls
    ("exception with blank reason", lambda f: f["exceptions.json"]["exceptions"].append(exc(reason="  ")), False),
    ("exception created in the future", lambda f: f["exceptions.json"]["exceptions"].append(exc(created=iso(NOW + DAY))), False),
    ("exception with a wrong scope", lambda f: f["exceptions.json"]["exceptions"].append(exc(scope="Sp.CarBooking.Api")), False),
    ("exception not accepted by the PO", lambda f: f["exceptions.json"]["exceptions"].append(exc(owner_acceptance="ENG")), False),
    ("exception for a non-blocking severity", lambda f: f["exceptions.json"]["exceptions"].append(exc(severity="MEDIUM")), False),
    ("Critical with an exception of another severity", lambda f: (f["scan/trivy-os.json"]["Results"][0].__setitem__("Vulnerabilities", [vuln("CRITICAL")]),
        f["exceptions.json"]["exceptions"].append(exc(severity="HIGH"))), False),
    ("no-fix exception while a fix is observed", lambda f: (f["scan/trivy-os.json"]["Results"][0].__setitem__("Vulnerabilities", [vuln("CRITICAL", fix="1.1")]),
        f["exceptions.json"]["exceptions"].append(exc())), False),
    ("Trivy results without an OS inventory", setp("scan/trivy-os.json", "Results", []), False),
    ("Trivy OS result without packages", lambda f: f["scan/trivy-os.json"]["Results"][0].__setitem__("Packages", []), False),
    ("SBOM OS packages differ from the inventory", lambda f: f["scan/sbom.cdx.json"]["components"].pop(2), False),
    ("SBOM OS package version differs", lambda f: f["scan/sbom.cdx.json"]["components"][3].__setitem__("version", "2.39-0ubuntu8.12"), False),
    ("SBOM with only the Camunda.Worker name", lambda f: f["scan/sbom.cdx.json"].__setitem__("components", [{"name": "Camunda.Worker"}]), False),
    ("SBOM NuGet closure version differs", lambda f: f["scan/sbom.cdx.json"]["components"][0].__setitem__("version", "0.12.0"), False),
    ("SBOM epoch-prefixed deb version accepted", lambda f: f["scan/sbom.cdx.json"]["components"][2].__setitem__("version", "1:1.0"), True),
    ("history allowlist entry other than the approved S1", lambda f: (f.__setitem__("scan/gitleaksignore.txt", "1:p:x:2\n"),
        f.__setitem__("scan/gitleaks-history-raw.json", [{"RuleID": "x", "Fingerprint": "1:p:x:2"}])), False),
    ("SAST expected list misses the test project", lambda f: f.__setitem__("dotnet/expected-files.txt",
        "src/Sp.Services/Sp.CarBooking/Sp.CarBooking.Api/Program.cs\n"), False),
    ("incomplete exception", lambda f: f["exceptions.json"]["exceptions"].append({"id": "CVE-2099-0001"}), False),
    ("Medium container finding reported only", lambda f: f["scan/trivy-os.json"]["Results"][0].__setitem__("Vulnerabilities", [vuln("MEDIUM")]), True),
    ("High in SCA", lambda f: f["dotnet/sca-0.json"]["projects"][0].__setitem__("frameworks", [{"framework": "net10.0",
        "topLevelPackages": [{"id": "Newtonsoft.Json", "resolvedVersion": "12.0.3", "vulnerabilities": [
            {"severity": "High", "advisoryurl": "https://github.com/advisories/GHSA-xxxx-xxxx-xxxx"}]}]}]), False),
    ("Moderate in SCA reported only", lambda f: f["dotnet/sca-1.json"]["projects"][0].__setitem__("frameworks", [{"framework": "net10.0",
        "transitivePackages": [{"id": "x", "resolvedVersion": "1", "vulnerabilities": [
            {"severity": "Moderate", "advisoryurl": "https://github.com/advisories/GHSA-yyyy-yyyy-yyyy"}]}]}]), True),
    ("full listing without frameworks", lambda f: f["dotnet/sca-all-1.json"]["projects"][0].pop("frameworks"), False),
    ("full listing problems", setp("dotnet/sca-all-0.json", "problems", [{"text": "x"}]), False),
    ("full listing project missing", setp("dotnet/sca-all-0.json", "projects", []), False),
    ("malformed vulnerability frameworks", setp("dotnet/sca-0.json", "projects", [{"path": "/w/" + POLICY["expected_projects"][0], "frameworks": {}}]), False),
    ("SCA problems", setp("dotnet/sca-0.json", "problems", [{"text": "x"}]), False),
    ("SCA project missing", setp("dotnet/sca-1.json", "projects", []), False),
    ("NuGet audit mode not verified", lambda f: f.__setitem__("dotnet/audit-props.txt", "NuGetAudit=true\n"), False),
    ("SARIF security-severity 7.0", lambda f: f["dotnet/codeql/csharp.sarif"]["runs"][0].__setitem__("results", [{"ruleId": "cs/y", "locations": []}])
        or f["dotnet/codeql/csharp.sarif"]["runs"][0]["tool"]["driver"]["rules"].append({"id": "cs/y", "properties": {"security-severity": "7.0"}}), False),
    ("SARIF security-severity 6.9 reported only", lambda f: f["dotnet/codeql/csharp.sarif"]["runs"][0].__setitem__("results", [{"ruleId": "cs/x", "locations": []}]), True),
    ("SARIF extractor error", lambda f: f["dotnet/codeql/csharp.sarif"]["runs"][0].__setitem__("invocations", [{"executionSuccessful": False}]), False),
    ("empty extraction", lambda f: f.__setitem__("dotnet/codeql-files.txt", ""), False),
    ("empty expected file list", lambda f: f.__setitem__("dotnet/expected-files.txt", ""), False),
    ("secret in HEAD", lambda f: f.__setitem__("scan/gitleaks-head.json", [{"RuleID": "aicicd01-nc-marker"}]), False),
    ("HEAD scan used an exception", setp("scan/gitleaks-head-meta.json", "ignore_file_used", True), False),
    ("history allowlist above one entry", lambda f: f.__setitem__("scan/gitleaksignore.txt", "a:b:c:1\nd:e:f:2\n"), False),
    ("allowlist entry not exercised (stale or undetected)", lambda f: f.__setitem__("scan/gitleaks-history-raw.json", []), False),
    ("history finding outside the allowlist", lambda f: f["scan/gitleaks-history-raw.json"].append({"RuleID": "x", "Fingerprint": "1:p:x:2"}), False),
    ("empty allowlist and no history findings", lambda f: (f.__setitem__("scan/gitleaksignore.txt", ""), f.__setitem__("scan/gitleaks-history-raw.json", [])), True),
    ("I1 mismatch", setp("build/i1.json", "dll_sha256", ["e" * 64, "f" * 64]), False),
    ("EQUIV FAIL", setp("equiv/out/verdict.json", "overall", "FAIL"), False),
    ("EQUIV INCOMPLETE", setp("equiv/out/verdict.json", "overall", "INCOMPLETE"), False),
    ("candidate validator FAIL", setp("equiv/out/technical.json", "overall", "FAIL"), False),
]

def all_domains_reported():
    """Several blocking domains at once: the gate fails and names every one of them (combined E-LIVE NC run)."""
    f = base()
    f["scan/gitleaks-head.json"] = [{"RuleID": "aicicd01-nc-marker"}]
    f["dotnet/sca-0.json"]["problems"] = [{"text": "x"}]
    f["equiv/out/verdict.json"]["overall"] = "FAIL"
    rc, out = run(f)
    ok = rc == 1 and all(k in out for k in ("SCA ", "gitleaks-head.json", "EQUIV comparator: FAIL"))
    print(("ok   " if ok else "FAIL ") + "all failing domains reported -> " + out.replace("\n", " | "))
    return ok


def container_without_equiv():
    """A missing EQUIV report must not hide a blocking container finding (NC-05 next to a failed EQUIV job)."""
    f = base()
    f["equiv/subject.json"] = None
    f["scan/trivy-os.json"]["Results"][0]["Vulnerabilities"] = [vuln("HIGH", fix="2")]
    rc, out = run(f)
    ok = rc == 1 and "equiv subject" in out and "container: 1 blocking" in out
    print(("ok   " if ok else "FAIL ") + "container reported without EQUIV -> " + out.replace("\n", " | "))
    return ok


if __name__ == "__main__":
    results = [case(n, m, p) for n, m, p in CASES] + [all_domains_reported(), container_without_equiv()]
    print(f"NC-01: {sum(results)}/{len(results)} cases as expected")
    sys.exit(0 if all(results) else 1)
