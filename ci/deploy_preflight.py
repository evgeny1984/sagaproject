#!/usr/bin/env python3
"""AI-CICD-01 deploy preflight predicate (concept v0.2.1 §2.5; stdlib only; run with python3 -I).

usage: deploy_preflight.py FACTS_JSON
FACTS_JSON is collected by the preflight job from the GitHub API and the checkout; offline tests use synthetic facts.
Exit 0 only if every check holds; any missing fact fails.
"""
import json, re, sys

CI_WORKFLOW = ".github/workflows/carbooking-ci.yml"


def checks(f):
    sha = f["sha"]
    yield "dispatch ref is main", f["ref"] == "refs/heads/main"
    yield "sha is a full commit id", bool(re.match(r"^[0-9a-f]{40}$", sha))
    yield "sha is on main", f["sha_on_main"] is True
    yield "actor is the PO", f["actor"] == f["po_login"] and f["triggering_actor"] == f["po_login"]
    r = f["run"]
    yield "run is the CI workflow", r["path"] == CI_WORKFLOW
    yield "run event is push to main", r["event"] == "push" and r["head_branch"] == "main"
    yield "run built this sha", r["head_sha"] == sha
    yield "run concluded success", r["status"] == "completed" and r["conclusion"] == "success"
    yield "run is the first attempt (never re-run)", r["run_attempt"] == 1
    gates = [j for j in f["jobs"] if j["name"] == "gate"]
    yield "gate job succeeded", len(gates) == 1 and gates[0]["conclusion"] == "success"
    s = f["subjects"]
    yield "subjects name this sha and run", s["commit"] == sha and str(s["run_id"]) == str(r["id"])
    a = f["artifact_digests"]
    yield "I2 digest matches subjects", a["i2"] == s["i2"]["sha256"]
    yield "I3 archive digest matches subjects", a["i3_archive"] == s["i3"]["archive_sha256"]
    yield "attestation verified", f["attestation_verified"] is True
    run_uri = re.compile(r"^https://github\.com/[^/]+/[^/]+/actions/runs/" + re.escape(str(r["id"])) + r"/attempts/[0-9]+$")
    for k in ("i2", "i3"):
        certs = f["attestations"][k]
        yield f"{k} attestation bound to this sha and run", bool(certs) and all(
            c["sourceRepositoryDigest"] == sha and c["sourceRepositoryRef"] == "refs/heads/main"
            and bool(run_uri.match(c["runInvocationURI"])) for c in certs)
    imgs = f["compose_images"]
    yield "compose images by digest only", bool(imgs) and all(
        re.match(r"^[^@\s]+@sha256:[0-9a-f]{64}$", i) or i == "${I3_IMAGE_ID:?I3_IMAGE_ID is required}" for i in imgs)
    yield "scan time not in the future", f["scan_epoch"] <= f["now"]
    yield "scans fresh or re-run", (f["now"] - f["scan_epoch"]) <= 24 * 3600 or f["rescan_passed"] is True


def main(argv):
    try:
        facts = json.load(open(argv[1], encoding="utf-8"))
        results = list(checks(facts))
    except (IndexError, OSError, ValueError, KeyError, TypeError) as x:
        print(f"PREFLIGHT FAIL: missing or invalid fact ({type(x).__name__}: {x})"); return 1
    bad = [n for n, ok in results if not ok]
    for n, ok in results:
        print(("ok   " if ok else "FAIL ") + n)
    print("PREFLIGHT " + ("PASS" if not bad else "FAIL: " + "; ".join(bad)))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
