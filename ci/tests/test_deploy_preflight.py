#!/usr/bin/env python3
"""AC-18 (E-OFF): deploy preflight predicate on synthetic run metadata, including NC-D1/NC-D2 equivalents."""
import copy, importlib.util, io, contextlib, json, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("pf", os.path.join(HERE, "..", "deploy_preflight.py"))
pf = importlib.util.module_from_spec(spec); spec.loader.exec_module(pf)
S = "a" * 40
GOOD = {"ref": "refs/heads/main", "sha": S, "sha_on_main": True, "actor": "po", "triggering_actor": "po", "po_login": "po",
        "run": {"id": 7, "path": ".github/workflows/carbooking-ci.yml", "event": "push", "head_branch": "main", "head_sha": S,
                "status": "completed", "conclusion": "success", "run_attempt": 1},
        "jobs": [{"name": "gate", "conclusion": "success"}],
        "subjects": {"commit": S, "run_id": "7", "i2": {"sha256": "b" * 64}, "i3": {"archive_sha256": "c" * 64}},
        "artifact_digests": {"i2": "b" * 64, "i3_archive": "c" * 64}, "attestation_verified": True,
        "attestations": {k: [{"runInvocationURI": "https://github.com/o/r/actions/runs/7/attempts/1", "sourceRepositoryDigest": S,
                              "sourceRepositoryRef": "refs/heads/main", "buildSignerURI": "x"}] for k in ("i2", "i3")},
        "compose_images": ["docker.io/cibseven/cibseven@sha256:" + "d" * 64, "${I3_IMAGE_ID:?I3_IMAGE_ID is required}"],
        "scan_epoch": 1000, "now": 2000, "rescan_passed": False}


def run(f):
    p = tempfile.mktemp()
    json.dump(f, open(p, "w"))
    with contextlib.redirect_stdout(io.StringIO()):
        return pf.main(["x", p])


def mut(path, value):
    f = copy.deepcopy(GOOD); o = f
    for k in path[:-1]:
        o = o[k]
    if value is KeyError:
        del o[path[-1]]
    else:
        o[path[-1]] = value
    return f


CASES = [("valid preflight", GOOD, 0),
         ("NC-D1 sha without green gate", mut(["jobs"], [{"name": "gate", "conclusion": "failure"}]), 1),
         ("NC-D1 run not successful", mut(["run", "conclusion"], "failure"), 1),
         ("NC-D2 artifact from another run", mut(["artifact_digests", "i3_archive"], "e" * 64), 1),
         ("subjects from another run", mut(["subjects", "run_id"], "8"), 1),
         ("dispatch from a branch", mut(["ref"], "refs/heads/x"), 1),
         ("sha not on main", mut(["sha_on_main"], False), 1),
         ("pull_request run", mut(["run", "event"], "pull_request"), 1),
         ("other workflow", mut(["run", "path"], ".github/workflows/other.yml"), 1),
         ("actor not the PO", mut(["actor"], "someone"), 1),
         ("attestation not verified", mut(["attestation_verified"], False), 1),
         ("compose image by tag", mut(["compose_images"], ["docker.io/cibseven/cibseven:latest"]), 1),
         ("stale scans without re-run", mut(["now"], 1000 + 25 * 3600), 1),
         ("stale scans re-run", mut(["rescan_passed"], True) if False else dict(mut(["now"], 1000 + 25 * 3600), rescan_passed=True), 0),
         ("attestation from another run", mut(["attestations", "i3", 0, "runInvocationURI"],
                                               "https://github.com/o/r/actions/runs/8/attempts/1"), 1),
         ("attestation run id prefix only", mut(["attestations", "i2", 0, "runInvocationURI"],
                                                 "https://github.com/o/r/actions/runs/77/attempts/1"), 1),
         ("attestation for another source digest", mut(["attestations", "i2", 0, "sourceRepositoryDigest"], "f" * 40), 1),
         ("attestation from another ref", mut(["attestations", "i3", 0, "sourceRepositoryRef"], "refs/heads/x"), 1),
         ("no attestation certificate", mut(["attestations", "i3"], []), 1),
         ("attestation without run binding", mut(["attestations", "i2", 0, "runInvocationURI"], KeyError), 1),
         ("scan time in the future", mut(["scan_epoch"], 3000), 1),
         ("source run re-run (attempt 2)", mut(["run", "run_attempt"], 2), 1),
         ("source run attempt missing", mut(["run", "run_attempt"], KeyError), 1),
         ("missing fact", mut(["attestation_verified"], KeyError), 1)]

if __name__ == "__main__":
    ok = 0
    for n, f, want in CASES:
        got = run(f); good = got == want; ok += good
        print(("ok   " if good else "FAIL ") + f"{n} (rc {got})")
    print(f"deploy preflight E-OFF: {ok}/{len(CASES)} cases as expected")
    sys.exit(0 if ok == len(CASES) else 1)
