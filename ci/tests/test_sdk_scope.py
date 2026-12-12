#!/usr/bin/env python3
"""P2-PR01 (E-OFF): the pinned SDK (global.json) applies only to CarBooking and its tests.

SDK selection searches global.json upward from the working directory. Every other project of the repository is built
in its own directory, on the host or in a Dockerfile whose build context is the repository root (WORKDIR
/src/<repo path>), so no global.json may lie on the upward path of any other project directory. Inside the repository
the only global.json is the CarBooking one. Negative controls: the same check on the tracked file list plus a
root-level global.json, and plus one in a shared parent directory, must fail. Usage: test_sdk_scope.py [REPO_ROOT]
"""
import os, subprocess, sys

PIN = "src/Sp.Services/Sp.CarBooking/global.json"
SCOPED = ("src/Sp.Services/Sp.CarBooking/", "test/Sp.CarBooking.Api.Tests/")


def ancestors(d):
    out = [d]
    while d:
        d = os.path.dirname(d); out.append(d)
    return out


def scope_ok(files, verbose=False):
    pins = sorted(f for f in files if os.path.basename(f) == "global.json")
    ok = pins == [PIN]
    if verbose:
        print(("ok   " if ok else "FAIL ") + f"global.json files {pins}")
    pin_dirs = {os.path.dirname(p) for p in pins}
    others = sorted({os.path.dirname(f) for f in files if f.endswith((".csproj", ".dcproj")) and not f.startswith(SCOPED)})
    for d in others:
        hit = [u for u in ancestors(d) if u in pin_dirs]
        ok &= not hit
        if verbose:
            print(("ok   " if not hit else "FAIL ") + f"{d or '.'}: no global.json on the upward path" + (f" (found in {hit})" if hit else ""))
    return ok and bool(others), len(others)


root = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", ".."))
files = subprocess.run(["git", "-C", root, "ls-files"], capture_output=True, text=True, check=True).stdout.splitlines()
real, n = scope_ok(files, verbose=True)
nc_root, _ = scope_ok(files + ["global.json"])
nc_parent, _ = scope_ok(files + ["src/Sp.Services/global.json"])
print(("ok   " if not nc_root else "FAIL ") + "NC: a root global.json is detected")
print(("ok   " if not nc_parent else "FAIL ") + "NC: a global.json in src/Sp.Services is detected")
good = real and not nc_root and not nc_parent
print(f"SDK scope: {'PASS' if good else 'FAIL'} ({n} other projects)")
sys.exit(0 if good else 1)
