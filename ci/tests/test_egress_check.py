#!/usr/bin/env python3
"""P2-PR04a (E-OFF): egress verdict of the deployment smoke on synthetic driver output, incl. incomplete/contradictory cases."""
import contextlib, importlib.util, io, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("eg", os.path.join(HERE, "..", "egress_check.py"))
eg = importlib.util.module_from_spec(spec); spec.loader.exec_module(eg)
B = [f"EGRESS_BLOCKED https://t{i}.example/" for i in range(1, 5)]


def run(text):
    if text is None:
        p = os.path.join(tempfile.mkdtemp(), "missing.txt")
    else:
        p = tempfile.mktemp(); open(p, "w").write(text)
    with contextlib.redirect_stdout(io.StringIO()):
        return eg.main(["x", p])


CASES = [("4 blocked, done", "\n".join(B + ["EGRESS_DONE"]) + "\n", 0),
         ("3 blocked, done (incomplete)", "\n".join(B[:3] + ["EGRESS_DONE"]) + "\n", 1),
         ("4 blocked, no done (interrupted)", "\n".join(B) + "\n", 1),
         ("4 blocked and one open (contradictory)", "\n".join(B + ["EGRESS_OPEN https://t5.example/", "EGRESS_DONE"]) + "\n", 1),
         ("3 blocked and one open", "\n".join(B[:3] + ["EGRESS_OPEN https://t4.example/", "EGRESS_DONE"]) + "\n", 1),
         ("duplicate target counted twice", "\n".join(B[:3] + [B[0], "EGRESS_DONE"]) + "\n", 1),
         ("5 blocked", "\n".join(B + ["EGRESS_BLOCKED https://t5.example/", "EGRESS_DONE"]) + "\n", 1),
         ("done twice", "\n".join(B + ["EGRESS_DONE", "EGRESS_DONE"]) + "\n", 1),
         ("empty output", "", 1),
         ("missing file", None, 1)]

if __name__ == "__main__":
    ok = 0
    for n, t, want in CASES:
        got = run(t); good = got == want; ok += good
        print(("ok   " if good else "FAIL ") + f"{n} (rc {got})")
    print(f"egress check E-OFF: {ok}/{len(CASES)} cases as expected")
    sys.exit(0 if ok == len(CASES) else 1)
