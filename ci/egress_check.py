#!/usr/bin/env python3
"""AI-CICD-01 egress negative check verdict (P2-PR04a; stdlib only; run with python3 -I).

usage: egress_check.py EGRESS_TXT
EGRESS_TXT is the output of the driver's `egress` command. PASS only if the driver finished (EGRESS_DONE), every one of
the 4 targets was blocked exactly once and no target was reachable (EGRESS_OPEN). Anything else, including a missing or
unreadable file, fails closed. Exit 0 PASS, 1 FAIL.
"""
import re, sys

TARGETS = 4


def verdict(text):
    lines = text.splitlines()
    blocked = [l.split()[1] for l in lines if re.match(r"EGRESS_BLOCKED \S+", l)]
    if any(l.startswith("EGRESS_OPEN") for l in lines):
        return "a target was reachable"
    if lines.count("EGRESS_DONE") != 1:
        return "egress check did not finish exactly once"
    if len(blocked) != TARGETS or len(set(blocked)) != TARGETS:
        return f"expected {TARGETS} distinct blocked targets, got {len(blocked)} ({len(set(blocked))} distinct)"
    return None


def main(argv):
    try:
        text = open(argv[1], encoding="utf-8", errors="strict").read()
    except (IndexError, OSError, UnicodeDecodeError) as x:
        print(f"EGRESS FAIL: unreadable evidence ({type(x).__name__})"); return 1
    why = verdict(text)
    print("EGRESS PASS" if why is None else f"EGRESS FAIL: {why}")
    return 0 if why is None else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
