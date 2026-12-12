#!/usr/bin/env python3
"""P2-PR04a (E-OFF): no assertion in a workflow `run:` script may be masked by bash errexit semantics.

Under `set -e`, a failing command that is not the last element of an AND-list does not stop the script, so
`[ a ] && [ b ]` followed by further commands continues when `[ a ]` fails. Rule: an AND-list that contains a test
(`[`, `[[`, `!`, `grep -q`, `test`) before its last element must be the last command of the script, end in an assignment
or brace group (a guarded action such as `&& on_main=true`), or carry an explicit `|| { ...; exit 1; }`/`|| exit` guard (`|| true` marks a declared diagnostic).
Negative controls: the P2-PR04a egress line and an unguarded identity check must be flagged, and bash must really
continue past them (behaviour), while the guarded form must stop. Requires PyYAML only if present; falls back to a
minimal block-scalar reader.
"""
import os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
WORKFLOWS = [".github/workflows/deploy-isolated-test.yml", ".github/workflows/carbooking-ci.yml"]
TEST = re.compile(r"^(\[\[?|!|test\b|grep\s+-[a-zA-Z]*q)")


def run_blocks(text):
    """Yield (step line, script) for every `run: |` block scalar."""
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = re.match(r"^(\s*)(?:- )?run: \|\s*$", lines[i])
        if m:
            start, body, ind = i + 1, [], None
            i += 1
            while i < len(lines) and (not lines[i].strip() or ind is None or lines[i].startswith(" " * ind)):
                if lines[i].strip() and ind is None:
                    ind = len(lines[i]) - len(lines[i].lstrip())
                    if ind <= len(m.group(1)):
                        break
                body.append(lines[i][ind or 0:])
                i += 1
            yield start, "\n".join(body)
            continue
        i += 1


def masked(script):
    cmds = [l.strip() for l in script.splitlines() if l.strip() and not l.strip().startswith("#")]
    out = []
    for k, c in enumerate(cmds):
        if k == len(cmds) - 1 or "&&" not in c or c.endswith(("\\", "&&", "|")):
            continue
        # explicit guards: `|| { ...; exit N; }`, `|| exit`, `|| true` (declared diagnostic, not an assertion)
        c = re.sub(r"\|\|\s*\{[^{}]*\bexit\b[^{}]*\}", "|| GUARD", c)
        c = re.sub(r"\{[^{}]*\}", "{BRACE}", c)
        for stmt in c.split(";"):
            parts = [p.strip() for p in re.split(r"&&", stmt)]
            if len(parts) < 2 or re.search(r"\|\|\s*(GUARD|exit\b|true\b)", stmt):
                continue
            last = parts[-1]
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", last) or last.startswith("{"):
                continue
            if any(TEST.match(p) for p in parts[:-1]):
                out.append(stmt.strip())
    return out


def bash_continues(script):
    r = subprocess.run(["bash", "-e", "-c", script + "\necho CONTINUED"], capture_output=True, text=True)
    return "CONTINUED" in r.stdout


if __name__ == "__main__":
    ok, bad = 0, 0
    for wf in WORKFLOWS:
        for line, script in run_blocks(open(os.path.join(ROOT, wf), encoding="utf-8").read()):
            for s in masked(script):
                bad += 1; print(f"FAIL {wf}:{line}: masked assertion: {s[:120]}")
    print(("ok   " if not bad else "FAIL ") + f"workflow scripts: {bad} masked assertion(s)"); ok += not bad
    old_egress = "[ \"$(printf 'EGRESS_BLOCKED a\\n' | grep -c '^EGRESS_BLOCKED ')\" = 4 ] && true && ! false\necho next"
    old_id = "[[ x =~ ^[0-9a-f]{40}$ ]] && [[ 1 =~ ^[0-9]+$ ]]\necho next"
    guarded = "[[ x =~ ^[0-9a-f]{40}$ ]] && [[ 1 =~ ^[0-9]+$ ]] || { echo malformed; exit 1; }\necho next"
    checks = [("NC old egress line flagged", bool(masked(old_egress))),
              ("NC old egress line continues under bash -e (3 of 4 blocked)", bash_continues(old_egress)),
              ("NC unguarded identity check flagged", bool(masked(old_id))),
              ("NC unguarded identity check continues under bash -e", bash_continues(old_id)),
              ("guarded form not flagged", not masked(guarded)),
              ("guarded form stops under bash -e", not bash_continues(guarded)),
              ("conditional assignment not flagged", not masked("on_main=false; git x && on_main=true\necho")),
              ("brace action not flagged", not masked("[ a = a ] && { up=true; break; }\necho"))]
    for n, good in checks:
        ok += good; print(("ok   " if good else "FAIL ") + n)
    total = 1 + len(checks)
    print(f"workflow fail-closed E-OFF: {ok}/{total} as expected")
    sys.exit(0 if ok == total else 1)
