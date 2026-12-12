#!/usr/bin/env bash
# AI-CICD-01 P2 harness offline controls (E-OFF, every run): NC-H1..NC-H6 and the F-10 logging control.
# Usage: test/equiv/tests/run_offline_tests.sh   (exit 0 only if every control gives the expected result)
set -u -o pipefail
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
SRC="$(cd "$(dirname "$0")/../../.." && pwd)"
H="$SRC/test/equiv"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0; fail=0
expect() { # <name> <expected rc class: ok|fail> <cmd...>
  n="$1"; e="$2"; shift 2
  "$@" >"$T/out.txt" 2>&1; rc=$?
  if { [ "$e" = ok ] && [ $rc = 0 ]; } || { [ "$e" = fail ] && [ $rc != 0 ] && [ $rc != 3 ]; }; then pass=$((pass+1)); echo "ok   $n (rc $rc)"
  else fail=$((fail+1)); echo "FAIL $n (rc $rc)"; sed 's/^/     /' "$T/out.txt" | tail -5; fi
}
remanifest() { ( cd "$1" && find . -type f ! -name MANIFEST-P2.sha256 | sed 's|^\./||' | sort | while read -r f; do sha256sum "$f"; done >MANIFEST-P2.sha256 ); }
fresh() { rm -rf "$T/h"; cp -r "$H" "$T/h"; remanifest "$T/h"; sha256sum "$T/h/MANIFEST-P2.sha256" | awk '{print $1}'; }

M=$(fresh)
expect "harness copy verifies" ok env EQUIV_MANIFEST_SHA256="$M" "$T/h/verify-harness.sh"
# NC-H1: one modified oracle byte (manifest regenerated, so only the P1 identity check can catch it)
M=$(fresh); sed -i '0,/"kind"/s//"kinD"/' "$T/h/oracle.json"; remanifest "$T/h"; M=$(sha256sum "$T/h/MANIFEST-P2.sha256" | awk '{print $1}')
expect "NC-H1 modified oracle byte" fail env EQUIV_MANIFEST_SHA256="$M" "$T/h/verify-harness.sh"
# NC-H2: swapped frozen observations (valid JSON) -> comparator exit 2 before any evaluation
M=$(fresh); echo '{"Q01": {}}' >"$T/frozen.json"; mkdir -p "$T/ev" "$T/out"
expect "NC-H2 swapped frozen observations (exit 2)" fail python3 -I "$T/h/compare.py" --manifest "$M" "$T/h/oracle.json" "$T/ev" "$T/out" \
  --frozen "$T/frozen.json" --frozen-sha256 8be4f69933c182a6bae940eea7b57c4c3ce2aace3dcfa0af57cd3f9bbf900991
grep -q '"overall": "INCOMPLETE"' "$T/out/verdict.json" && grep -q 'frozen reference observations differ' "$T/out/verdict.json" \
  && { pass=$((pass+1)); echo "ok   NC-H2 verdict INCOMPLETE with the frozen-hash reason"; } || { fail=$((fail+1)); echo "FAIL NC-H2 verdict"; }
# NC-H3: modified body of a moved function (manifest regenerated)
M=$(fresh); sed -i 's/^        raise Incomplete(msg)$/        raise Incomplete("x" + msg)/' "$T/h/compare.py"; remanifest "$T/h"
M=$(sha256sum "$T/h/MANIFEST-P2.sha256" | awk '{print $1}')
expect "NC-H3 modified moved function" fail env EQUIV_MANIFEST_SHA256="$M" "$T/h/verify-harness.sh"
# NC-H4: manifest that does not match the gate constant
M=$(fresh)
expect "NC-H4 manifest differs from the gate constant" fail env EQUIV_MANIFEST_SHA256=0000000000000000000000000000000000000000000000000000000000000000 "$T/h/verify-harness.sh"
# unlisted file in the harness directory
M=$(fresh); echo x >"$T/h/extra.txt"
expect "unlisted harness file" fail env EQUIV_MANIFEST_SHA256="$M" "$T/h/verify-harness.sh"

# NC-H5: bounded Q09b drain (synthetic evidence)
mkev() { # <dir> <q09b start offset s> <locked count>
  d="$1"; mkdir -p "$d"; t0=1765540000
  python3 -I "$H/validate_candidate.py" drain-bound "$SRC" "$H/pins-p2.env" >"$d/drain-bound.txt"
  { echo "t_stop_epoch=$t0"; echo "drain_s=25"; echo "t_check_epoch=$((t0 + 25))"; echo "### locked-external-tasks"; echo "HTTP 200"; echo "{\"count\":$3}"; echo "### end"; } >"$d/q09b-drain.txt"
  echo "STARTED Q09b abc $(date -u -d @$((t0 + $2)) +%Y-%m-%dT%H:%M:%SZ)" >"$d/q09b.txt"
  { echo "2026-12-12T11:29:10.1Z info: System.Net.Http.HttpClient.IExternalTaskClient.ClientHandler[101]"
    echo "2026-12-12T11:29:10.2Z       Received HTTP response headers after 10012.5ms - 200"
    echo "2026-12-12T11:29:11.1Z info: System.Net.Http.HttpClient.IExternalTaskClient.ClientHandler[101]"
    echo "2026-12-12T11:29:11.2Z       Received HTTP response headers after 130.0ms - 204"; } >"$d/log-x-w1.log"
}
mkev "$T/d1" 26 0; expect "NC-H5 drain respected" ok python3 -I "$H/validate_candidate.py" drain-check "$T/d1" "$SRC" "$H/pins-p2.env"
mkev "$T/d2" 10 0; expect "NC-H5 Q09b started before the drain bound" fail python3 -I "$H/validate_candidate.py" drain-check "$T/d2" "$SRC" "$H/pins-p2.env"
mkev "$T/d3" 26 1; expect "NC-H5 lock left before Q09b" fail python3 -I "$H/validate_candidate.py" drain-check "$T/d3" "$SRC" "$H/pins-p2.env"
mkev "$T/d4" 26 0; sed -i 's/10012.5ms/12500.0ms/' "$T/d4/log-x-w1.log"
expect "NC-H5 observed long poll above A + 1 s" fail python3 -I "$H/validate_candidate.py" drain-check "$T/d4" "$SRC" "$H/pins-p2.env"
mkdir -p "$T/src2"; cp -r "$SRC/src" "$T/src2/"; sed -i 's/LockDuration = 10_000/LockDuration = 60_000/' "$T/src2/src/Sp.Services/Sp.CarBooking/Sp.CarBooking.Api/TaskHandlers/BookCarHandler.cs"
expect "NC-H5 drain bound above 60 s" fail python3 -I "$H/validate_candidate.py" drain-bound "$T/src2" "$H/pins-p2.env"

# F-10: duplicate library "Started/Finished processing" lines do not change the handler count
cat >"$T/f10.py" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("c", sys.argv[1]); c = importlib.util.module_from_spec(spec); spec.loader.exec_module(c)
log = "\n".join([
  "2026-12-12T11:00:00.0Z info: Sp.CarBooking.Api.Program[0]", "2026-12-12T11:00:00.1Z       Started processing of task t1",
  "2026-12-12T11:00:00.0Z info: Camunda.Worker.Routing.ExternalTaskRouter[0]", "2026-12-12T11:00:00.2Z       Started processing of task t1",
  "2026-12-12T11:00:01.0Z info: Camunda.Worker.Routing.ExternalTaskRouter[0]", "2026-12-12T11:00:01.1Z       Finished processing of task t1",
  "2026-12-12T11:00:01.0Z info: Sp.CarBooking.Api.Program[0]", "2026-12-12T11:00:01.2Z       Finished processing of task t1"])
pairs, open_ = c.handler_log(log)
sys.exit(0 if len(pairs["t1"]) == 1 and not open_ else 1)
PY
expect "F-10 library duplicate log lines not counted" ok python3 -I -B "$T/f10.py" "$H/compare.py"

# NC-H6: Q09b Development-worker negative connectivity (refusals, self-404 only with 404 responses, nothing else)
cat >"$T/h6.py" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("c", sys.argv[1]); c = importlib.util.module_from_spec(spec); spec.loader.exec_module(c)
U = "http://localhost:8080/engine-rest/external-task/fetchAndLock"
def log(reason, status=None):
    l = ["2026-12-12T13:28:20.0Z       Sending HTTP request POST " + U]
    if status: l.append("2026-12-12T13:28:20.1Z       Received HTTP response headers after 1.2ms - " + status)
    l.append("2026-12-12T13:28:20.2Z       Failed locking of external tasks. Reason: " + reason)
    return "\n".join(l * 2)
case = sys.argv[2]
S = "2026-12-12T13:28:21.0Z       "
w2 = {"refused": log("Connection refused (localhost:8080)"),
      "self404": log(c.WORKER_SELF_404, "404"),
      "self404_with_200": log(c.WORKER_SELF_404, "404") + "\n" + S + "Received HTTP response headers after 2.0ms - 200",
      "other": log("Name or service not known (camunda:8080)"),
      # P2-PR03 consistency controls
      "self404_failures_gt_responses": log(c.WORKER_SELF_404, "404").rsplit("\n", 3)[0] + "\n" + S + "Failed locking of external tasks. Reason: "
          + c.WORKER_SELF_404 + "\n" + S + "Failed locking of external tasks. Reason: " + c.WORKER_SELF_404,
      "self404_unparsed_marker": log(c.WORKER_SELF_404, "404") + "\n" + S + "Received HTTP response headers after ??ms - 404",
      "self404_outstanding_fetch": log(c.WORKER_SELF_404, "404") + "\n" + S + "Sending HTTP request POST " + U}[case]
try:
    _, refused, self404, reached = c.dev_connectivity(w2)
except c.Incomplete as x:
    print("INCOMPLETE:", x); sys.exit(1)
# accepted: must be negative connectivity with both failures counted; anything else is a harness defect (exit 3, never 1)
sys.exit(0 if not reached and refused + self404 == 2 else 3)
PY
expect "NC-H6 refusals accepted" ok python3 -I -B "$T/h6.py" "$H/compare.py" refused
expect "NC-H6 self-404 with only 404 responses accepted" ok python3 -I -B "$T/h6.py" "$H/compare.py" self404
expect "NC-H6 self-404 with a 200 response rejected" fail python3 -I -B "$T/h6.py" "$H/compare.py" self404_with_200
expect "NC-H6 other failure reason rejected" fail python3 -I -B "$T/h6.py" "$H/compare.py" other
expect "NC-H6 more self-404 failures than 404 responses rejected" fail python3 -I -B "$T/h6.py" "$H/compare.py" self404_failures_gt_responses
expect "NC-H6 unparsed response marker rejected" fail python3 -I -B "$T/h6.py" "$H/compare.py" self404_unparsed_marker
expect "NC-H6 one fetch outstanding at shutdown accepted" ok python3 -I -B "$T/h6.py" "$H/compare.py" self404_outstanding_fetch

echo "harness offline controls: $pass passed, $fail failed"
[ $fail = 0 ]
