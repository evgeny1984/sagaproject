#!/usr/bin/env bash
# AI-CICD-01 qualification driver (byte-identical in P1 and P2).
# Runs inside a container on the isolated test network. Needs bash and curl only.
# It writes raw observations to stdout and never judges a result: evaluate.py does that offline.
# Exit codes: 0 = observation recorded; 2 = readiness or timeout; 3 = transport or usage error.
set -u -o pipefail

ENGINE="${ENGINE:-http://camunda:8080/engine-rest}"
WORKER="${WORKER:-http://worker:80}"
FIXTURE="${FIXTURE:-/fixture/car-booking-fixture.bpmn}"
KEY="aicicd01_car_booking_fixture"
CURL=(curl -sS --max-time 15 --connect-timeout 5)

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# GET/POST with status line: "HTTP <code>" then the body; on transport failure "TRANSPORT_ERROR <curl-exit> <url>".
req() {
  local out rc
  out=$("${CURL[@]}" -w $'\n%{http_code}' "$@" 2>/dev/null); rc=$?
  if (( rc != 0 )); then echo "TRANSPORT_ERROR $rc ${*: -1}"; return 3; fi
  echo "HTTP ${out##*$'\n'}"; printf '%s\n' "${out%$'\n'*}"
}
get() { req "$1"; }
post_json() { req -H 'Content-Type: application/json' --data-binary "$2" "$1"; }

count_of() { [[ "$1" =~ \"count\":[[:space:]]*([0-9]+) ]] && echo "${BASH_REMATCH[1]}" || echo -1; }

# Fixed variable payloads, selected by name so the input set cannot drift.
vars_for() {
  case "$1" in
    synth)   echo '{"CARTYPE":{"value":"SYNTH-COMPACT","type":"String"}}' ;;
    none)    echo '{}' ;;
    int42)   echo '{"CARTYPE":{"value":42,"type":"Integer"}}' ;;
    null)    echo '{"CARTYPE":{"value":null,"type":"Null"}}' ;;
    empty)   echo '{"CARTYPE":{"value":"","type":"String"}}' ;;
    unicode) echo '{"CARTYPE":{"value":"Ünïcødé-車-✓","type":"String"}}' ;;
    long10k) printf '{"CARTYPE":{"value":"%s","type":"String"}}\n' "$(printf 'A%.0s' $(seq 1 10000))" ;;
    *) return 3 ;;
  esac
}

# start one instance; prints the raw response and "STARTED <bk> <id>" or "START_REJECTED <bk> <code>".
start_one() {
  local bk="$1" v out code
  v=$(vars_for "$2") || { echo "UNKNOWN_VARS $2"; return 3; }
  out=$(post_json "$ENGINE/process-definition/key/$KEY/start" "{\"businessKey\":\"$bk\",\"variables\":$v}") \
    || { printf '%s\n' "$out"; return 3; }
  printf '%s\n' "$out"
  code="${out%%$'\n'*}"; code="${code#HTTP }"
  if [[ "$code" == 200 && "$out" =~ \"id\":[[:space:]]*\"([^\"]+)\" ]]; then echo "STARTED $bk ${BASH_REMATCH[1]} $(now)"
  else echo "START_REJECTED $bk $code $(now)"; fi
}

cmd="${1:-}"; shift || true
case "$cmd" in
  ready)      # ready <timeoutSec>
    t="${1:-120}"; s=$SECONDS
    while (( SECONDS - s < t )); do
      if "${CURL[@]}" -o /dev/null -f "$ENGINE/engine" 2>/dev/null; then echo "READY $((SECONDS - s))s $(now)"; exit 0; fi
      sleep 2
    done
    echo "NOT_READY ${t}s $(now)"; exit 2 ;;

  deploy)
    out=$(req -F "deployment-name=aicicd01-p1-fixture" -F "enable-duplicate-filtering=false" -F "deploy-changed-only=false" \
        -F "data=@${FIXTURE};filename=car-booking-fixture.bpmn" "$ENGINE/deployment/create")
    printf '%s\n' "$out"
    [[ "${out%%$'\n'*}" == "HTTP 200" ]] || exit 3 ;;

  http)       # http <path> against the worker (D1, D2)
    get "$WORKER${1:-/health}" ;;

  http8080)   # D10 observation on port 8080
    get "${WORKER%:*}:8080${1:-/health}" ;;

  start)      # start <businessKey> <varsName>
    start_one "$1" "$2" ;;

  batch)      # batch <prefix> <n> <varsName>: n instances, keys <prefix>01..<prefix>n, one invocation
    p="$1"; n="$2"; v="$3"; rc=0
    for i in $(seq -w 1 "$n"); do start_one "${p}${i}" "$v" || rc=3; done
    echo "BATCH_DONE $p $n $(now)"; exit $rc ;;

  wait)       # wait <businessKey> <timeoutSec>
    bk="$1"; t="$2"; s=$SECONDS
    while (( SECONDS - s < t )); do
      c=$(count_of "$("${CURL[@]}" "$ENGINE/history/process-instance/count?processInstanceBusinessKey=$bk&finished=true" 2>/dev/null)")
      if [[ "$c" == 1 ]]; then echo "FINISHED $bk $((SECONDS - s))s $(now)"; exit 0; fi
      sleep 1
    done
    echo "NOT_FINISHED $bk ${t}s $(now)"; exit 2 ;;

  waitlike)   # waitlike <businessKeyPrefix> <n> <timeoutSec>
    p="$1"; n="$2"; t="$3"; s=$SECONDS; c=-1
    while (( SECONDS - s < t )); do
      c=$(count_of "$("${CURL[@]}" "$ENGINE/history/process-instance/count?processInstanceBusinessKeyLike=${p}%25&finished=true" 2>/dev/null)")
      if (( c == n )); then echo "FINISHED_ALL $p $c/$n $((SECONDS - s))s $(now)"; exit 0; fi
      sleep 1
    done
    echo "NOT_FINISHED_ALL $p $c/$n ${t}s $(now)"; exit 2 ;;

  hold)       # hold <processInstanceId> <seconds>: Q09b, observe that nothing happens
    id="$1"; sleep "$2"
    echo "### process-instance"; get "$ENGINE/history/process-instance?processInstanceId=$id"
    echo "### external-task"; get "$ENGINE/external-task?processInstanceId=$id"
    echo "### external-task-log"; get "$ENGINE/history/external-task-log?processInstanceId=$id" ;;

  dump)       # every history record of this dedicated engine, raw
    q="maxResults=10000"
    echo "### process-instance";   get "$ENGINE/history/process-instance?$q"
    echo "### activity-instance";  get "$ENGINE/history/activity-instance?$q&sortBy=occurrence&sortOrder=asc"
    echo "### variable-instance";  get "$ENGINE/history/variable-instance?$q&deserializeValues=false"
    echo "### external-task-log";  get "$ENGINE/history/external-task-log?$q&sortBy=timestamp&sortOrder=asc"
    echo "### incident";           get "$ENGINE/history/incident?$q"
    echo "### locked-external-tasks"; get "$ENGINE/external-task/count?locked=true"
    echo "### end" ;;

  egress)     # negative check: every target must fail; the orchestrator requires 4 x EGRESS_BLOCKED
    for u in https://mcr.microsoft.com/ https://registry-1.docker.io/ https://api.nuget.org/ https://github.com/; do
      if curl -sS -o /dev/null --max-time 5 --connect-timeout 5 "$u" 2>/dev/null; then echo "EGRESS_OPEN $u"; else echo "EGRESS_BLOCKED $u"; fi
    done
    echo "EGRESS_DONE" ;;

  *) echo "usage: driver.sh ready|deploy|http|http8080|start|batch|wait|waitlike|hold|dump|egress"; exit 3 ;;
esac
