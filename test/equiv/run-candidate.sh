#!/usr/bin/env bash
# AI-CICD-01 P2 EQUIV orchestrator for the candidate arm (GitHub-hosted ubuntu, amd64).
# Ported from the P1 phase-b orchestrator (H1 v3.8 run-p1.sh) with the readiness delta 1 changes:
#   - candidate image I3 loaded from the build artifact (no build here), worker on port 8080 without a runtime URL override;
#   - bounded Q09b request drain D = A + L + 5 s before Q09b (P2-R03);
#   - evidence bound to the reviewed P2 harness manifest (P2-R02).
# The driver, fixture and oracle are the byte-identical P1 files. The reference arm is never re-run.
#
# Usage: H1_SUMS_SHA256=<MANIFEST-P2 hash> test/equiv/run-candidate.sh phase-a <I3 archive> <subjects.json> <src dir>
#        H1_SUMS_SHA256=<MANIFEST-P2 hash> test/equiv/run-candidate.sh phase-b
#        H1_SUMS_SHA256=<MANIFEST-P2 hash> test/equiv/run-candidate.sh scan | manifest
# Work directory: the current directory. A stop condition exits non-zero; the verdict is then INCOMPLETE.
set -u -o pipefail
export LC_ALL=C

WS="$(pwd)"
H1="$(cd "$(dirname "$0")" && pwd)"
EV="$WS/evidence"
ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
mark() { echo "MARK $1 $(date -u +%s) $(ts)"; }
LOGF="$EV/run.log"
log() { mkdir -p "$(dirname "$LOGF")"; l="$(ts) $*"; echo "$l" >>"$LOGF"; echo "$l" >&2; }
stop() { log "STOP: $* (verdict INCOMPLETE)"; exit 1; }

verify_h1() {
  [ -n "${H1_SUMS_SHA256:-}" ] || { echo "H1_SUMS_SHA256 not set" >&2; exit 1; }
  got=$(sha256sum "$H1/MANIFEST-P2.sha256" | awk '{print $1}') || { echo "cannot hash MANIFEST-P2.sha256" >&2; exit 1; }
  [ "$got" = "$H1_SUMS_SHA256" ] || { echo "MANIFEST-P2.sha256 hash $got differs from the approved hash" >&2; exit 1; }
  ( cd "$H1" && sha256sum -c --quiet --strict MANIFEST-P2.sha256 ) >&2 || { echo "a harness file differs from MANIFEST-P2.sha256" >&2; exit 1; }
}
verify_h1
. "$H1/pins-p2.env"
ENGINE_PIN="$ENGINE_REPO@$ENGINE_AMD64"
GITLEAKS_PIN="$GITLEAKS_REPO@$GITLEAKS_AMD64"
PLATFORM=linux/amd64
LABEL_KEY="aicicd01.run"
listing() { ( cd "$1" && find . -type f | sed 's|^\./||' | sort | while IFS= read -r f; do sha256sum "$f"; done ); }

d11_record() {
  cfg=$(docker inspect --format '{{json .Config}}' "$1") || return 1
  [ -n "$cfg" ] || return 1
  user=$(printf '%s' "$cfg" | jq -er 'if type == "object" then (.User // "") else error("config is not an object") end') || return 1
  top=$(docker top "$1" -eo pid,user,uid,comm) || return 1
  [ -n "$top" ] || return 1
  { echo "config.user=\"$user\""; echo "$top"; } >"$2"
}

check_isolation() { # <isolation.txt> <run>
  jq -e -R -s --arg n "$2-net" --arg r "$2-" '
    split("\n") | map(select(length > 0) | split("|")) as $rows
    | ($rows | all(length == 5 and .[1] == $n and ((.[2] | fromjson | (type == "object" and keys == [$n])))
                   and (.[3] == "{}" or .[3] == "null" or .[3] == "map[]") and .[4] == "false"))
      and ([$rows[] | .[0] | ltrimstr("/") | select(startswith($r))] | unique)
          == (["engine", "engine2", "w1", "w2", "w3", "w4"] | map($r + .) | sort)' "$1" >/dev/null 2>&1
}

case "${1:-}" in
phase-a)
  ARCHIVE="${2:?I3 archive}"; SUBJ="${3:?subjects.json}"; SRC="${4:?source dir}"
  mkdir -p "$EV"; rm -f "$EV/phase-a.ok"
  log "phase A: harness manifest $H1_SUMS_SHA256"
  c=$(docker ps -aq --filter label=$LABEL_KEY) || stop "docker ps failed"
  [ -z "$c" ] || stop "leftover aicicd01 containers"
  { echo "## host"; uname -srm; echo "## docker"; docker version --format 'client {{.Client.Version}} server {{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}'
    echo "## jq"; jq --version; echo "## python"; python3 --version; } >"$EV/preflight.txt" 2>&1 || stop "preflight command failed"
  [ "$(uname -m)" = x86_64 ] && echo x86_64 >"$EV/amd64-check.txt" || stop "amd64 execution unavailable"
  # I3: archive digest and image config digest must equal subjects.json before use (B5.7)
  cp "$SUBJ" "$EV/subjects.json"
  want_arch=$(jq -er '.i3.archive_sha256' "$SUBJ") && want_id=$(jq -er '.i3.config_digest' "$SUBJ") || stop "subjects.json malformed"
  [ "$(sha256sum "$ARCHIVE" | awk '{print $1}')" = "$want_arch" ] || stop "I3 archive digest differs from subjects.json"
  docker load -i "$ARCHIVE" >"$EV/load.txt" 2>&1 || stop "docker load failed"
  CAND_ID=$(sed -n 's/^Loaded image ID: //p' "$EV/load.txt"); [ -n "$CAND_ID" ] || CAND_ID=$(sed -n 's/^Loaded image: //p' "$EV/load.txt" | head -1 | xargs -r docker image inspect --format '{{.Id}}')
  [ "$CAND_ID" = "$want_id" ] || stop "loaded image id $CAND_ID differs from subjects.json"
  for img in "$ENGINE_PIN" "$GITLEAKS_PIN" "mcr.microsoft.com/dotnet/aspnet@$RUNTIME_AMD64"; do
    docker pull --quiet --platform "$PLATFORM" "$img" >>"$EV/pull.txt" 2>&1 || stop "digest not resolvable: $img"
    line=$(docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}} {{range $i, $d := .RepoDigests}}{{if $i}},{{end}}{{$d}}{{end}}' "$img") || stop "inspect failed: $img"
    echo "$img $line" >>"$EV/images.txt"
    echo "$line" | grep -q ' linux/amd64 ' || stop "not linux/amd64: $img"
    echo "$line" | grep -q "${img#*@}" || stop "local image does not carry the pinned digest: $img"
  done
  docker image inspect --format '{{range .RootFS.Layers}}{{println .}}{{end}}' "mcr.microsoft.com/dotnet/aspnet@$RUNTIME_AMD64" | sed '/^$/d' >"$EV/layers-base.txt" || stop "inspect base"
  docker image inspect --format '{{range .RootFS.Layers}}{{println .}}{{end}}' "$CAND_ID" | sed '/^$/d' >"$EV/layers-cand.txt" || stop "inspect candidate"
  docker image inspect --format '{{json .Config}}' "$CAND_ID" >"$EV/image-config.json" || stop "inspect candidate config"
  # Q09b drain bound inputs (P2-R03): A from the pinned library default unless the source sets it, L from the handlers
  python3 -I "$H1/validate_candidate.py" drain-bound "$SRC" "$H1/pins-p2.env" >"$EV/drain-bound.txt" || stop "drain bound not determinable"
  { echo "ref_image_id=$CAND_ID"; echo "sums=$H1_SUMS_SHA256"; mark phase_a_done; } >"$EV/phase-a.ok"
  log "phase A complete" ;;

phase-b)
  [ -s "$EV/phase-a.ok" ] || stop "phase A not completed"
  REF_ID=$(sed -n 's/^ref_image_id=//p' "$EV/phase-a.ok")
  [ "$(docker image inspect --format '{{.Id}}' "$REF_ID" 2>/dev/null)" = "$REF_ID" ] || stop "verified candidate image $REF_ID not present"
  DRAIN_S=$(sed -n 's/^D_s=//p' "$EV/drain-bound.txt"); [ -n "$DRAIN_S" ] && [ "$DRAIN_S" -le 60 ] || stop "drain bound missing or above 60 s"
  rm -f "$EV/phase-b.ok" "$EV/deadline-hit"
  lc=$(docker ps -aq --filter label="$LABEL_KEY") && ln=$(docker network ls -q --filter label="$LABEL_KEY") \
    || stop "cannot list labelled resources"
  [ -z "$lc$ln" ] || stop "unresolved run-owned resources from an earlier run; scoped cleanup required first"
  B_START=$(date -u +%s)
  RUN="aicicd01-p2-$(date -u +%Y%m%dT%H%M%SZ)"; NET="$RUN-net"; L="$LABEL_KEY=$RUN"
  echo "$RUN" >"$EV/run-id.txt"
  TORN=0
  teardown() {
    [ $TORN = 1 ] && return 0; TORN=1
    log "teardown $RUN"
    errs=""; : >"$EV/isolation.txt"; touch "$EV/volumes.txt"
    gone() { g=$(docker ps -aq --filter id="$1") && [ -z "$g" ] && echo "$1" >>"$EV/teardown-vanished.txt"; }
    ids=$(docker ps -aq --filter label="$L") || { errs="$errs ps"; ids=""; }
    for c in $ids; do
      if n=$(docker inspect --format '{{.Name}}' "$c" | tr -d /) && [ -n "$n" ]; then
        docker logs --timestamps "$c" >"$EV/log-$n.log" 2>&1
        if vols=$(docker inspect --format '{{range .Mounts}}{{.Name}}{{println}}{{end}}' "$c"); then
          [ -n "$vols" ] && echo "$vols" >>"$EV/volumes.txt"
        else gone "$c" && continue; errs="$errs inspect-volumes:$c"; fi
        if iso=$(docker inspect --format '{{.Name}}|{{.HostConfig.NetworkMode}}|{{json .NetworkSettings.Networks}}|{{json .HostConfig.PortBindings}}|{{.HostConfig.Privileged}}' "$c"); then
          echo "$iso" >>"$EV/isolation.txt"
        else gone "$c" && continue; errs="$errs inspect-isolation:$c"; fi
      else
        gone "$c" && continue; errs="$errs inspect:$c"
      fi
      docker rm -f -v "$c" >/dev/null || gone "$c" || errs="$errs rm:$c"
    done
    if docker network inspect "$NET" >/dev/null 2>&1; then docker network rm "$NET" >/dev/null || errs="$errs network-rm:$NET"; fi
    cl=$(docker ps -aq --filter label="$L") || { errs="$errs verify-ps"; cl="?"; }
    nl=$(docker network ls -q --filter label="$L") || { errs="$errs verify-network-ls"; nl="?"; }
    vl=""
    if all_v=$(docker volume ls -q); then
      for v in $(sed '/^$/d' "$EV/volumes.txt"); do
        if echo "$all_v" | grep -qx "$v"; then vl="$vl $v"; fi
      done
    else errs="$errs verify-volume-ls"; vl="?"; fi
    { echo "containers: $(echo $cl | wc -w | tr -d ' ')"; echo "networks: $(echo $nl | wc -w | tr -d ' ')"; echo "volumes: $(echo $vl | wc -w | tr -d ' ')"
      [ -z "$errs" ] || echo "errors:$errs"
      [ -z "$cl$nl$vl" ] || echo "unresolved: containers=[$(echo $cl)] networks=[$(echo $nl)] volumes=[$(echo $vl)] (scoped cleanup required before another execution)"
    } >"$EV/teardown.txt"
    [ -z "$errs" ] && grep -q '^containers: 0$' "$EV/teardown.txt" && grep -q '^networks: 0$' "$EV/teardown.txt" && grep -q '^volumes: 0$' "$EV/teardown.txt"
  }
  exec 3>&1 4>&2
  on_exit() {
    rc=$?
    exec 1>&3 2>&4
    [ -n "${WD:-}" ] && kill "$WD" 2>/dev/null
    teardown || { log "STOP: teardown not verified (verdict INCOMPLETE)"; rc=1; }
    [ $rc = 130 ] && log "STOP: interrupted by signal (verdict INCOMPLETE)"
    [ -e "$EV/deadline-hit" ] && { log "STOP: 30 min run deadline reached (verdict INCOMPLETE)"; rc=1; }
    exit $rc
  }
  trap on_exit EXIT
  trap 'exit 130' INT TERM HUP
  MAIN=$$
  DL=${AICICD01_DEADLINE_S:-1800}; [ "$DL" -le 1800 ] 2>/dev/null || DL=1800
  echo "deadline_s=$DL" >"$EV/deadline.txt"
  ( trap 'exit 0' INT TERM HUP
    sleep "$DL" && { touch "$EV/deadline-hit"; kill -TERM $MAIN 2>/dev/null; pkill -TERM -P $MAIN 2>/dev/null; } ) &
  WD=$!
  T_START=$SECONDS
  checkpoint() { verify_h1; [ ! -e "$EV/deadline-hit" ] || exit 1; }

  # The candidate binds 8080 itself (image default ASPNETCORE_HTTP_PORTS=8080); no runtime URL override (D10).
  WORKER_URL=http://worker:8080
  drv() { docker run --rm --pull never --platform "$PLATFORM" --network "$NET" --label "$L" --read-only --tmpfs /tmp \
            --entrypoint /bin/bash -v "$H1/driver:/driver:ro" -v "$H1/fixture:/fixture:ro" \
            -e WORKER="$WORKER_URL" "$ENGINE_PIN" /driver/driver.sh "$@"; }
  drv80() { WORKER_URL=http://worker:80 drv "$@"; }
  engine() { docker run -d --pull never --platform "$PLATFORM" --name "$1" --network "$NET" --network-alias camunda --label "$L" "$ENGINE_PIN" >/dev/null; }
  worker() { docker run -d --pull never --platform "$PLATFORM" --name "$1" --network "$NET" --network-alias worker --label "$L" \
               -e ASPNETCORE_ENVIRONMENT="$2" "$REF_ID" >/dev/null || return 1
             [ "$(docker inspect --format '{{.Image}}' "$1")" = "$REF_ID" ] || return 1
             docker inspect --format '{{json .Config.Env}}' "$1" \
               | jq -e 'type == "array" and (any(.[]; startswith("ASPNETCORE_URLS=")) | not)' >/dev/null || return 1
             echo "$1 image=$REF_ID env=$2" >>"$EV/workers.txt"; }
  worker_up() {
    f="$EV/worker-up-$1.txt"; i=0
    while :; do
      i=$((i+1)); out=$(drv http /health 2>&1); prc=$?
      first=${out%%$'\n'*}; echo "$(ts) try=$i rc=$prc $first" >>"$f"
      [ $prc = 0 ] && [ "$first" = "HTTP 200" ] && return 0
      [ $i -lt 30 ] || break
      sleep 2
    done
    return 1
  }
  state() { docker inspect --format "$1 running={{.State.Running}} exit={{.State.ExitCode}} restarts={{.RestartCount}}" "$1"; }
  wait_until() { w=$(( $1 - $(date -u +%s) )); [ $w -gt 0 ] && sleep $w; return 0; }

  log "phase B: isolated network $NET"
  docker network create --internal --label "$L" "$NET" >/dev/null || stop "network create failed"
  docker network inspect --format '{{json .}}' "$NET" >"$EV/b0-network.json" || stop "network inspect failed"
  jq -e --arg n "$NET" --arg r "$RUN" '.Name == $n and .Internal == true and .Labels["aicicd01.run"] == $r' "$EV/b0-network.json" >/dev/null \
    || stop "network is not the labelled internal run network"
  drv egress >"$EV/b0-egress.txt" 2>&1 || stop "egress check did not run"
  [ "$(grep -c '^EGRESS_BLOCKED ' "$EV/b0-egress.txt")" = 4 ] && grep -qx EGRESS_DONE "$EV/b0-egress.txt" \
    && ! grep -q EGRESS_OPEN "$EV/b0-egress.txt" || stop "egress check failed or incomplete"

  engine "$RUN-engine" || stop "engine start failed"
  drv ready 120 >"$EV/b1-ready.txt" 2>&1 || stop "engine readiness > 120 s"
  drv deploy >"$EV/b2-deploy.txt" 2>&1 || stop "fixture deployment failed"
  worker "$RUN-w1" Release || stop "worker w1 start or image binding failed"
  worker_up w1 || stop "worker readiness"
  docker inspect --format '{{json .NetworkSettings.Networks}}' "$RUN-engine" >"$EV/q09a-engine-network.json" || stop "inspect engine"
  checkpoint

  log "Q01/Q02/D10/D11"
  drv http /health >"$EV/q01-health.txt" 2>&1
  drv http / >"$EV/q02-root.txt" 2>&1
  drv http /api/camunda >"$EV/q02-api.txt" 2>&1
  drv80 http /health >"$EV/d10-port80.txt" 2>&1
  d11_record "$RUN-w1" "$EV/d11-user.txt" || stop "D11 inspect failed or config invalid"

  log "Q03/Q04/Q05/Q06"
  for c in "Q03 synth" "Q04 none" "Q05 none" "Q06-int42 int42" "Q06-null null" "Q06-empty empty" "Q06-unicode unicode" "Q06-long10k long10k"; do
    set -- $c
    { drv start "$1" "$2"; drv wait "$1" 60; } >"$EV/$(echo "$1" | tr 'A-Z' 'a-z').txt" 2>&1
    checkpoint
  done
  log "Q08 (3 x 30, one batch per repetition)"
  for r in 1 2 3; do
    drv batch "Q08-r$r-" 30 synth >"$EV/q08-r$r-start.txt" 2>&1 || stop "Q08 batch $r transport error"
    drv waitlike "Q08-r$r-" 30 180 >"$EV/q08-r$r.txt" 2>&1
    checkpoint
  done
  drv dump >"$EV/dump-main.txt" 2>&1 || stop "dump failed"

  log "Q09b (Development), bounded request drain ${DRAIN_S} s after stopping w1 (P2-R03)"
  docker stop "$RUN-w1" >/dev/null || stop "stop w1"
  docker logs --timestamps "$RUN-w1" >"$EV/log-$RUN-w1.log" 2>&1 || stop "worker log failed"
  T_STOP=$(date -u +%s)
  worker "$RUN-w2" Development || stop "worker w2 start or image binding failed"
  worker_up w2 || stop "worker w2 readiness"
  wait_until $((T_STOP + DRAIN_S))
  { echo "t_stop_epoch=$T_STOP"; echo "drain_s=$DRAIN_S"; echo "t_check_epoch=$(date -u +%s)"; drv dump; } >"$EV/q09b-drain.txt" 2>&1 \
    || stop "pre-Q09b lock check failed"
  drv start Q09b synth >"$EV/q09b.txt" 2>&1
  id=$(sed -n 's/^STARTED Q09b \([^ ]*\) .*/\1/p' "$EV/q09b.txt")
  [ -n "$id" ] || stop "Q09b instance not created"
  drv hold "$id" 30 >>"$EV/q09b.txt" 2>&1
  { state "$RUN-w2"; drv http /health; } >"$EV/q09b-worker.txt" 2>&1
  docker stop "$RUN-w2" >/dev/null || stop "stop w2"
  checkpoint

  log "Q07 S7b (engine stopped 30 s mid-run)"
  worker "$RUN-w3" Release || stop "worker w3"
  worker_up w3 || stop "worker w3 readiness"
  {
    drv batch "S7b-pre-" 3 synth
    T=$(date -u +%s); echo "MARK outage_start $T $(ts)"   # one clock read: the wait below is relative to the mark
    docker stop -t 10 "$RUN-engine" >/dev/null && mark engine_stopped
    wait_until $((T + 30)); docker start "$RUN-engine" >/dev/null && mark outage_end
    drv ready 120
    drv start S7b-post synth; drv wait S7b-post 60
    wait_until $((T + 120)); mark t120; state "$RUN-w3"
    drv waitlike "S7b-pre-" 3 60
  } >"$EV/q07b.txt" 2>&1
  drv dump >"$EV/dump-s7b.txt" 2>&1 || stop "dump s7b failed"
  docker stop "$RUN-w3" >/dev/null || stop "stop w3"
  checkpoint

  log "Q07 S7a (engine unavailable for 60 s after worker start)"
  docker stop "$RUN-engine" >/dev/null || stop "stop engine"
  {
    # The 60 s outage is measured from the worker_start mark itself, not from before the worker start (which takes
    # a few seconds), so the comparator's engine_start - worker_start >= 60 holds by construction.
    worker "$RUN-w4" Release && T=$(date -u +%s) && echo "MARK worker_start $T $(ts)"
    wait_until $((T + 60)); engine "$RUN-engine2" && mark engine_start
    drv ready 120
    drv deploy
    drv start S7a-post synth; drv wait S7a-post 60
    wait_until $((T + 120)); mark t120; state "$RUN-w4"
  } >"$EV/q07a.txt" 2>&1
  drv dump >"$EV/dump-s7a.txt" 2>&1 || stop "dump s7a failed"
  checkpoint

  teardown || stop "teardown not verified"
  check_isolation "$EV/isolation.txt" "$RUN" || stop "isolation evidence incomplete or not isolated"
  B_END=$(date -u +%s)
  [ $((B_END - B_START)) -le 1800 ] || stop "phase B elapsed $((B_END - B_START)) s exceeds 30 min"
  { echo "run=$RUN"; echo "start_epoch=$B_START"; echo "end_epoch=$B_END"; echo "elapsed_s=$((B_END - B_START))"
    echo "deadline_s=$DL"; echo "sums=$H1_SUMS_SHA256"; mark phase_b_done; } >"$EV/phase-b.ok"
  log "phase B complete in $((SECONDS - T_START)) s" ;;

scan)
  [ -s "$EV/phase-b.ok" ] || stop "phase B not completed"
  rm -rf "$WS/scan-report"; mkdir -p "$WS/scan-report"; LOGF="$WS/scan-report/post.log"
  log "secret scan of the evidence bundle (network none)"
  listing "$EV" >"$WS/scan-report/scanned.sha256" || stop "cannot list evidence"
  docker run --rm --pull never --platform "$PLATFORM" --network none -v "$EV:/scan:ro" -v "$WS/scan-report:/report" \
    "$GITLEAKS_PIN" dir /scan --no-banner --redact --report-format json --report-path /report/gitleaks.json
  rc=$?
  listing "$EV" | diff -q - "$WS/scan-report/scanned.sha256" >/dev/null || stop "evidence changed during the scan"
  [ -s "$WS/scan-report/gitleaks.json" ] || stop "no scan report (exit $rc)"
  jq -e 'type == "array" and length == 0' "$WS/scan-report/gitleaks.json" >/dev/null || stop "scan report has findings or is invalid"
  [ $rc -eq 0 ] || stop "secret scan finding or error (exit $rc); the bundle must not be uploaded"
  { echo "gitleaks_exit=0"; echo "image=$GITLEAKS_PIN"
    echo "report_sha256=$(sha256sum "$WS/scan-report/gitleaks.json" | awk '{print $1}')"
    echo "scanned_sha256=$(sha256sum "$WS/scan-report/scanned.sha256" | awk '{print $1}')"
    echo "sums=$H1_SUMS_SHA256"; mark scan_done; } >"$WS/scan-report/scan.ok"
  log "secret scan clean" ;;

manifest)
  LOGF="$WS/scan-report/post.log"
  for f in "$EV/phase-a.ok" "$EV/phase-b.ok" "$WS/scan-report/scan.ok" "$EV/teardown.txt"; do [ -s "$f" ] || stop "missing $f"; done
  grep -q 'containers: 0' "$EV/teardown.txt" && grep -q 'networks: 0' "$EV/teardown.txt" && grep -q 'volumes: 0' "$EV/teardown.txt" || stop "teardown not clean"
  [ ! -e "$EV/MANIFEST.sha256" ] || stop "manifest already exists"
  listing "$EV" | diff -q - "$WS/scan-report/scanned.sha256" >/dev/null || stop "evidence differs from the scanned bytes"
  mkdir -p "$EV/scan"; cp "$WS/scan-report/gitleaks.json" "$WS/scan-report/scan.ok" "$WS/scan-report/scanned.sha256" "$EV/scan/"
  cp "$H1/MANIFEST-P2.sha256" "$EV/h1-SHA256SUMS"
  listing "$EV" >"$WS/MANIFEST.tmp" && mv "$WS/MANIFEST.tmp" "$EV/MANIFEST.sha256"
  sha256sum "$EV/MANIFEST.sha256" | tee "$WS/manifest-hash.txt" ;;

*) echo "usage: H1_SUMS_SHA256=<hash> $0 phase-a <I3 archive> <subjects.json> <src dir> | phase-b | scan | manifest"; exit 2 ;;
esac
