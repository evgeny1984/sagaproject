#!/usr/bin/env bash
# AI-CICD-01 P2-R02: fail-closed harness binding, run before any EQUIV evaluation.
# Usage: EQUIV_MANIFEST_SHA256=<gate constant> test/equiv/verify-harness.sh [<base sha>]
set -u -o pipefail
export LC_ALL=C
H="$(cd "$(dirname "$0")" && pwd)"
fail() { echo "HARNESS_FAIL: $*" >&2; exit 1; }
# Approved P1 identities (sagaproject#1, frozen reference record)
P1_RECORD=346c632a85ad53e145fe3baba8cfca5d471eeecc36474bc0374bf47aa0ffe296
declare -A INHERITED=(
  [driver/driver.sh]=8657856b56c8cb651bb553e1cf90863e2a8bb6722f1c229833eb5b346c3e0847
  [fixture/car-booking-fixture.bpmn]=53c21c05195f7aebcbf1130142ee0cac2ad327bfa0a8892d070bf2edf120d278
  [oracle.json]=412febbaef7f2d7a4ba89b8a460454baa5cc9947330c3be5b624ef9997476f31
  [reference/observations.json]=8be4f69933c182a6bae940eea7b57c4c3ce2aace3dcfa0af57cd3f9bbf900991
)
# P1 record file name of each inherited file (the frozen observations are not part of the H1 hash list)
declare -A P1_NAME=([driver/driver.sh]=driver/driver.sh [fixture/car-booking-fixture.bpmn]=fixture/car-booking-fixture.bpmn [oracle.json]=oracle.json)
ENGINE_LINES='ENGINE_REPO=docker.io/cibseven/cibseven
ENGINE_TAG=tomcat-2.1.0
ENGINE_INDEX=sha256:20a2135bbc634924838b6a067ac27172bb95d68ddec035e01b40d2b9e95a1169
ENGINE_AMD64=sha256:5206ff44bf87df033c8561461f39cf1c1976b95621f496a2d6369e966a1876cd'

cd "$H" || fail "harness directory"
# 1. every manifested file
sha256sum -c --quiet --strict MANIFEST-P2.sha256 || fail "a harness file differs from MANIFEST-P2.sha256"
# no unlisted file in the harness directory
diff <(find . -type f ! -name MANIFEST-P2.sha256 | sed 's|^\./||' | sort) <(awk '{print $2}' MANIFEST-P2.sha256 | sort) >/dev/null \
  || fail "harness directory and MANIFEST-P2.sha256 list different files"
# 2. the manifest equals the gate constant
[ -n "${EQUIV_MANIFEST_SHA256:-}" ] || fail "EQUIV_MANIFEST_SHA256 not set"
[ "$(sha256sum MANIFEST-P2.sha256 | awk '{print $1}')" = "$EQUIV_MANIFEST_SHA256" ] || fail "MANIFEST-P2.sha256 differs from the gate constant"
# 3. the P1 record
[ "$(sha256sum p1-reference/H1-v3.8-SHA256SUMS | awk '{print $1}')" = "$P1_RECORD" ] || fail "P1 record differs from the approved hash"
# 4. inherited components: constant and P1 record line
for f in "${!INHERITED[@]}"; do
  got=$(sha256sum "$f" | awk '{print $1}') || fail "cannot hash $f"
  [ "$got" = "${INHERITED[$f]}" ] || fail "$f differs from the approved P1 identity"
  if [ -n "${P1_NAME[$f]:-}" ]; then
    grep -qx "$got  ${P1_NAME[$f]}" p1-reference/H1-v3.8-SHA256SUMS || fail "$f does not match its P1 record line"
  fi
done
[ "$(grep '^ENGINE_' pins-p2.env)" = "$ENGINE_LINES" ] || fail "engine pin differs from H1 v3.8 (Q-1)"
# 5. helpers moved unchanged from v3.8
python3 -I tools/function_hashes.py compare.py >/tmp/aicicd01-fn.txt || fail "cannot hash compare.py functions"
while read -r h n; do
  case "$h" in '#'*|'') continue ;; esac
  grep -qx "$h  $n" /tmp/aicicd01-fn.txt || fail "moved function $n differs from H1 v3.8"
done <moved-functions.sha256
[ "$(grep -vc '^#' moved-functions.sha256)" -ge 25 ] || fail "moved-function list truncated"
# 6. no change to inherited files relative to the base, once they exist there
if [ -n "${1:-}" ]; then
  for f in "${!INHERITED[@]}" p1-reference/H1-v3.8-SHA256SUMS; do
    if git cat-file -e "$1:test/equiv/$f" 2>/dev/null; then
      git diff --quiet "$1" -- "$H/$f" || fail "inherited file $f changed against the base"
    fi
  done
fi
echo "HARNESS_OK manifest=$EQUIV_MANIFEST_SHA256 p1_record=$P1_RECORD moved_functions=$(grep -vc '^#' moved-functions.sha256)"
