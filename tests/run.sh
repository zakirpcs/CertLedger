#!/usr/bin/env bash
# Integration tests: build CertLedger, then run each suite against a throwaway
# stack on 127.0.0.1:18088/18443. Everything is removed afterwards.
#
#   tests/run.sh                    # all suites
#   tests/run.sh sign_in backup     # some of them
#   KEEP=1 tests/run.sh layout      # keep images, stack and screenshots for a look
set -uo pipefail
cd "$(dirname "$0")"
TESTS=$PWD; ROOT=$(cd .. && pwd)
ALL=(sign_in backup users_page layout audit_two_factor csrf_renewal_csv email)
SUITES=("${@:-${ALL[@]}}")
# Older versions the upgrade tests start from.
OLD_VERSIONS=(921fe23 da8f3b6)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/certledger-tests.XXXXXX")
export PYTHONPATH="$TESTS/helpers${PYTHONPATH:+:$PYTHONPATH}"
IMAGES=(certledger-backend:test-new certledger-frontend:test certledger-certificate:test)

cleanup() {
  [ "${KEEP:-}" = 1 ] && { echo "Kept: stack certledger-test, images, $WORK"; return; }
  docker compose -f "$TESTS/compose.yml" down -v >/dev/null 2>&1
  docker rmi "${IMAGES[@]}" >/dev/null 2>&1
  rm -rf "$WORK"
}
trap cleanup EXIT

for tool in docker openssl python3; do command -v $tool >/dev/null || { echo "needs $tool"; exit 2; }; done
python3 -c "import requests, playwright" 2>/dev/null || { echo "needs: pip install requests playwright && playwright install chromium"; exit 2; }

echo "Building images…"
docker build -q -t certledger-backend:test-new "$ROOT/backend" >/dev/null || exit 2
docker build -q -t certledger-frontend:test "$ROOT/frontend" >/dev/null || exit 2
docker build -q -t certledger-certificate:test "$ROOT/certificate" >/dev/null || exit 2
for v in "${OLD_VERSIONS[@]}"; do
  mkdir -p "$WORK/src-$v"
  git -C "$ROOT" archive "$v" backend | tar -x -C "$WORK/src-$v" || exit 2
  docker build -q -t "certledger-backend:test-old-$v" "$WORK/src-$v/backend" >/dev/null || exit 2
  IMAGES+=("certledger-backend:test-old-$v")
done

failed=()
for s in "${SUITES[@]}"; do
  echo; echo "━━ $s"
  mkdir -p "$WORK/$s"
  timeout 1800 python3 "$TESTS/suites/$s.py" "$WORK/$s" 2>&1 | grep -v '^PASS'
  status=${PIPESTATUS[0]}
  [ "$status" = 0 ] || failed+=("$s")
done
echo
if [ ${#failed[@]} = 0 ]; then echo "All suites passed: ${SUITES[*]}"; else echo "FAILED: ${failed[*]}"; exit 1; fi
