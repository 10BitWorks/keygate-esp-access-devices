#!/usr/bin/env bash
# Exercise scripts/ota-push.py against scripts/ota-fake-device.py on a real broker
# (loopback, non-production device id "oc-test-dev"). Run on the broker host.
# Note: the fake device's hello on keygate/v2/oc-test-dev/hello makes the
# verifier log one WARN ("unknown device") per confirmed case.
set -u
cd "$(dirname "$0")/.."
D=oc-test-dev
head -c 65536 /dev/urandom > scripts/.selftest-oc-test-dev-abc1234.bin
head -c 65536 /dev/urandom > scripts/.selftest-oc-fake-app.bin
pass=0; fail=0

run_case() {  # name mode image extra-args... ; expects fake device env EXPECTED_SHA=abc1234
  local name="$1" mode="$2" image="$3"; shift 3
  echo "================ case: $name"
  EXPECTED_SHA=abc1234 python3 scripts/ota-fake-device.py "$D" "$mode" 65536 > "scripts/.selftest-fake-$name.out" 2>&1 &
  local fake=$!
  sleep 1.5
  python3 scripts/ota-push.py "$image" "$D" 127.0.0.1 "$@" > "scripts/.selftest-push-$name.out" 2>&1
  rc=$?
  sleep 2
  kill "$fake" 2>/dev/null; wait "$fake" 2>/dev/null
  echo "ota-push exit code: $rc"
  grep -E "expected git sha|HELLO|BOOT BANNER|verify FAILED|retrying|OTA push complete|no confirmation|DIFFERENT" "scripts/.selftest-push-$name.out" | cut -c1-170
  grep "FAKE_SUMMARY" "scripts/.selftest-fake-$name.out" | cut -c1-600
}

check() { if eval "$2"; then echo "  PASS $1"; pass=$((pass+1)); else echo "  FAIL $1"; fail=$((fail+1)); fi; }

run_case ok ok scripts/.selftest-oc-test-dev-abc1234.bin --pace-ms 5 --wait-secs 20
check "ok: exit 0" '[ "$rc" = 0 ]'
check "ok: confirmed by hello" 'grep -q "HELLO from the new build: git_sha=abc1234" scripts/.selftest-push-ok.out'
check "ok: exactly one transfer" '[ "$(grep -o "\"chunks\":" scripts/.selftest-fake-ok.out | wc -l)" = 1 ]'
check "ok: no protocol errors, no early data" 'grep -q "\"errors\": \[\]" scripts/.selftest-fake-ok.out && grep -q "\"data_before_erase_done\": 0" scripts/.selftest-fake-ok.out'

run_case vf verify-fail-once scripts/.selftest-oc-test-dev-abc1234.bin --pace-ms 5 --wait-secs 20
check "verify-fail-once: exit 0 after retry" '[ "$rc" = 0 ]'
check "verify-fail-once: rejected image detected" 'grep -q "device rejected the image (verify FAILED)" scripts/.selftest-push-vf.out'
check "verify-fail-once: retried at 60 ms" 'grep -q "retrying at 60 ms" scripts/.selftest-push-vf.out'
check "verify-fail-once: two transfers, no early data on the retry" '[ "$(grep -o "\"data_before_erase_done\": 0" scripts/.selftest-fake-vf.out | wc -l)" = 2 ] && grep -q "\"errors\": \[\]" scripts/.selftest-fake-vf.out'

run_case os other-sha scripts/.selftest-oc-test-dev-abc1234.bin --pace-ms 5 --wait-secs 20
check "other-sha: exit 4" '[ "$rc" = 4 ]'
check "other-sha: reported, not retried" 'grep -q "HELLO from a DIFFERENT build: git_sha=deadbee" scripts/.selftest-push-os.out && ! grep -q "ms — retrying at" scripts/.selftest-push-os.out'

run_case ns ok scripts/.selftest-oc-fake-app.bin --pace-ms 5 --wait-secs 20
check "no sha in filename: exit 0, any hello accepted" '[ "$rc" = 0 ] && grep -q "no expected sha to compare" scripts/.selftest-push-ns.out'

echo "================ RESULT: $pass passed, $fail failed"
rm -f scripts/.selftest-oc-test-dev-abc1234.bin scripts/.selftest-oc-fake-app.bin scripts/.selftest-fake-*.out scripts/.selftest-push-*.out
[ "$fail" = 0 ]
