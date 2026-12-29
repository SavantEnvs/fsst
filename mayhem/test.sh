#!/usr/bin/env bash
# RUNS the known-answer FSST tests that mayhem/build.sh compiled (/mayhem/fsst_selftest).
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

EXPECTED=11
[ -x /mayhem/fsst_selftest ] || { echo "missing /mayhem/fsst_selftest (build.sh bug)" >&2; emit_ctrf fsst-selftest 0 1; exit 1; }
out=$(/mayhem/fsst_selftest 2>&1); rc=$?
echo "$out"
passed=$(printf '%s\n' "$out" | grep -c '^PASS ')
failed=$(printf '%s\n' "$out" | grep -c '^FAIL ')
[ "$rc" -eq 0 ] || failed=$((failed + 1))
# fewer checks than expected (e.g. a neutered program that prints nothing) fails
missing=$(( EXPECTED - passed - failed ))
[ "$missing" -gt 0 ] && failed=$((failed + missing))
emit_ctrf fsst-selftest "$passed" "$failed"
