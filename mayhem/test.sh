#!/usr/bin/env bash
#
# mayhem/test.sh — Nagios Core's own test suite, what upstream CI's `make test` runs, built by
# mayhem/build.sh with normal flags (mayhem/build/tests):
#  * the libnagios unit tests (lib/test-*.c), each printing "Test results: N passed, M failed";
#  * the Perl tests t/*.t (CGI output, config verification, nagiostats), run with prove against
#    the built daemon, nagiostats and CGIs;
#  * the libtap C tests t-tap/test_* (checks, commands, macros, downtime, events, timeperiods...),
#    run with prove like t-tap/Makefile's `test` target.
# Each test binary / .t file is one CTRF test; prove fails a file on any failed assertion, a
# wrong plan or no assertions at all. The Perl and tap tests write into their t/var, t-tap/var
# fixture dirs, so they run on a scratch copy of t/ and t-tap/ (the tree stays clean).
# Nothing is excluded. (Upstream's t-tap target also re-runs test_macros/test_checks under
# valgrind when it is installed; valgrind is not in the image and that adds no assertions.)
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"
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

TESTS_DIR="$SRC/mayhem/build/tests"
LIB_TESTS=(test-squeue test-kvvec test-iocache test-iobroker test-bitmap test-dkhash test-runcmd
           test-nsutils test-fanout)
TAP_TESTS=(test_logging test_events test_checks test_commands test_downtime test_nagios_config
           test_timeperiods test_macros test_notifications test_hostgroup_contacts test_servicegroup_contacts)
passed=0 failed=0
command -v prove >/dev/null || { echo "prove (perl) not found"; emit_ctrf nagios-make-test 0 1; exit 1; }

# 1) lib unit tests (lib/Makefile `test`: run from lib/).
for t in "${LIB_TESTS[@]}"; do
  if [ ! -x "$TESTS_DIR/lib/$t" ]; then
    echo "MISSING $t (mayhem/build.sh did not build it)"; failed=$((failed + 1)); continue
  fi
  out=$(cd "$SRC/lib" && "$TESTS_DIR/lib/$t" 2>&1); rc=$?
  out=$(printf '%s\n' "$out" | sed 's/\x1b\[[0-9;]*m//g')
  # some binaries print one summary per sub-suite (dkhash, runcmd): every one must have 0 failed
  lines=$(printf '%s\n' "$out" | grep -E '^Test results: [0-9]+ passed, [0-9]+ failed')
  if [ -z "$lines" ]; then
    echo "FAIL $t: no 'Test results' summary"; printf '%s\n' "$out" | tail -5; failed=$((failed + 1)); continue
  fi
  p=$(printf '%s\n' "$lines" | awk '{ s += $3 } END { print s }')
  f=$(printf '%s\n' "$lines" | awk '{ s += $5 } END { print s }')
  echo "lib/$t: $p passed, $f failed (exit $rc)"
  if [ "$f" -eq 0 ] && [ "$p" -gt 0 ] && [ "$rc" -eq 0 ]; then passed=$((passed + 1)); else failed=$((failed + 1)); fi
done

# Scratch copies of the fixture dirs (t-tap tests also read ../t/etc).
SCRATCH=$(mktemp -d "${TMPDIR:-/tmp}/nagios-tests.XXXXXX")
trap 'rm -rf "$SCRATCH"' EXIT
cp -r "$SRC/t" "$SRC/t-tap" "$SCRATCH/"

run_prove() {  # label dir prove-args...
  local label="$1" dir="$2"; shift 2
  local out rc
  out=$(cd "$dir" && prove "$@" 2>&1); rc=$?
  if [ "$rc" -eq 0 ] && printf '%s\n' "$out" | grep -q '^Result: PASS'; then
    echo "$label: ok"; passed=$((passed + 1))
  else
    echo "FAIL $label (prove exit $rc)"; printf '%s\n' "$out" | tail -15; failed=$((failed + 1))
  fi
}

# 2) t/*.t (t/Makefile `test`: prove *.t :: <top build dir>).
TREE="$TESTS_DIR/tree"
n=0
for f in "$SRC"/t/*.t; do
  n=$((n + 1)); b=$(basename "$f")
  if [ ! -x "$TREE/base/nagios" ]; then echo "MISSING $TREE/base/nagios"; failed=$((failed + 1)); continue; fi
  run_prove "t/$b" "$SCRATCH/t" "./$b" :: "$TREE"
done
[ "$n" -gt 0 ] || { echo "no t/*.t found"; failed=$((failed + 1)); }

# 3) t-tap C tests (t-tap/Makefile `test`: Test::Harness over the binaries).
for t in "${TAP_TESTS[@]}"; do
  if [ ! -x "$TESTS_DIR/t-tap/$t" ]; then
    echo "MISSING t-tap/$t (mayhem/build.sh did not build it)"; failed=$((failed + 1)); continue
  fi
  cp -f "$TESTS_DIR/t-tap/$t" "$SCRATCH/t-tap/$t"
  run_prove "t-tap/$t" "$SCRATCH/t-tap" --exec '' "./$t"
done

emit_ctrf "nagios-make-test" "$passed" "$failed" 0
