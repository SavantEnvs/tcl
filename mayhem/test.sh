#!/usr/bin/env bash
#
# mayhem/test.sh — RUN Tcl's own tcltest suite (tests/*.test) with the `tcltest` that mayhem/build.sh
# built with normal flags in mayhem/build-test. The files cover the code the fuzz targets reach.
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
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

TCLTEST="$SRC/mayhem/build-test/tcltest"
if [ ! -x "$TCLTEST" ]; then
  echo "test.sh: $TCLTEST missing — mayhem/build.sh must build it" >&2
  emit_ctrf "tcltest" 0 1 0
  exit 1
fi
# The whole upstream suite (tests/all.tcl, as upstream CI's `make test` runs it), every file, minus
# the named cases below, each of which fails in the image for a reason that is not a defect in the
# code under test (measured in the image: these and only these fail, on every run):
#  * zipfs.test, the `!zipfslib` cases: tcltest is built with the Tcl library zip appended
#    (ZIPFS_BUILD=2) and TclZipfs_AppHook mounts it at //zipfs:/app, but TCL_LIBRARY points at the
#    source library, so zipfs.test leaves `zipfslib` unset and runs the cases that expect no library
#    mount. They then see the extra //zipfs:/app entries in `zipfs list/find/glob`.
#    The other 476 zipfs cases run.
#  * socket.test, socket_inet*-5.1/5.3: they expect binding port 1 to fail for a non-root user, and
#    Docker lets any user bind ports below 1024 (net.ipv4.ip_unprivileged_port_start=0).
SKIP="zipfs-list-no-* zipfs-list-memory-no-* zipfs-find-root-path zipfs-find-memory-root-path
      zipfs-find-mezzo-root zipfs-find-memory-mezzo-root zipfs-glob-root-2 zipfs-glob-root-dir-2
      zipfs-glob-root-dir-tails-2 zipfs-glob-root-type-d-2 zipfs-glob-root-type-d-f
      zipfs-glob-mezzo-root-2 bug-4676f5c78-1
      socket_inet-5.1 socket_inet-5.3 socket_inet6-5.1 socket_inet6-5.3"
# A UTF-8 locale, as on upstream CI's runners: under the image's default POSIX locale the system
# encoding cannot write non-ASCII to stdout, so cmdAH-24.9 (a non-ASCII file name) fails to report.
export LC_ALL=C.UTF-8
LOG=$(mktemp)
# all.tcl prints: "all.tcl:<TAB>Total<TAB>N<TAB>Passed<TAB>P<TAB>Skipped<TAB>S<TAB>Failed<TAB>F"
# Run in a scratch directory and let tcltest use it as its temporary directory (its default, the
# cwd, as under `make test`): tests such as socket-14.7 write a script with makeFile and start a
# child with the relative name, so -tmpdir must equal the cwd.
WORK=$(mktemp -d)
(cd "$WORK" && TCL_LIBRARY="$SRC/library" "$TCLTEST" "$SRC/tests/all.tcl" \
    -skip "$(tr -s " \n" "  " <<<"$SKIP")" -singleproc 1) 2>&1 | tee "$LOG"
rm -rf "$WORK"
line=$(grep -E '^all\.tcl:[[:space:]]+Total' "$LOG" | tail -1 || true)
rm -f "$LOG"
if [ -z "$line" ]; then
  echo "test.sh: no tcltest summary line — the suite did not run" >&2
  emit_ctrf "tcltest" 0 1 0
  exit 1
fi
read -r _ _ total _ passed _ skipped _ failed <<<"$line"
if [ "$total" -lt 1000 ]; then
  echo "test.sh: only $total tests ran (expected thousands)" >&2
  failed=$((failed + 1))
fi
emit_ctrf "tcltest" "$passed" "$failed" "$skipped"
