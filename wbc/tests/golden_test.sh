#!/usr/bin/env bash
# Golden test: protected Dhrystone must produce byte-identical deterministic
# output and the same exit code as the original. Timing lines (Microseconds,
# Dhrystones per Second) are excluded by comparing only the time-independent
# "Final values of the variables" block.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ORIG="${1:-$ROOT/wbc/build/orig/Dhrystone}"
PROT="${2:-$ROOT/wbc/build/prot/Dhrystone.prot}"
RUNS="${RUNS:-500000}"

for b in "$ORIG" "$PROT"; do
  [ -x "$b" ] || { echo "FAIL: missing binary $b"; exit 1; }
done

# Final-values block minus any timing line (time-dependent, excluded by design).
det() { sed -n '/Final values of the variables/,$p' \
        | grep -viE 'execution time|time per run|total time|microseconds|dhrystones per|[0-9] us|mips'; }

o_out=$("$ORIG" "$RUNS" 2>/dev/null); o_rc=$?
p_out=$("$PROT" "$RUNS" 2>/dev/null); p_rc=$?

fail=0
if [ "$o_rc" != "$p_rc" ]; then echo "FAIL: exit code orig=$o_rc prot=$p_rc"; fail=1; fi
if [ "$(printf '%s' "$o_out" | det)" != "$(printf '%s' "$p_out" | det)" ]; then
  echo "FAIL: deterministic output differs"; diff <(printf '%s' "$o_out"|det) <(printf '%s' "$p_out"|det) | head; fail=1
fi
[ "$fail" = 0 ] && echo "GOLDEN: PASS (exit $o_rc, final-values block identical, runs=$RUNS)" || echo "GOLDEN: FAIL"
exit $fail
