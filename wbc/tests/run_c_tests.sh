#!/usr/bin/env bash
# Compile and run the C runtime tests (pytest cannot). Covers the pyca<->EVP
# cross-KAT (the central interop guarantee) and the region involution test.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
RT="$ROOT/wbc/runtime/wbc_rt.c"
fail=0
run() {
  local name="$1" src="$2" bin; bin="$(mktemp)"
  if cc "$src" "$RT" -lcrypto -o "$bin" 2>/tmp/cc_err && "$bin"; then :; else
    echo "  FAIL: $name"; cat /tmp/cc_err 2>/dev/null | head -3; fail=1
  fi
  rm -f "$bin"
}
run "cross-KAT (pyca->EVP)" "$ROOT/wbc/tests/test_runtime_kat.c"
run "region involution"     "$ROOT/wbc/tests/test_runtime_region.c"
[ "$fail" = 0 ] && echo "C TESTS: PASS" || echo "C TESTS: FAIL"
exit $fail
