#!/usr/bin/env bash
# Task 3 smoke: pass marks ONLY config-listed functions into __wbc_enc, injects NO ctor.
set -uo pipefail
cd "$(dirname "$0")/../.."
ROOT=$(pwd)
PLUGIN="$ROOT/wbc/pass/build/libWbcPass.so"
[ -f "$PLUGIN" ] || { echo "FAIL: plugin not built ($PLUGIN)"; exit 1; }
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
printf 'int foo(int x){return x+1;}\n' > "$TMP/foo.c"
printf 'int bar(int x){return x*2;}\n' > "$TMP/bar.c"
printf 'int foo(int),bar(int);\nint main(int c,char**v){(void)v;return foo(c)+bar(c);}\n' > "$TMP/main.c"
printf 'targets:\n  functions:\n    - foo\n' > "$TMP/cfg.yaml"
fail=0
# compile foo+bar (one TU each) with the pass; only foo is in config
WBC_CONFIG="$TMP/cfg.yaml" clang -O2 -fPIE -fpass-plugin="$PLUGIN" -c "$TMP/foo.c" -o "$TMP/foo.o" 2>"$TMP/plog"
WBC_CONFIG="$TMP/cfg.yaml" clang -O2 -fPIE -fpass-plugin="$PLUGIN" -c "$TMP/bar.c" -o "$TMP/bar.o" 2>>"$TMP/plog"
clang -O2 -fPIE -c "$TMP/main.c" -o "$TMP/main.o"
clang -O2 -fPIE -pie "$TMP/foo.o" "$TMP/bar.o" "$TMP/main.o" -o "$TMP/app"
# 1) __wbc_enc section exists
readelf -SW "$TMP/app" | grep -q __wbc_enc && echo "  ok: __wbc_enc exists" || { echo "  FAIL: no __wbc_enc"; fail=1; }
# 2) foo in __wbc_enc, bar in .text
foo_addr=$(nm "$TMP/app" | awk '$3=="foo"{print "0x"$1}')
enc_lo=0x$(readelf -SW "$TMP/app" | awk '/__wbc_enc/{print $4; exit}')
enc_sz=0x$(readelf -SW "$TMP/app" | awk '/__wbc_enc/{print $6; exit}')
python3 -I -c "import sys; f=int('$foo_addr',16); lo=int('$enc_lo',16); sz=int('$enc_sz',16); sys.exit(0 if lo<=f<lo+sz else 1)" \
  && echo "  ok: foo in __wbc_enc" || { echo "  FAIL: foo not in __wbc_enc"; fail=1; }
objdump -t "$TMP/app" | grep -E "\.text\s+.*\sbar$" -q && echo "  ok: bar in .text" || { echo "  FAIL: bar not in .text"; fail=1; }
# 3) pass injected NO ctor: build with only-pass TUs, ensure .init_array has no pass-added entry
#    (indirect: compile a marked TU alone to object; .init_array absent unless ctor added)
WBC_CONFIG="$TMP/cfg.yaml" clang -O2 -fPIE -fpass-plugin="$PLUGIN" -c "$TMP/foo.c" -o "$TMP/foo2.o" 2>/dev/null
if readelf -SW "$TMP/foo2.o" | grep -q "\.init_array"; then echo "  FAIL: pass added .init_array (ctor)"; fail=1; else echo "  ok: pass added no ctor"; fi
# 4) flow-style YAML (functions: [foo]) must mark the same as block-style
#    (parser parity with config.py / test_config.py — Review Focus #6)
printf 'targets:\n  functions: [foo]\n' > "$TMP/flow.yaml"
WBC_CONFIG="$TMP/flow.yaml" clang -O2 -fPIE -fpass-plugin="$PLUGIN" -c "$TMP/foo.c" -o "$TMP/foo_flow.o" 2>/dev/null
if readelf -SW "$TMP/foo_flow.o" | grep -q __wbc_enc; then echo "  ok: flow-style config marks __wbc_enc"; else echo "  FAIL: flow-style config marked nothing (parser divergence)"; fail=1; fi

[ "$fail" = 0 ] && echo "SMOKE: PASS" || echo "SMOKE: FAIL"
exit $fail
