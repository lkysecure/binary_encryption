#!/usr/bin/env bash
# Build cJSON's cJSON_test (source + CMakeLists UNMODIFIED) orig + wbc-protected in
# clean W^X SECTION mode (page-isolated __wbc_enc, no RWX), then verify + functional
# golden (built-in parse/print self-test output must be byte-identical) + strace W^X.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SRC="$ROOT/tests/cJSON"
CONFIG="$ROOT/wbc/corpus_validate/cJSON.wbc.yaml"
PLUGIN="$ROOT/wbc/pass/build/libWbcPass.so"
VENV="$ROOT/wbc/.venv/bin/python"
OPT="${OPT:-O2}"; CIPHER="${CIPHER:-aes}"
LD="$ROOT/wbc/corpus_validate/wbc_isolate.ld"
OUT="$ROOT/wbc/corpus_validate/build/cJSON"
rm -rf "$OUT"; mkdir -p "$OUT"
RT="$OUT/wbc_rt.o"

CMFLAGS=(-DCMAKE_C_COMPILER=clang -DBUILD_SHARED_LIBS=OFF -DENABLE_CJSON_UTILS=OFF
         -DENABLE_CJSON_TEST=ON -DENABLE_CUSTOM_COMPILER_FLAGS=OFF -DCMAKE_BUILD_TYPE=Release)

echo "== MODE: clean W^X SECTION (linker page-isolates __wbc_enc; RW->decrypt->R-X, no RWX) =="
# runtime compiled with clean-W^X ctor path
clang -"$OPT" -fPIE -DWBC_CLEAN_WX -c "$ROOT/wbc/runtime/wbc_rt.c" -o "$RT"

echo "== build orig (reference) =="
cmake -S "$SRC" -B "$OUT/orig" "${CMFLAGS[@]}" -DCMAKE_C_FLAGS="-$OPT" >/dev/null 2>&1
cmake --build "$OUT/orig" --target cJSON_test -j4 >/dev/null 2>&1
cp "$(find "$OUT/orig" -name cJSON_test -type f | head -1)" "$OUT/cJSON_test.orig"

echo "== build prot (pass-marked + runtime, page-isolation ld) =="
WBC_CONFIG="$CONFIG" cmake -S "$SRC" -B "$OUT/prot" "${CMFLAGS[@]}" \
  -DCMAKE_C_FLAGS="-$OPT -fpass-plugin=$PLUGIN" \
  -DCMAKE_EXE_LINKER_FLAGS="$RT -lcrypto -Wl,-T,$LD" >/dev/null 2>&1
WBC_CONFIG="$CONFIG" cmake --build "$OUT/prot" --target cJSON_test -j4 >/dev/null 2>&1
cp "$(find "$OUT/prot" -name cJSON_test -type f | head -1)" "$OUT/cJSON_test.prot.marked"

# dump plaintext marked section, then postlink-encrypt
objcopy --dump-section __wbc_enc="$OUT/enc_plain.bin" "$OUT/cJSON_test.prot.marked"
"$VENV" "$ROOT/wbc/postlink/wbc_postlink.py" \
  --config "$CONFIG" --in "$OUT/cJSON_test.prot.marked" --out "$OUT/cJSON_test.prot" --cipher "$CIPHER"
chmod +x "$OUT/cJSON_test.prot"

echo "== acceptance checks =="
PROT="$OUT/cJSON_test.prot" PLAIN="$OUT/enc_plain.bin" CONFIG="$CONFIG" ROOT="$ROOT" WORK="$OUT" \
  bash "$ROOT/wbc/corpus_validate/verify_generic.sh"; vrc=$?

echo "== functional golden (orig vs prot, built-in self-test) =="
o=$("$OUT/cJSON_test.orig"); orc=$?
p=$("$OUT/cJSON_test.prot"); prc=$?
grc=0
[ "$orc" = "$prc" ] || { echo "  FAIL: exit code orig=$orc prot=$prc"; grc=1; }
if [ "$o" = "$p" ]; then
  echo "  ok: stdout byte-identical (exit $orc), $(printf '%s' "$o" | wc -l) lines"
else
  echo "  FAIL: stdout differs"; diff <(printf '%s' "$o") <(printf '%s' "$p") | head; grc=1
fi

echo "== strace mprotect (confirm NO PROT_WRITE+PROT_EXEC together) =="
strace -f -e trace=mprotect "$OUT/cJSON_test.prot" >/dev/null 2>"$OUT/mprotect.log" || true
grep -E 'mprotect' "$OUT/mprotect.log" | grep -E 'PROT_WRITE' || echo "  (no PROT_WRITE mprotect calls)"
echo "  --- lines with PROT_EXEC ---"
grep -E 'mprotect' "$OUT/mprotect.log" | grep -E 'PROT_EXEC' || echo "  (none)"
if grep -E 'mprotect' "$OUT/mprotect.log" | grep -q -E 'PROT_WRITE\|PROT_EXEC|PROT_EXEC\|PROT_WRITE'; then
  echo "  FAIL: found simultaneous PROT_WRITE|PROT_EXEC (RWX)"; wrc=1
else
  echo "  ok: no simultaneous PROT_WRITE+PROT_EXEC (clean W^X)"; wrc=0
fi

echo
if [ $vrc = 0 ] && [ $grc = 0 ] && [ $wrc = 0 ]; then echo "CJSON: PASS"; else echo "CJSON: FAIL (verify=$vrc golden=$grc wx=$wrc)"; fi
exit $(( vrc || grc || wrc ))
