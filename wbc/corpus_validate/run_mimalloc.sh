#!/usr/bin/env bash
# Build mimalloc's mimalloc-test-api (source + CMakeLists UNMODIFIED) orig + wbc-
# protected in clean W^X mode (page-isolated __wbc_enc, no RWX), then verify +
# functional golden (byte-identical test output) + strace mprotect W^X proof.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SRC="$ROOT/tests/mimalloc"
CONFIG="$ROOT/wbc/corpus_validate/mimalloc.wbc.yaml"
PLUGIN="$ROOT/wbc/pass/build/libWbcPass.so"
VENV="$ROOT/wbc/.venv/bin/python"
LD="$ROOT/wbc/corpus_validate/wbc_isolate.ld"
OPT="${OPT:-O2}"; CIPHER="${CIPHER:-aes}"
OUT="$ROOT/wbc/corpus_validate/build/mimalloc"
rm -rf "$OUT"; mkdir -p "$OUT"
RT="$OUT/wbc_rt.o"

echo "== MODE: clean W^X (page-isolated __wbc_enc via wbc_isolate.ld; strict RW->decrypt->R-X) =="
# runtime: clean W^X variant (no RWX transient)
clang -"$OPT" -fPIE -DWBC_CLEAN_WX -c "$ROOT/wbc/runtime/wbc_rt.c" -o "$RT"

CMAKE_COMMON=(-DCMAKE_C_COMPILER=clang -DMI_BUILD_TESTS=ON -DMI_BUILD_STATIC=ON
  -DMI_BUILD_SHARED=OFF -DMI_BUILD_OBJECT=OFF -DMI_OVERRIDE=OFF -DCMAKE_BUILD_TYPE=Release)

echo "== build orig (reference) =="
cmake -S "$SRC" -B "$OUT/orig" "${CMAKE_COMMON[@]}" \
  -DCMAKE_C_FLAGS="-$OPT" >/dev/null 2>&1
cmake --build "$OUT/orig" --target mimalloc-test-api -j4 >/dev/null 2>&1
cp "$(find "$OUT/orig" -name mimalloc-test-api -type f | head -1)" "$OUT/mimalloc-test-api.orig"

echo "== build prot (pass-marked + runtime, page-isolated) =="
WBC_CONFIG="$CONFIG" cmake -S "$SRC" -B "$OUT/prot" "${CMAKE_COMMON[@]}" \
  -DCMAKE_C_FLAGS="-$OPT -fpass-plugin=$PLUGIN" \
  -DCMAKE_EXE_LINKER_FLAGS="$RT -lcrypto -Wl,-T,$LD" >/dev/null 2>&1
WBC_CONFIG="$CONFIG" cmake --build "$OUT/prot" --target mimalloc-test-api -j4 >/dev/null 2>&1
cp "$(find "$OUT/prot" -name mimalloc-test-api -type f | head -1)" "$OUT/mimalloc-test-api.prot.marked"

# dump plaintext marked section, then postlink-encrypt
objcopy --dump-section __wbc_enc="$OUT/enc_plain.bin" "$OUT/mimalloc-test-api.prot.marked"
"$VENV" "$ROOT/wbc/postlink/wbc_postlink.py" \
  --config "$CONFIG" --in "$OUT/mimalloc-test-api.prot.marked" --out "$OUT/mimalloc-test-api.prot" --cipher "$CIPHER"
chmod +x "$OUT/mimalloc-test-api.prot"

echo "== acceptance checks =="
PROT="$OUT/mimalloc-test-api.prot" PLAIN="$OUT/enc_plain.bin" CONFIG="$CONFIG" ROOT="$ROOT" WORK="$OUT" \
  bash "$ROOT/wbc/corpus_validate/verify_generic.sh"; vrc=$?

echo "== functional golden (orig vs prot, same test suite) =="
o=$("$OUT/mimalloc-test-api.orig" 2>&1); orc=$?
p=$("$OUT/mimalloc-test-api.prot" 2>&1); prc=$?
grc=0
[ "$orc" = "$prc" ] || { echo "  FAIL: exit code orig=$orc prot=$prc"; grc=1; }
if [ "$o" = "$p" ]; then
  echo "  ok: output byte-identical (exit $orc)"
  echo "$p" | grep -E 'succeeded|failed' | sed 's/^/     | /'
else
  echo "  FAIL: output differs"; diff <(echo "$o") <(echo "$p") | head -20; grc=1
fi

echo "== strace mprotect W^X proof (protected binary) =="
strace -f -e trace=mprotect -o "$OUT/mprotect.log" "$OUT/mimalloc-test-api.prot" >/dev/null 2>&1 || true
# Clean W^X requires: NO single mprotect carries PROT_WRITE and PROT_EXEC together.
rwx=$(grep 'mprotect' "$OUT/mprotect.log" | grep 'PROT_WRITE' | grep 'PROT_EXEC' || true)
if [ -n "$rwx" ]; then
  echo "  FAIL: found RWX (PROT_WRITE+PROT_EXEC together):"; echo "$rwx" | sed 's/^/     | /'; grc=1
else
  echo "  ok: no mprotect carries PROT_WRITE+PROT_EXEC together (clean W^X)"
fi
# show the ctor's RW then R-X on the isolated __wbc_enc span. The lone PROT_EXEC
# mprotect is the ctor re-protecting the decrypted span; match its RW by address.
rxline=$(grep 'mprotect' "$OUT/mprotect.log" | grep 'PROT_READ|PROT_EXEC)' | tail -1 || true)
addr=$(echo "$rxline" | sed -n 's/.*mprotect(\(0x[0-9a-fA-F]*\),.*/\1/p')
rwline=$(grep "mprotect($addr," "$OUT/mprotect.log" | grep 'PROT_READ|PROT_WRITE)' | tail -1 || true)
echo "  RW  : ${rwline:-<none>}"
echo "  R-X : ${rxline:-<none>}"

echo
if [ $vrc = 0 ] && [ $grc = 0 ]; then echo "MIMALLOC: PASS"; else echo "MIMALLOC: FAIL (verify=$vrc golden=$grc)"; fi
exit $(( vrc || grc ))
