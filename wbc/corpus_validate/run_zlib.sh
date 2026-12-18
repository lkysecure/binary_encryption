#!/usr/bin/env bash
# Build zlib's minigzipstatic (source + CMakeLists UNMODIFIED) orig + wbc-protected,
# then verify + functional golden (gzip round-trip).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SRC="$ROOT/tests/zlib"
CONFIG="$ROOT/wbc/corpus_validate/zlib.wbc.yaml"
PLUGIN="$ROOT/wbc/pass/build/libWbcPass.so"
VENV="$ROOT/wbc/.venv/bin/python"
OPT="${OPT:-O2}"; CIPHER="${CIPHER:-aes}"
# ISO mode: none | hybrid | section   (CLEAN_WX=1 kept as alias for hybrid)
ISO="${ISO:-none}"; [ "${CLEAN_WX:-0}" = 1 ] && ISO=hybrid
OUT="$ROOT/wbc/corpus_validate/build/zlib"
rm -rf "$OUT"; mkdir -p "$OUT"
RT="$OUT/wbc_rt.o"
RTDEF=""; LDADD=""; ALIGNF=""
case "$ISO" in
  none) echo "== MODE: none (shared page, RWX-transient ctor) ==";;
  hybrid)  RTDEF="-DWBC_CLEAN_WX"; ALIGNF="WBC_ALIGN_FUNCS=1"
           LDADD=" -Wl,-T,$ROOT/wbc/corpus_validate/wbc_isolate_end.ld"
           echo "== MODE: clean W^X HYBRID (pass per-func START-align + END-pad frag; funcs page-padded) ==";;
  section) RTDEF="-DWBC_CLEAN_WX"
           LDADD=" -Wl,-T,$ROOT/wbc/corpus_validate/wbc_isolate.ld"
           echo "== MODE: clean W^X SECTION (linker aligns section start+end; funcs PACKED, product way) ==";;
  *) echo "unknown ISO=$ISO"; exit 2;;
esac
clang -"$OPT" -fPIE $RTDEF -c "$ROOT/wbc/runtime/wbc_rt.c" -o "$RT"

echo "== build orig (reference) =="
cmake -S "$SRC" -B "$OUT/orig" -DCMAKE_C_COMPILER=clang -DCMAKE_C_FLAGS="-$OPT" \
  -DCMAKE_BUILD_TYPE=Release >/dev/null 2>&1
cmake --build "$OUT/orig" --target minigzipstatic -j4 >/dev/null 2>&1
cp "$(find "$OUT/orig" -name minigzipstatic -type f | head -1)" "$OUT/minigzip.orig"

echo "== build prot (pass-marked + runtime) =="
WBC_CONFIG="$CONFIG" cmake -S "$SRC" -B "$OUT/prot" \
  -DCMAKE_C_COMPILER=clang -DCMAKE_C_FLAGS="-$OPT -fpass-plugin=$PLUGIN" \
  -DCMAKE_EXE_LINKER_FLAGS="$RT -lcrypto$LDADD" \
  -DCMAKE_BUILD_TYPE=Release >/dev/null 2>&1
WBC_CONFIG="$CONFIG" $ALIGNF cmake --build "$OUT/prot" --target minigzipstatic -j4 >/dev/null 2>&1
cp "$(find "$OUT/prot" -name minigzipstatic -type f | head -1)" "$OUT/minigzip.prot.marked"

objcopy --dump-section __wbc_enc="$OUT/enc_plain.bin" "$OUT/minigzip.prot.marked"
"$VENV" "$ROOT/wbc/postlink/wbc_postlink.py" \
  --config "$CONFIG" --in "$OUT/minigzip.prot.marked" --out "$OUT/minigzip.prot" --cipher "$CIPHER"
chmod +x "$OUT/minigzip.prot"

echo "== acceptance checks =="
PROT="$OUT/minigzip.prot" PLAIN="$OUT/enc_plain.bin" CONFIG="$CONFIG" ROOT="$ROOT" WORK="$OUT" \
  bash "$ROOT/wbc/corpus_validate/verify_generic.sh"; vrc=$?

echo "== functional golden (gzip round-trip, orig vs prot) =="
# deterministic ~1MB input
"$VENV" -I -c "import sys;
b=bytearray();
x=2463534242
for i in range(1_000_000):
    x^= (x<<13)&0xffffffff; x^=x>>17; x^=(x<<5)&0xffffffff
    b.append((x ^ (i*131)) & 0xff)
open(sys.argv[1],'wb').write(bytes(b))" "$OUT/input.bin"
grc=0
run_rt(){ # $1=binary label $2=path
  "$2" -9 < "$OUT/input.bin" > "$OUT/$1.gz" 2>/dev/null
  "$2" -d  < "$OUT/$1.gz"    > "$OUT/$1.out" 2>/dev/null
  if cmp -s "$OUT/input.bin" "$OUT/$1.out"; then echo "  ok: $1 round-trip restores original ($(wc -c <"$OUT/$1.gz") B compressed)";
  else echo "  FAIL: $1 round-trip corrupted"; grc=1; fi
}
run_rt orig "$OUT/minigzip.orig"
run_rt prot "$OUT/minigzip.prot"
if cmp -s "$OUT/orig.gz" "$OUT/prot.gz"; then echo "  ok: prot compressed output byte-identical to orig (deterministic)";
else echo "  FAIL: compressed output differs orig vs prot"; grc=1; fi

echo
if [ $vrc = 0 ] && [ $grc = 0 ]; then echo "ZLIB: PASS"; else echo "ZLIB: FAIL (verify=$vrc golden=$grc)"; fi
exit $(( vrc || grc ))
