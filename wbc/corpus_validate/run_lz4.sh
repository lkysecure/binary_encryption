#!/usr/bin/env bash
# Build lz4 CLI (source + Makefiles UNMODIFIED) orig + wbc-protected, then verify +
# functional golden (lz4 compress/decompress round-trip). Clean W^X via page isolation:
# runtime built -DWBC_CLEAN_WX (RW->decrypt->R-X, never RWX) and the __wbc_enc section
# forced onto its own pages by wbc_isolate.ld. WBC_ALIGN_FUNCS is intentionally NOT set
# (section-level isolation: linker aligns section start+end, funcs stay PACKED).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SRC="$ROOT/tests/lz4"
PROG="$SRC/programs"
CONFIG="$ROOT/wbc/corpus_validate/lz4.wbc.yaml"
PLUGIN="$ROOT/wbc/pass/build/libWbcPass.so"
ISOLD="$ROOT/wbc/corpus_validate/wbc_isolate.ld"
VENV="$ROOT/wbc/.venv/bin/python"
OPT="${OPT:-O2}"; CIPHER="${CIPHER:-aes}"
OUT="$ROOT/wbc/corpus_validate/build/lz4"
rm -rf "$OUT"; mkdir -p "$OUT"
RT="$OUT/wbc_rt.o"

echo "== MODE: clean W^X via page isolation (wbc_isolate.ld; -DWBC_CLEAN_WX; no ALIGN_FUNCS) =="
clang -"$OPT" -fPIE -DWBC_CLEAN_WX -c "$ROOT/wbc/runtime/wbc_rt.c" -o "$RT"

echo "== build orig (reference) =="
cd "$PROG"; make clean >/dev/null 2>&1
make -j4 CC=clang CFLAGS="-$OPT" lz4 >/dev/null 2>&1
cp -L lz4 "$OUT/lz4.orig"

echo "== build prot (pass-marked + runtime + page-isolation ld) =="
make clean >/dev/null 2>&1
WBC_CONFIG="$CONFIG" make -j4 CC=clang \
  CFLAGS="-$OPT -fpass-plugin=$PLUGIN" \
  LDFLAGS="$RT -lcrypto -Wl,-T,$ISOLD" lz4 >/dev/null 2>&1
cp -L lz4 "$OUT/lz4.prot.marked"
make clean >/dev/null 2>&1

# dump plaintext marked section, then postlink-encrypt
objcopy --dump-section __wbc_enc="$OUT/enc_plain.bin" "$OUT/lz4.prot.marked"
"$VENV" "$ROOT/wbc/postlink/wbc_postlink.py" \
  --config "$CONFIG" --in "$OUT/lz4.prot.marked" --out "$OUT/lz4.prot" --cipher "$CIPHER"
chmod +x "$OUT/lz4.prot"

echo "== __wbc_enc size =="
sz=$(objcopy --dump-section __wbc_enc=/dev/stdout "$OUT/lz4.prot.marked" | wc -c)
echo "  __wbc_enc = $sz bytes"

echo "== acceptance checks =="
PROT="$OUT/lz4.prot" PLAIN="$OUT/enc_plain.bin" CONFIG="$CONFIG" ROOT="$ROOT" WORK="$OUT" \
  bash "$ROOT/wbc/corpus_validate/verify_generic.sh"; vrc=$?

echo "== functional golden (lz4 round-trip, orig vs prot) =="
# deterministic ~1MB input (xorshift, same generator as zlib runner)
"$VENV" -I -c "import sys
b=bytearray(); x=2463534242
for i in range(1_000_000):
    x^=(x<<13)&0xffffffff; x^=x>>17; x^=(x<<5)&0xffffffff
    b.append((x ^ (i*131)) & 0xff)
open(sys.argv[1],'wb').write(bytes(b))" "$OUT/input.bin"
grc=0
run_rt(){ # $1=label $2=binary
  "$2" -9 < "$OUT/input.bin" > "$OUT/$1.lz4" 2>/dev/null
  "$2" -d  < "$OUT/$1.lz4"   > "$OUT/$1.out" 2>/dev/null
  if cmp -s "$OUT/input.bin" "$OUT/$1.out"; then
    echo "  ok: $1 round-trip restores original ($(wc -c <"$OUT/$1.lz4") B compressed)"
  else echo "  FAIL: $1 round-trip corrupted"; grc=1; fi
}
run_rt orig "$OUT/lz4.orig"
run_rt prot "$OUT/lz4.prot"
if cmp -s "$OUT/orig.lz4" "$OUT/prot.lz4"; then
  echo "  ok: prot compressed output byte-identical to orig (deterministic)"
else echo "  FAIL: compressed output differs orig vs prot"; grc=1; fi

echo "== strace mprotect (confirm NO PROT_WRITE+PROT_EXEC together) =="
src=0
if command -v strace >/dev/null 2>&1; then
  strace -f -e trace=mprotect "$OUT/lz4.prot" -9 < "$OUT/input.bin" > "$OUT/strace.lz4" 2>"$OUT/mprotect.log" || true
  grep -nE 'mprotect' "$OUT/mprotect.log" | grep -E 'PROT_WRITE' | grep -E 'PROT_EXEC' > "$OUT/rwx.log" || true
  echo "  --- mprotect calls on __wbc_enc region (RW then R-X expected) ---"
  grep -E 'mprotect' "$OUT/mprotect.log" | grep -vE '\.so|ld-linux|PROT_NONE' | tail -6 | sed 's/^/     /'
  if [ -s "$OUT/rwx.log" ]; then
    echo "  FAIL: found mprotect with PROT_WRITE|PROT_EXEC together:"; sed 's/^/     /' "$OUT/rwx.log"; src=1
  else
    echo "  ok: NO mprotect call has PROT_WRITE and PROT_EXEC simultaneously (clean W^X)"
  fi
else
  echo "  (strace unavailable — skipped)"
fi

echo
if [ $vrc = 0 ] && [ $grc = 0 ] && [ $src = 0 ]; then echo "LZ4: PASS"; else echo "LZ4: FAIL (verify=$vrc golden=$grc strace=$src)"; fi
exit $(( vrc || grc || src ))
