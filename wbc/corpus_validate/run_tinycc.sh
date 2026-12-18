#!/usr/bin/env bash
# Build tinycc's `tcc` (source + Makefile UNMODIFIED) orig + wbc-protected,
# then verify + functional golden (compile & run a C file via `tcc -run`).
# Clean W^X via page isolation: linker aligns __wbc_enc onto its own pages
# (wbc_isolate.ld, "section"/product way), funcs PACKED, NO WBC_ALIGN_FUNCS.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SRC="$ROOT/tests/tinycc"
CONFIG="$ROOT/wbc/corpus_validate/tinycc.wbc.yaml"
PLUGIN="$ROOT/wbc/pass/build/libWbcPass.so"
VENV="$ROOT/wbc/.venv/bin/python"
OPT="${OPT:-O2}"; CIPHER="${CIPHER:-aes}"
LD="$ROOT/wbc/corpus_validate/wbc_isolate.ld"
OUT="$ROOT/wbc/corpus_validate/build/tinycc"
rm -rf "$OUT"; mkdir -p "$OUT"
RT="$OUT/wbc_rt.o"
# tcc objects' effective flags (mirror orig: -O2 -Wdeclaration-after-statement;
# -fPIC is re-added by the Makefile's `override` for libtcc.a members).
BASEC="-$OPT -Wdeclaration-after-statement"

echo "== MODE: clean W^X SECTION (linker aligns __wbc_enc start+end to page; funcs PACKED) =="
clang -"$OPT" -fPIE -DWBC_CLEAN_WX -c "$ROOT/wbc/runtime/wbc_rt.c" -o "$RT"

# Core objects that make up tcc.o + libtcc.a (the only ones to rebuild for prot).
# libtcc1.a / runmain.o are NOT rebuilt: they are produced by running tcc itself,
# and the marked (pre-encryption) tcc cannot run (its ctor would scramble the
# still-plaintext __wbc_enc). So we keep the orig-built support libs in place.
CORE_OBJS="tcc.o libtcc.o tccpp.o tccgen.o tccdbg.o tccelf.o tccasm.o tccrun.o x86_64-gen.o x86_64-link.o i386-asm.o"

echo "== build orig (reference, full: tcc + libtcc1.a + runmain.o) =="
cd "$SRC"; make clean >/dev/null 2>&1 || true
make -j4 CC=clang CFLAGS="$BASEC" >/dev/null 2>&1
cp "$SRC/tcc" "$OUT/tcc.orig"

echo "== build prot (rebuild ONLY tcc objects+exe with pass+runtime+page-isolation ld) =="
# drop just the core objects + libtcc.a + tcc exe; keep libtcc1.a + runmain.o
( cd "$SRC" && rm -f $CORE_OBJS libtcc.a tcc )
WBC_CONFIG="$CONFIG" make -j4 CC=clang \
  CFLAGS="$BASEC -fpass-plugin=$PLUGIN" \
  LDFLAGS="$RT -lcrypto -Wl,-T,$LD" tcc >/dev/null 2>&1
cp "$SRC/tcc" "$OUT/tcc.prot.marked"

# dump plaintext marked section, then postlink-encrypt
objcopy --dump-section __wbc_enc="$OUT/enc_plain.bin" "$OUT/tcc.prot.marked"
"$VENV" "$ROOT/wbc/postlink/wbc_postlink.py" \
  --config "$CONFIG" --in "$OUT/tcc.prot.marked" --out "$OUT/tcc.prot" --cipher "$CIPHER"
chmod +x "$OUT/tcc.prot"
echo "   __wbc_enc size: $(wc -c <"$OUT/enc_plain.bin") bytes"

echo "== acceptance checks =="
PROT="$OUT/tcc.prot" PLAIN="$OUT/enc_plain.bin" CONFIG="$CONFIG" ROOT="$ROOT" WORK="$OUT" \
  bash "$ROOT/wbc/corpus_validate/verify_generic.sh"; vrc=$?

echo "== functional golden (tcc -run, orig vs prot) =="
# NB: prot build left libtcc1.a + runmain.o in $SRC; both binaries use -B$SRC.
cat > "$OUT/hello.c" <<'EOF'
#include <stdio.h>
int main(void){
  long s=0; for(int i=1;i<=100;i++) s+=(long)i*i;
  int f0=0,f1=1; for(int i=0;i<20;i++){int t=f0+f1;f0=f1;f1=t;}
  printf("sumsq=%ld fib=%d fmt=%x\n", s, f0, 0xdead);
  return 7;
}
EOF
set +e  # tcc -run propagates the program's own exit code (7); don't let errexit abort
o=$("$OUT/tcc.orig" -B "$SRC" -run "$OUT/hello.c"); orc=$?
p=$("$OUT/tcc.prot" -B "$SRC" -run "$OUT/hello.c"); prc=$?
set -e
grc=0
[ "$orc" = "$prc" ] || { echo "  FAIL: exit code orig=$orc prot=$prc"; grc=1; }
if [ "$o" = "$p" ]; then
  echo "  ok: output byte-identical (exit $orc)"; echo "$p" | sed 's/^/     | /'
else
  echo "  FAIL: output differs"; diff <(echo "$o") <(echo "$p"); grc=1
fi

echo "== strace mprotect — wbc runtime must flip the __wbc_enc page RW->RX, never RWX =="
# Derive the wbc page base (__start___wbc_enc) so we scope the check to wbc's own
# mprotect calls. NB: `tcc -run` JITs the compiled program into an RWX mmap of its
# own (present identically in tcc.orig below) — that RWX is the workload, not wbc.
lo=$(nm "$OUT/tcc.prot" | awk '$3=="__start___wbc_enc"{print $1}')
pg=$(printf '0x%x' $(( 0x$lo & ~0xfff )))
strace -f -e trace=mprotect "$OUT/tcc.prot" -B "$SRC" -run "$OUT/hello.c" >/dev/null 2>"$OUT/strace.prot.txt" || true
strace -f -e trace=mprotect "$OUT/tcc.orig" -B "$SRC" -run "$OUT/hello.c" >/dev/null 2>"$OUT/strace.orig.txt" || true
echo "  wbc page=$pg — its mprotect calls (prot):"
grep -E "mprotect\($pg" "$OUT/strace.prot.txt" | sed 's/^/     | /'
if grep -E "mprotect\($pg" "$OUT/strace.prot.txt" | grep -qE 'PROT_WRITE\|PROT_EXEC|PROT_READ\|PROT_WRITE\|PROT_EXEC'; then
  echo "  FAIL: wbc page mapped RWX"; grc=1
elif grep -qE "mprotect\($pg,[^)]*PROT_WRITE\) = 0" "$OUT/strace.prot.txt" \
  && grep -qE "mprotect\($pg,[^)]*PROT_EXEC\) = 0" "$OUT/strace.prot.txt"; then
  echo "  ok: wbc page flips RW (decrypt) then RX (execute) — clean W^X, no RWX"
else
  echo "  FAIL: expected RW->RX transition on wbc page not found"; grc=1
fi
# Show that the only RWX in the process is tcc's -run JIT, present in orig too.
rp=$(grep -cE 'PROT_WRITE\|PROT_EXEC' "$OUT/strace.prot.txt" || true)
ro=$(grep -cE 'PROT_WRITE\|PROT_EXEC' "$OUT/strace.orig.txt" || true)
echo "  note: process-wide RWX mprotect count  prot=$rp  orig=$ro  (tcc -run JIT; identical, not wbc)"

echo
if [ $vrc = 0 ] && [ $grc = 0 ]; then echo "TINYCC: PASS"; else echo "TINYCC: FAIL (verify=$vrc golden=$grc)"; fi
exit $(( vrc || grc ))
