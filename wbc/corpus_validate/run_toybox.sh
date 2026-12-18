#!/usr/bin/env bash
# Build toybox (landley/toybox, source UNMODIFIED) orig + wbc-protected in clean
# W^X page-isolation mode, then verify + functional golden across several commands.
#
# Clean W^X recipe (per task): runtime compiled -DWBC_CLEAN_WX, NO WBC_ALIGN_FUNCS,
# page-isolation via wbc_isolate.ld on the executable link.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SRC="$ROOT/tests/toybox"
CONFIG="$ROOT/wbc/corpus_validate/toybox.wbc.yaml"
PLUGIN="$ROOT/wbc/pass/build/libWbcPass.so"
VENV="$ROOT/wbc/.venv/bin/python"
LD="$ROOT/wbc/corpus_validate/wbc_isolate.ld"
CIPHER="${CIPHER:-aes}"
OUT="$ROOT/wbc/corpus_validate/build/toybox"
rm -rf "$OUT"; mkdir -p "$OUT"
RT="$OUT/wbc_rt.o"

# toybox honors CC/CFLAGS/OPTIMIZE/LDOPTIMIZE. The build compiles+links in one
# step (scripts/make.sh). Inject the pass into CFLAGS (compile; the LIBRARIES
# probe also uses CFLAGS but the config has no target funcs so the pass no-ops),
# and the runtime object + libs + ld-script into LDOPTIMIZE (final link ONLY,
# not the library-probe link). Preserve toybox's default LDOPTIMIZE flags.
LDDEFAULT="-Wl,--gc-sections -Wl,--as-needed"
LDADD="$RT -lcrypto -Wl,-T,$LD"

echo "== MODE: clean W^X (page isolation via wbc_isolate.ld; runtime -DWBC_CLEAN_WX; no WBC_ALIGN_FUNCS) =="

echo "== compile runtime (-DWBC_CLEAN_WX) =="
clang -O2 -fPIE -DWBC_CLEAN_WX -c "$ROOT/wbc/runtime/wbc_rt.c" -o "$RT"

cleanup() { ( cd "$SRC" && make clean >/dev/null 2>&1 ) || true; }
trap cleanup EXIT

echo "== build orig (reference) =="
cd "$SRC"
make distclean >/dev/null 2>&1 || make clean >/dev/null 2>&1 || true
make defconfig CC=clang >/dev/null 2>&1
make CC=clang >/dev/null 2>&1
# generated/unstripped/toybox is the linked ELF (with symbols) before strip.
cp "$SRC/generated/unstripped/toybox" "$OUT/toybox.orig"

echo "== build prot (pass-marked + runtime + ld-script) =="
make clean >/dev/null 2>&1
make defconfig CC=clang >/dev/null 2>&1
WBC_CONFIG="$CONFIG" make CC=clang \
  CFLAGS="-fpass-plugin=$PLUGIN" \
  LDOPTIMIZE="$LDDEFAULT $LDADD" >/dev/null 2>&1
cp "$SRC/generated/unstripped/toybox" "$OUT/toybox.prot.marked"
make clean >/dev/null 2>&1

echo "== dump plaintext marked section, then postlink-encrypt =="
objcopy --dump-section __wbc_enc="$OUT/enc_plain.bin" "$OUT/toybox.prot.marked"
"$VENV" "$ROOT/wbc/postlink/wbc_postlink.py" \
  --config "$CONFIG" --in "$OUT/toybox.prot.marked" --out "$OUT/toybox.prot" --cipher "$CIPHER"
chmod +x "$OUT/toybox.prot"

echo "== acceptance checks =="
PROT="$OUT/toybox.prot" PLAIN="$OUT/enc_plain.bin" CONFIG="$CONFIG" ROOT="$ROOT" WORK="$OUT" \
  bash "$ROOT/wbc/corpus_validate/verify_generic.sh"; vrc=$?

echo "== functional golden (orig vs prot, commands exercising protected funcs) =="
grc=0
gold() { # $1=label  rest=command args; stdin piped from $IN
  local label="$1"; shift
  local o oc p pc
  o=$(printf '%s' "$IN" | "$OUT/toybox.orig" "$@"); oc=$?
  p=$(printf '%s' "$IN" | "$OUT/toybox.prot" "$@"); pc=$?
  if [ "$o" = "$p" ] && [ "$oc" = "$pc" ]; then
    echo "  ok: $label — identical (exit $oc): $(printf '%s' "$o" | head -1)"
  else
    echo "  FAIL: $label differs (orig exit=$oc prot exit=$pc)"; diff <(echo "$o") <(echo "$p") || true; grc=1
  fi
}
IN="abc"            gold "sha1sum" sha1sum
IN="abc"            gold "md5sum"  md5sum
IN="abc"            gold "cksum"   cksum
IN=$'abc\ndef ghi\n' gold "wc"      wc
IN=$'banana\napple\ncherry\n' gold "sort" sort

echo "== strace mprotect (prot binary must NEVER map PROT_WRITE|PROT_EXEC together) =="
STR="$OUT/strace_mprotect.txt"
printf 'abc' | strace -f -e trace=mprotect "$OUT/toybox.prot" sha1sum >/dev/null 2>"$STR" || true
# Show the mprotect calls touching the wbc region (the W->X transition)
grep -nE 'mprotect' "$STR" | grep -E 'PROT_(WRITE|EXEC)' | head -6 || true
if grep -E 'mprotect' "$STR" | grep -qE 'PROT_WRITE\|PROT_EXEC|PROT_EXEC\|PROT_WRITE'; then
  echo "  FAIL: found simultaneous PROT_WRITE|PROT_EXEC (RWX) mapping"; grc=1
else
  echo "  ok: no simultaneous PROT_WRITE+PROT_EXEC (clean W^X)"
fi

echo
if [ $vrc = 0 ] && [ $grc = 0 ]; then echo "TOYBOX: PASS"; else echo "TOYBOX: FAIL (verify=$vrc golden=$grc)"; fi
exit $(( vrc || grc ))
