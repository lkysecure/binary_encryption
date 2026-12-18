#!/usr/bin/env bash
# Build jq (source UNMODIFIED) orig + wbc-protected in clean W^X page-isolation mode,
# then run verify_generic + a functional golden (fixed filter+input, orig vs prot)
# + an strace mprotect audit (no PROT_WRITE|PROT_EXEC page ever).
#
# jq is autotools. We build WITHOUT oniguruma (--with-oniguruma=no): the
# vendor/oniguruma submodule is unfetched and there is no network, so regex
# builtins are unavailable, but the rest of jq (and all protected functions) build.
# A pre-generated ./configure must already exist (run `autoreconf -fi` in the
# corpus once); if it is missing this script regenerates it in-tree.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SRC="$ROOT/tests/jq"
CONFIG="$ROOT/wbc/corpus_validate/jq.wbc.yaml"
PLUGIN="$ROOT/wbc/pass/build/libWbcPass.so"
VENV="$ROOT/wbc/.venv/bin/python"
OPT="${OPT:-O2}"; CIPHER="${CIPHER:-aes}"
LD_ISO="$ROOT/wbc/corpus_validate/wbc_isolate.ld"
OUT="$ROOT/wbc/corpus_validate/build/jq"
rm -rf "$OUT"; mkdir -p "$OUT"
RT="$OUT/wbc_rt.o"

echo "== MODE: clean W^X SECTION (linker page-isolates __wbc_enc; runtime strict RW->R-X) =="

# ensure ./configure exists (autoreconf writes generated build files into the corpus)
if [ ! -x "$SRC/configure" ]; then
  echo "== autoreconf -fi (generating ./configure) =="
  ( cd "$SRC" && autoreconf -fi ) >/dev/null 2>&1
fi

# runtime object (clean W^X path)
clang -"$OPT" -fPIE -DWBC_CLEAN_WX -c "$ROOT/wbc/runtime/wbc_rt.c" -o "$RT"

build_jq() { # $1=builddir  $2=extra_CFLAGS  $3=extra_LDFLAGS  $4=WBC_CONFIG(or empty)
  local bdir="$1" xcf="$2" xldf="$3" cfg="$4"
  mkdir -p "$bdir"
  ( cd "$bdir" && WBC_CONFIG="$cfg" "$SRC/configure" \
      CC=clang CFLAGS="-$OPT $xcf" LDFLAGS="$xldf" \
      --with-oniguruma=no --disable-maintainer-mode --disable-shared ) >/dev/null 2>&1
  # generate BUILT_SOURCES first (parallel build races on src/builtin.inc otherwise)
  ( cd "$bdir" && WBC_CONFIG="$cfg" make src/builtin.inc src/config_opts.inc src/version.h ) >/dev/null 2>&1
  ( cd "$bdir" && WBC_CONFIG="$cfg" make -j4 jq ) >/dev/null 2>&1
}

echo "== build orig (reference) =="
build_jq "$OUT/orig" "" "" ""
cp "$OUT/orig/jq" "$OUT/jq.orig"

echo "== build prot (pass-marked + runtime + page-isolation ld-script) =="
build_jq "$OUT/prot" \
  "-fpass-plugin=$PLUGIN" \
  "$RT -lcrypto -ldl -Wl,-E -Wl,-T,$LD_ISO" \
  "$CONFIG"
cp "$OUT/prot/jq" "$OUT/jq.prot.marked"

# dump plaintext marked section, then postlink-encrypt
objcopy --dump-section __wbc_enc="$OUT/enc_plain.bin" "$OUT/jq.prot.marked"
"$VENV" "$ROOT/wbc/postlink/wbc_postlink.py" \
  --config "$CONFIG" --in "$OUT/jq.prot.marked" --out "$OUT/jq.prot" --cipher "$CIPHER"
chmod +x "$OUT/jq.prot"

echo "== acceptance checks =="
PROT="$OUT/jq.prot" PLAIN="$OUT/enc_plain.bin" CONFIG="$CONFIG" ROOT="$ROOT" WORK="$OUT" \
  bash "$ROOT/wbc/corpus_validate/verify_generic.sh"; vrc=$?

echo "== functional golden (orig vs prot, same filter+input) =="
FILTER='.a|add'
INPUT='{"a":[1,2,3,4,5,6,7,8,9,10]}'
o=$(printf '%s' "$INPUT" | "$OUT/jq.orig" -c "$FILTER"); orc=$?
p=$(printf '%s' "$INPUT" | "$OUT/jq.prot" -c "$FILTER"); prc=$?
grc=0
[ "$orc" = "$prc" ] || { echo "  FAIL: exit code orig=$orc prot=$prc"; grc=1; }
if [ "$o" = "$p" ]; then
  echo "  ok: output byte-identical (exit $orc): $p"
else
  echo "  FAIL: output differs"; diff <(echo "$o") <(echo "$p"); grc=1
fi

echo "== strace mprotect audit (no PROT_WRITE|PROT_EXEC together) =="
STR="$OUT/strace.prot.txt"
strace -f -e trace=mprotect -o "$STR" "$OUT/jq.prot" -c "$FILTER" <<<"$INPUT" >/dev/null 2>&1 || true
rwx=$(grep -E 'mprotect\([^)]*PROT_WRITE[^)]*PROT_EXEC|mprotect\([^)]*PROT_EXEC[^)]*PROT_WRITE' "$STR" || true)
echo "  -- mprotect calls touching the protected region (PROT_EXEC lines):"
grep -E 'PROT_EXEC' "$STR" | sed 's/^/     /' | head -6
if [ -z "$rwx" ]; then
  echo "  ok: NO mprotect with PROT_WRITE|PROT_EXEC simultaneously (clean W^X)"
else
  echo "  FAIL: found RWX mprotect:"; echo "$rwx" | sed 's/^/     /'; grc=1
fi

echo
if [ $vrc = 0 ] && [ $grc = 0 ]; then echo "JQ: PASS"; else echo "JQ: FAIL (verify=$vrc golden/strace=$grc)"; fi
exit $(( vrc || grc ))
