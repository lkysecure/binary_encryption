#!/usr/bin/env bash
# Build lua (source UNMODIFIED) orig + wbc-protected, then verify + functional golden.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SRC="$ROOT/tests/lua"
CONFIG="$ROOT/wbc/corpus_validate/lua.wbc.yaml"
PLUGIN="$ROOT/wbc/pass/build/libWbcPass.so"
VENV="$ROOT/wbc/.venv/bin/python"
OPT="${OPT:-O2}"; CIPHER="${CIPHER:-aes}"
# ISO mode: none | hybrid | section   (CLEAN_WX=1 kept as alias for hybrid)
ISO="${ISO:-none}"; [ "${CLEAN_WX:-0}" = 1 ] && ISO=hybrid
OUT="$ROOT/wbc/corpus_validate/build/lua"
rm -rf "$OUT"; mkdir -p "$OUT"
RT="$OUT/wbc_rt.o"
BASEC="-std=c99 -DLUA_USE_LINUX -$OPT"
RTDEF=""; LDADD=""; ALIGNF=""
case "$ISO" in
  none) echo "== MODE: none (shared page, RWX-transient ctor) ==";;
  hybrid)  RTDEF="-DWBC_CLEAN_WX"; ALIGNF="WBC_ALIGN_FUNCS=1"
           LDADD="-Wl,-T,$ROOT/wbc/corpus_validate/wbc_isolate_end.ld"
           echo "== MODE: clean W^X HYBRID (pass per-func START-align + END-pad frag; funcs page-padded) ==";;
  section) RTDEF="-DWBC_CLEAN_WX"
           LDADD="-Wl,-T,$ROOT/wbc/corpus_validate/wbc_isolate.ld"
           echo "== MODE: clean W^X SECTION (linker aligns section start+end; funcs PACKED, product way) ==";;
  *) echo "unknown ISO=$ISO"; exit 2;;
esac

clang -"$OPT" -fPIE $RTDEF -c "$ROOT/wbc/runtime/wbc_rt.c" -o "$RT"

echo "== build orig (reference) =="
cd "$SRC"; make clean >/dev/null 2>&1
make -j4 CC=clang MYCFLAGS="$BASEC" lua >/dev/null
cp lua "$OUT/lua.orig"

echo "== build prot (pass-marked + runtime) =="
make clean >/dev/null 2>&1
WBC_CONFIG="$CONFIG" $ALIGNF make -j4 CC=clang \
  MYCFLAGS="$BASEC -fpass-plugin=$PLUGIN" \
  MYLDFLAGS="-Wl,-E $LDADD" \
  MYLIBS="$RT -lcrypto -ldl" lua >/dev/null
cp lua "$OUT/lua.prot.marked"
make clean >/dev/null 2>&1

# dump plaintext marked section, then postlink-encrypt
objcopy --dump-section __wbc_enc="$OUT/enc_plain.bin" "$OUT/lua.prot.marked"
"$VENV" "$ROOT/wbc/postlink/wbc_postlink.py" \
  --config "$CONFIG" --in "$OUT/lua.prot.marked" --out "$OUT/lua.prot" --cipher "$CIPHER"
chmod +x "$OUT/lua.prot"

echo "== acceptance checks =="
PROT="$OUT/lua.prot" PLAIN="$OUT/enc_plain.bin" CONFIG="$CONFIG" ROOT="$ROOT" WORK="$OUT" \
  bash "$ROOT/wbc/corpus_validate/verify_generic.sh"; vrc=$?

echo "== functional golden (orig vs prot, same script) =="
cat > "$OUT/t.lua" <<'LUA'
local function fib(n) if n<2 then return n end return fib(n-1)+fib(n-2) end
local t={}; for i=1,1000 do t[i]=(i*2654435761)%1000003 end
local s=0; for _,v in ipairs(t) do s=s+v end
local str=""; for i=1,50 do str=str..string.char(65+(i%26)) end
print("fib", fib(28))
print("sum", s)
print("str", str:upper(), #str, str:sub(3,7))
print("fmt", string.format("%d %x %.3f", 123456, 0xdead, 3.14159))
local mt=setmetatable({}, {__index=function() return 42 end})
print("mt", mt.anything)
LUA
o=$("$OUT/lua.orig" "$OUT/t.lua"); orc=$?
p=$("$OUT/lua.prot" "$OUT/t.lua"); prc=$?
grc=0
[ "$orc" = "$prc" ] || { echo "  FAIL: exit code orig=$orc prot=$prc"; grc=1; }
if [ "$o" = "$p" ]; then
  echo "  ok: output byte-identical (exit $orc)"; echo "$p" | sed 's/^/     | /'
else
  echo "  FAIL: output differs"; diff <(echo "$o") <(echo "$p"); grc=1
fi

echo
if [ $vrc = 0 ] && [ $grc = 0 ]; then echo "LUA: PASS"; else echo "LUA: FAIL (verify=$vrc golden=$grc)"; fi
exit $(( vrc || grc ))
