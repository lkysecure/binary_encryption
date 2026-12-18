#!/usr/bin/env bash
# Phase 0 spike reproduction. Exits 0 iff existential test + ctor-single + config-delivery pass.
set -euo pipefail
cd "$(dirname "$0")"
fail=0

echo "== [1] existential: encrypt __wbc_enc on disk, runtime decrypts & executes =="
clang -O2 -fPIE -pie -o self_decrypt self_decrypt.c
objcopy --dump-section __wbc_enc=enc.bin self_decrypt
python3 -I -c "d=bytearray(open('enc.bin','rb').read()); [d.__setitem__(i,d[i]^0xAA) for i in range(len(d))]; open('enc.bin','wb').write(d)"
objcopy --update-section __wbc_enc=enc.bin self_decrypt
out=$(./self_decrypt); rc=$?
[ "$rc" = 0 ] && echo "$out" | grep -q "=43" && echo "  PASS ($out)" || { echo "  FAIL (rc=$rc out=$out)"; fail=1; }

echo "== [2] LLVM plugin: build + config via WBC_CONFIG env =="
clang++ $(llvm-config --cxxflags) -shared -fPIC TrivialPass.cpp -o libTrivialPass.so
WBC_CONFIG=/tmp/spike.yaml clang -O2 -fPIE -fpass-plugin=./libTrivialPass.so -c two_tu_a.c -o a.o 2> plog
grep -q "WBC_CONFIG=/tmp/spike.yaml" plog && echo "  PASS (config delivered via env)" || { echo "  FAIL (config not delivered)"; fail=1; }

echo "== [3] ctor single registration over 2 marked TUs =="
WBC_CONFIG=x clang -O2 -fPIE -fpass-plugin=./libTrivialPass.so -c two_tu_b.c -o b.o 2>/dev/null
clang -O2 -fPIE -c rt_stub.c -o rt.o; clang -O2 -fPIE -c main_stub.c -o m.o
clang -O2 -fPIE -pie a.o b.o rt.o m.o -o two_tu
./two_tu 2>ctor.err >/dev/null
n=$(grep -c "ctor fired" ctor.err)
[ "$n" = 1 ] && echo "  PASS (ctor fired exactly once)" || { echo "  FAIL (ctor fired $n times)"; fail=1; }

echo "== [4] Pass EP fires at -O0/-O1/-O2 =="
for O in O0 O1 O2; do
  clang -$O -fpass-plugin=./libTrivialPass.so -c two_tu_a.c -o /tmp/sp_$O.o 2>/dev/null
  llvm-objdump -h /tmp/sp_$O.o | grep -q __wbc_enc || { echo "  FAIL (-$O no __wbc_enc)"; fail=1; }
done
[ "$fail" = 0 ] && echo "  PASS (all -O)"

echo; [ "$fail" = 0 ] && echo "SPIKE: GO (all checks pass)" || echo "SPIKE: NO-GO"
exit $fail
