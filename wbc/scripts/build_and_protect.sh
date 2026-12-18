#!/usr/bin/env bash
# Build Dhrystone (source UNMODIFIED) two ways and protect the second:
#   build/orig  : plain reference build
#   build/prot  : LLVM-pass build (marks wbc.yaml functions into __wbc_enc),
#                 linked against the runtime, then postlink-encrypted.
# Config is delivered to the pass via WBC_CONFIG env (Phase 0 ruling; -mllvm fails
# with -fpass-plugin). Runtime object is injected via EXE_LINKER_FLAGS; its weak
# boundary refs keep CMake probes linkable (B3).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OPT="${OPT:-O2}"
CIPHER="${CIPHER:-aes}"
SRC="$ROOT/tests/Dhrystone"
PLUGIN="$ROOT/wbc/pass/build/libWbcPass.so"
CONFIG="$ROOT/wbc/config/wbc.yaml"
VENV="$ROOT/wbc/.venv/bin/python"
B="$ROOT/wbc/build"

[ -f "$PLUGIN" ] || { echo "build the pass first: cmake --build wbc/pass/build"; exit 1; }
rm -rf "$B"; mkdir -p "$B"

# runtime object (PIE, self-contained; safe to put in probe link lines)
clang -"$OPT" -fPIE -c "$ROOT/wbc/runtime/wbc_rt.c" -o "$B/wbc_rt.o"

echo "== build/orig (reference, no protection) =="
cmake -S "$SRC" -B "$B/orig" -DCMAKE_C_COMPILER=clang -DCMAKE_C_FLAGS="-$OPT" >/dev/null
cmake --build "$B/orig" >/dev/null

echo "== build/prot (pass-marked + runtime) =="
WBC_CONFIG="$CONFIG" cmake -S "$SRC" -B "$B/prot" \
  -DCMAKE_C_COMPILER=clang -DCMAKE_C_FLAGS="-$OPT -fpass-plugin=$PLUGIN" \
  -DCMAKE_EXE_LINKER_FLAGS="$B/wbc_rt.o -lcrypto" >/dev/null
WBC_CONFIG="$CONFIG" cmake --build "$B/prot" >/dev/null

# save the marked (plaintext) __wbc_enc for the byte-recovery check in verify.sh
objcopy --dump-section __wbc_enc="$B/enc_plain.bin" "$B/prot/Dhrystone"

echo "== postlink: encrypt __wbc_enc, inject key/iv ($CIPHER) =="
"$VENV" "$ROOT/wbc/postlink/wbc_postlink.py" \
  --config "$CONFIG" --in "$B/prot/Dhrystone" --out "$B/prot/Dhrystone.prot" --cipher "$CIPHER"

echo "built: $B/orig/Dhrystone  and  $B/prot/Dhrystone.prot"
