#!/usr/bin/env bash
# Acceptance checks for the protected Dhrystone (strong criteria, not disasm-diff).
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
B="$ROOT/wbc/build"
PROT="$B/prot/Dhrystone.prot"
PLAIN="$B/enc_plain.bin"           # marked __wbc_enc bytes BEFORE encryption
CONFIG="$ROOT/wbc/config/wbc.yaml"
PY="$ROOT/wbc/.venv/bin/python"
fail=0

[ -x "$PROT" ] && [ -f "$PLAIN" ] || { echo "FAIL: run build_and_protect.sh first"; exit 1; }

funcs=$("$PY" -c "import sys;sys.path.insert(0,'$ROOT/wbc/postlink');from config import load_config;print(' '.join(load_config('$CONFIG').functions))")

# --- 1) byte recovery (H2): decrypt(prot __wbc_enc, key/iv) == plaintext marked bytes
objcopy --dump-section __wbc_enc="$B/enc_prot.bin" "$PROT"
objcopy --dump-section .wbc_key="$B/key.bin" "$PROT"
"$PY" -I - "$B/enc_prot.bin" "$B/key.bin" "$PLAIN" <<'PYEOF'
import sys
enc=open(sys.argv[1],'rb').read(); key=open(sys.argv[2],'rb').read()[:16]; plain=open(sys.argv[3],'rb').read()
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
iv=open(sys.argv[2],'rb').read()[16:32]
d=Cipher(algorithms.AES(key),modes.CTR(iv)).decryptor()
dec=d.update(enc)+d.finalize()
sys.exit(0 if dec==plain else 1)
PYEOF
if [ $? -eq 0 ]; then echo "  ok: byte-recovery — decrypt(ciphertext,key)==original marked bytes (H2)"; else echo "  FAIL: byte-recovery mismatch"; fail=1; fi

# ciphertext must actually differ from plaintext (it is encrypted)
cmp -s "$B/enc_prot.bin" "$PLAIN" && { echo "  FAIL: __wbc_enc not encrypted (==plaintext)"; fail=1; } || echo "  ok: __wbc_enc on disk is ciphertext (differs from plaintext)"

# --- symbol bounds
lo=$(nm "$PROT" | awk '$3=="__start___wbc_enc"{print $1}')
hi=$(nm "$PROT" | awk '$3=="__stop___wbc_enc"{print $1}')
[ -n "$lo" ] && [ -n "$hi" ] || { echo "  FAIL: boundary symbols missing"; fail=1; lo=0;hi=0; }

# --- 2) relocation range (#3): no dynamic relocation targets inside [lo,hi)
"$PY" -I - "$PROT" "$lo" "$hi" <<'PYEOF'
import sys,subprocess
prot,lo,hi=sys.argv[1],int(sys.argv[2],16),int(sys.argv[3],16)
out=subprocess.run(["readelf","-rW",prot],capture_output=True,text=True).stdout
bad=[]
for line in out.splitlines():
    p=line.split()
    if not p: continue
    try: off=int(p[0],16)
    except ValueError: continue
    if lo<=off<hi: bad.append(line.strip())
if bad:
    print("  FAIL: relocations inside __wbc_enc:"); [print("   ",b) for b in bad[:5]]; sys.exit(1)
sys.exit(0)
PYEOF
[ $? -eq 0 ] && echo "  ok: no relocations inside __wbc_enc [$lo,$hi) (#3)" || fail=1

# --- 3) symbol placement (H3): each config func inside __wbc_enc, none in .text
for fn in $funcs; do
  a=$(nm "$PROT" | awk -v f="$fn" '$3==f{print $1}')
  if [ -z "$a" ]; then echo "  FAIL: $fn absent (inlined?)"; fail=1; continue; fi
  "$PY" -I -c "import sys;a=int('$a',16);lo=int('$lo',16);hi=int('$hi',16);sys.exit(0 if lo<=a<hi else 1)" \
    && echo "  ok: $fn in __wbc_enc (H3)" || { echo "  FAIL: $fn not in __wbc_enc"; fail=1; }
done

# --- 4) page-sharing (Phase 0): is __wbc_enc on a page shared with .text?
"$PY" -I - "$PROT" "$lo" "$hi" <<'PYEOF'
import sys,subprocess
prot,lo,hi=sys.argv[1],int(sys.argv[2],16),int(sys.argv[3],16)
out=subprocess.run(["readelf","-SW",prot],capture_output=True,text=True).stdout
tx=None
for line in out.splitlines():
    if "] .text" in line:
        parts=line.split()
        i=parts.index(".text"); addr=int(parts[i+2],16); size=int(parts[i+4],16)
        tx=(addr,addr+size)
PAGE=0x1000
def pr(a,b): return (a& ~(PAGE-1), ((b+PAGE-1)&~(PAGE-1)))
el=pr(lo,hi)
if tx:
    tl=pr(*tx)
    overlap = not (el[1]<=tl[0] or tl[1]<=el[0])
    print(f"  note: __wbc_enc page-range {hex(el[0])}-{hex(el[1])}, .text {hex(tl[0])}-{hex(tl[1])} -> "
          + ("SHARED (RWX-transient ctor required; handled)" if overlap else "ISOLATED (clean W^X)"))
PYEOF

# --- auxiliary: Shannon entropy of the ciphertext (indicator only, not a gate)
"$PY" -I - "$B/enc_prot.bin" "$PLAIN" <<'PYEOF'
import sys,math,collections
def H(b):
    if not b: return 0.0
    c=collections.Counter(b); n=len(b)
    return -sum(v/n*math.log2(v/n) for v in c.values())
enc=open(sys.argv[1],'rb').read(); plain=open(sys.argv[2],'rb').read()
print(f"  note: entropy bits/byte  plaintext={H(plain):.2f}  ciphertext={H(enc):.2f} (of 8.0; aux indicator)")
PYEOF

[ "$fail" = 0 ] && echo "VERIFY: PASS" || echo "VERIFY: FAIL"
exit $fail
