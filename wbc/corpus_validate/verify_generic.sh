#!/usr/bin/env bash
# Generalized wbc acceptance checks for an arbitrary protected ELF executable.
# Same criteria as wbc/scripts/verify.sh (built for Dhrystone), but parameterized
# so it works on any corpus target.
#
# Required env:
#   PROT    protected executable (post wbc_postlink)
#   PLAIN   marked __wbc_enc bytes dumped BEFORE encryption (plaintext reference)
#   CONFIG  wbc.yaml used (for the function list)
#   ROOT    repo root (to locate the venv python + postlink/config.py)
# Optional:
#   WORK    scratch dir for dumped sections (default: dir of PROT)
set -uo pipefail
: "${PROT:?}"; : "${PLAIN:?}"; : "${CONFIG:?}"; : "${ROOT:?}"
PY="$ROOT/wbc/.venv/bin/python"
WORK="${WORK:-$(dirname "$PROT")}"
fail=0

[ -x "$PROT" ] && [ -f "$PLAIN" ] || { echo "  FAIL: PROT or PLAIN missing"; exit 1; }

funcs=$("$PY" -c "import sys;sys.path.insert(0,'$ROOT/wbc/postlink');from config import load_config;print(' '.join(load_config('$CONFIG').functions))")

# --- 1) byte recovery: decrypt(prot __wbc_enc, key/iv) == plaintext marked bytes
objcopy --dump-section __wbc_enc="$WORK/enc_prot.bin" "$PROT"
objcopy --dump-section .wbc_key="$WORK/key.bin" "$PROT"
"$PY" -I - "$WORK/enc_prot.bin" "$WORK/key.bin" "$PLAIN" <<'PYEOF'
import sys
enc=open(sys.argv[1],'rb').read(); kb=open(sys.argv[2],'rb').read()
key=kb[:16]; iv=kb[16:32]; plain=open(sys.argv[3],'rb').read()
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
d=Cipher(algorithms.AES(key),modes.CTR(iv)).decryptor()
sys.exit(0 if d.update(enc)+d.finalize()==plain else 1)
PYEOF
[ $? -eq 0 ] && echo "  ok: byte-recovery — decrypt(ciphertext,key)==original marked bytes" \
             || { echo "  FAIL: byte-recovery mismatch"; fail=1; }

cmp -s "$WORK/enc_prot.bin" "$PLAIN" \
  && { echo "  FAIL: __wbc_enc not encrypted (==plaintext)"; fail=1; } \
  || echo "  ok: __wbc_enc on disk is ciphertext (differs from plaintext)"

# --- symbol bounds
lo=$(nm "$PROT" | awk '$3=="__start___wbc_enc"{print $1}')
hi=$(nm "$PROT" | awk '$3=="__stop___wbc_enc"{print $1}')
[ -n "$lo" ] && [ -n "$hi" ] || { echo "  FAIL: boundary symbols missing"; fail=1; lo=0;hi=0; }

# --- 2) relocation range: no relocation targets inside [lo,hi)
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
[ $? -eq 0 ] && echo "  ok: no relocations inside __wbc_enc [$lo,$hi)" || fail=1

# --- 3) symbol placement: each config func inside __wbc_enc, none left in .text
for fn in $funcs; do
  a=$(nm "$PROT" | awk -v f="$fn" '$3==f{print $1}' | head -1)
  if [ -z "$a" ]; then echo "  FAIL: $fn absent (inlined/not linked?)"; fail=1; continue; fi
  "$PY" -I -c "import sys;a=int('$a',16);lo=int('$lo',16);hi=int('$hi',16);sys.exit(0 if lo<=a<hi else 1)" \
    && echo "  ok: $fn in __wbc_enc" || { echo "  FAIL: $fn not in __wbc_enc"; fail=1; }
done

# --- 4) page-sharing note (RWX-transient ctor requirement indicator)
"$PY" -I - "$PROT" "$lo" "$hi" <<'PYEOF'
import sys,subprocess
prot,lo,hi=sys.argv[1],int(sys.argv[2],16),int(sys.argv[3],16)
out=subprocess.run(["readelf","-SW",prot],capture_output=True,text=True).stdout
tx=None
for line in out.splitlines():
    if "] .text" in line:
        parts=line.split(); i=parts.index(".text")
        addr=int(parts[i+2],16); size=int(parts[i+4],16); tx=(addr,addr+size)
P=0x1000
pr=lambda a,b:(a&~(P-1),((b+P-1)&~(P-1)))
el=pr(lo,hi)
if tx:
    tl=pr(*tx); ov=not(el[1]<=tl[0] or tl[1]<=el[0])
    print(f"  note: __wbc_enc page {hex(el[0])}-{hex(el[1])}, .text {hex(tl[0])}-{hex(tl[1])} -> "
          +("SHARED (RWX-transient ctor; handled)" if ov else "ISOLATED (clean W^X)"))
PYEOF

# --- aux: entropy indicator
"$PY" -I - "$WORK/enc_prot.bin" "$PLAIN" <<'PYEOF'
import sys,math,collections
def H(b):
    if not b: return 0.0
    c=collections.Counter(b); n=len(b)
    return -sum(v/n*math.log2(v/n) for v in c.values())
enc=open(sys.argv[1],'rb').read(); plain=open(sys.argv[2],'rb').read()
print(f"  note: entropy bits/byte  plaintext={H(plain):.2f}  ciphertext={H(enc):.2f} (of 8.0)")
PYEOF

exit $fail
