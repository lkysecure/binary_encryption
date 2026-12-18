#!/usr/bin/env python3
"""wbc postlink: encrypt the __wbc_enc section in place and inject key/iv.

Pipeline stage 3: after the linker has produced an ELF whose protected functions
live in __wbc_enc (via the LLVM pass) and that is linked against the runtime
(which provides the .wbc_key section), this tool:
  1. validates every config-listed function actually lands in __wbc_enc,
  2. encrypts the section content with a freshly generated random key/iv,
  3. writes key(16)+iv(16) into the .wbc_key section,
  4. emits the protected ELF to --out.

PoC cipher: xor (matches the runtime XOR stub). aes is wired in Phase 2.
"""
import argparse
import os
import sys

import lief

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import load_config
from cipher import xor_encrypt, aes_ctr_encrypt

ENC_SECTION = "__wbc_enc"
KEY_SECTION = ".wbc_key"
KEY_LEN = 16
IV_LEN = 16


def _section(binary, name):
    sec = binary.get_section(name)
    if sec is None:
        raise SystemExit(f"error: section {name!r} not found (is the binary built+linked with wbc?)")
    return sec


def validate_symbols(binary, enc_sec, functions):
    """H3/H9: every requested function must physically reside in __wbc_enc."""
    lo = enc_sec.virtual_address
    hi = lo + enc_sec.size
    by_name = {}
    for sym in binary.symbols:
        if sym.name:
            by_name.setdefault(sym.name, sym)
    missing = []
    for fn in functions:
        sym = by_name.get(fn)
        if sym is None or not (lo <= sym.value < hi):
            missing.append(fn)
    if missing:
        raise SystemExit(
            f"error: these config functions are not inside {ENC_SECTION} "
            f"[0x{lo:x},0x{hi:x}): {', '.join(missing)}"
        )


def protect(config_path, in_path, out_path, cipher):
    cfg = load_config(config_path)
    binary = lief.parse(in_path)
    if binary is None:
        raise SystemExit(f"error: cannot parse ELF {in_path!r}")

    enc = _section(binary, ENC_SECTION)
    validate_symbols(binary, enc, cfg.functions)

    key = os.urandom(KEY_LEN)
    iv = os.urandom(IV_LEN)

    plain = bytes(enc.content)
    if cipher == "xor":
        enc_bytes = xor_encrypt(plain, key)
    elif cipher == "aes":
        enc_bytes = aes_ctr_encrypt(plain, key, iv)
    else:
        raise SystemExit(f"error: unknown cipher {cipher!r}")

    enc.content = list(enc_bytes)

    keysec = _section(binary, KEY_SECTION)
    if keysec.size < KEY_LEN + IV_LEN:
        raise SystemExit(f"error: {KEY_SECTION} too small ({keysec.size} < {KEY_LEN + IV_LEN})")
    blob = list(key + iv) + [0] * (keysec.size - KEY_LEN - IV_LEN)
    keysec.content = blob

    binary.write(out_path)
    os.chmod(out_path, 0o755)
    print(f"protected {len(cfg.functions)} function(s); {ENC_SECTION} "
          f"{len(plain)}B encrypted ({cipher}); key/iv injected -> {out_path}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="encrypt __wbc_enc and inject key/iv")
    ap.add_argument("--config", required=True)
    ap.add_argument("--in", dest="in_path", required=True)
    ap.add_argument("--out", dest="out_path", required=True)
    ap.add_argument("--cipher", choices=["xor", "aes"], default="xor")
    args = ap.parse_args(argv)
    protect(args.config, args.in_path, args.out_path, args.cipher)


if __name__ == "__main__":
    main()
