# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`wbc` is a PoC for **binary encryption**: selected functions of a Linux x86-64 ELF
are AES-128-CTR encrypted on disk (hidden from static analysis) and decrypted into
memory only at load time, by a constructor linked into the executable. The target
program's **source and CMakeLists stay unmodified** — function selection happens in
an LLVM pass driven by a YAML config, and encryption happens post-link. The primary
target is `tests/Dhrystone/`; `tests/<name>/` (OSS sources) + `wbc/corpus_validate/`
generalize the pipeline to 9 OSS programs (cJSON, jq, lua, lz4, mimalloc, sqlite,
tinycc, toybox, zlib). All test/validation targets live under `tests/`.

Design rationale and the production carry-over list are in `wbc/README.md` and
`바이너리_암호화_기술_설계안.md` (Korean). Phase-0 spike findings that fixed the
architecture are in `wbc/spike/FINDINGS.md`. Working language of the docs/commits is Korean.

## The 4-stage pipeline (read this before changing any stage)

1. **LLVM pass** (`wbc/pass/WbcPass.cpp`) — New-PM `-fpass-plugin`. Marks only the
   functions named in the config into section `__wbc_enc` via `setSection`. It injects
   **no constructor** (the runtime owns the single ctor — do not add one here).
2. **Link** — `wbc/runtime/wbc_rt.c` is compiled separately and injected via
   `CMAKE_EXE_LINKER_FLAGS`. It provides the one `constructor(101)` ctor, the `.wbc_key`
   (32B) section, and `wbc_decrypt_region` (EVP AES-128-CTR). `-lcrypto` is required.
3. **Post-link** (`wbc/postlink/wbc_postlink.py`, LIEF + `cryptography`) — encrypts
   `__wbc_enc` with a random key/iv and writes `key(16)+iv(16)` into `.wbc_key`.
4. **Load-time decrypt** — the ctor reads boundary symbols `__start/__stop___wbc_enc`,
   `mprotect`s the region writable, AES-CTR-decrypts in place, restores `R-X`.

### Two hard constraints baked into the design
- **Config is passed by env var `WBC_CONFIG`, never `-mllvm`.** `-mllvm -wbc-config`
  fails under `-fpass-plugin` (cl::opt registration timing). The pass reads
  `getenv("WBC_CONFIG")`. Build integration is `WBC_CONFIG=... cmake/clang`.
- **Page isolation vs W^X.** If `__wbc_enc` shares a page with live `.text`, dropping
  EXEC to write would de-exec running code → segfault. Three modes exist (`ISO=` in the
  corpus run scripts):
  - `none` — shared page, ctor uses an **RWX-transient** write (keeps EXEC; weakens W^X).
  - `hybrid` — pass page-aligns each marked function (`WBC_ALIGN_FUNCS=1`) for START
    isolation, plus `wbc_isolate_end.ld` pads the END; ctor does **clean RW→R-X**.
  - `section` — linker script `wbc_isolate.ld` aligns section start+end (funcs packed);
    the "product way". Clean W^X.
  The runtime's `-DWBC_CLEAN_WX` switches the ctor between RWX-transient and strict RW.
  Clean modes require the isolation linker script; don't enable one without the other.

## Build & test commands

```bash
# Prereq: build the pass (LLVM 13; APIs are version-sensitive — OptimizationLevel is
# nested under PassBuilder, --update-section needs GNU objcopy not llvm-objcopy)
cmake -S wbc/pass -B wbc/pass/build -DLLVM_DIR=/usr/lib/llvm-13/lib/cmake/llvm
cmake --build wbc/pass/build
# Python tooling lives in a venv (not auto-created):
wbc/.venv/bin/pip install pyyaml lief cryptography pytest

# Dhrystone: build orig + protected, then verify
bash wbc/scripts/build_and_protect.sh    # env: OPT (default O2), CIPHER (default aes)
bash wbc/tests/golden_test.sh            # orig vs protected: identical output + exit
bash wbc/scripts/verify.sh               # byte-recovery, relocation, symbol layout, page sharing

# Corpus targets (source + CMakeLists unmodified): one script each
ISO=hybrid bash wbc/corpus_validate/run_zlib.sh   # ISO: none | hybrid | section

# Unit tests
wbc/.venv/bin/python -m pytest wbc/tests/ -q   # config + cipher (AES KAT)
wbc/.venv/bin/python -m pytest wbc/tests/test_cipher.py -q   # a single file
bash wbc/tests/run_c_tests.sh                  # pyca<->EVP cross-KAT, region involution
bash wbc/tests/pass_smoke.sh                   # pass marks functions, injects no ctor
```

## Acceptance criterion: byte recovery, not disassembly

Correctness of protection is proven by **`decrypt(ciphertext, key/iv) == the plaintext
marked bytes`** (dumped before encryption), not by diffing disassembly. `verify_generic.sh`
(corpus) and `verify.sh` (Dhrystone) encode this. When changing cipher/postlink/runtime,
keep the plaintext `__wbc_enc` dump (`enc_plain.bin`) as the reference.

## Known limits (PoC scope — don't "fix" these without checking README §한계)

- **Key is embedded in plaintext** in `.wbc_key`. This validates the mechanism only;
  real goal-② needs white-box AES (Chow WB-AES + external encodings). Not a bug.
- **Inlining (H1):** at `-O2`, functions inlined into callers leave a plaintext copy;
  only out-of-line symbols are protectable. The Dhrystone config omits `Proc_1..5` for
  this reason. `verify.sh` reports each target's `__wbc_enc` membership.
- **Arch:** x86-64 is the primary target; **AArch64/ARMv8 is validated** (Raspberry Pi 4,
  clang/LLVM 19 — full pipeline + golden + verify + unit tests pass). ARM has a
  non-coherent I-cache, so the runtime ctor **must** invalidate it after decrypt
  (`__builtin___clear_cache`; a no-op on x86). Removing that flush SIGILLs ~95% of runs.
  ARM32/Thumb and PAC/BTI hardening are not yet validated.
- **`mprotect(+X)`** may be rejected under SELinux execmem / MDWE — real deployment
  targets need re-validation.
