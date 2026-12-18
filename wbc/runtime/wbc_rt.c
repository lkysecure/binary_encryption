#define _GNU_SOURCE
#include "wbc_rt.h"
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>

/* Boundary symbols of the protected section. Weak: a translation unit/binary
 * with no __wbc_enc leaves these NULL, and the ctor skips (B3). */
extern __attribute__((weak)) unsigned char __start___wbc_enc[];
extern __attribute__((weak)) unsigned char __stop___wbc_enc[];

/* Key material, filled in post-link. [0:16]=key, [16:32]=iv/nonce. */
__attribute__((section(".wbc_key"), used))
unsigned char __wbc_key[32] = {0};

/* Cipher: AES-128-CTR via OpenSSL EVP. CTR is a stream cipher, so decrypt == the
 * same keystream XOR and the operation is length-preserving and in-place safe.
 * Signature unchanged from the Phase 1 XOR stub (single cipher now; H4). */
void wbc_decrypt_region(unsigned char *base, size_t len,
                        const unsigned char key[16], const unsigned char iv[16]) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) _exit(126);
    if (EVP_DecryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, key, iv) != 1) {
        EVP_CIPHER_CTX_free(ctx); _exit(126);
    }
    int outl = 0;
    if (EVP_DecryptUpdate(ctx, base, &outl, base, (int)len) != 1) {
        EVP_CIPHER_CTX_free(ctx); _exit(126);
    }
    int finl = 0;
    int ok = EVP_DecryptFinal_ex(ctx, base + outl, &finl);  /* CTR: no padding, finl==0 */
    EVP_CIPHER_CTX_free(ctx);
    if (ok != 1) _exit(126);
}

/* Defense gate stub (anti-debug/integrity/env checks land here in the product).
 * 0 = proceed. */
static int wbc_defense_gate(void) { return 0; }

static uintptr_t align_down(uintptr_t p, uintptr_t a) { return p & ~(a - 1); }
static uintptr_t align_up(uintptr_t p, uintptr_t a) { return (p + a - 1) & ~(a - 1); }

/* Instruction-cache synchronization after in-place decryption.
 *
 * Correctness (not confidentiality) requirement: once the decrypted plaintext
 * instructions are in memory they must be made visible to the CPU fetch path
 * before they execute. x86/x86-64 has a coherent I-cache, so this is unnecessary
 * there and the builtin lowers to nothing. ARM/AArch64 (and other weakly-ordered
 * ISAs) have a non-coherent I-cache: without synchronization the core may fetch
 * stale bytes (the pre-decryption ciphertext) and die with SIGILL/SIGSEGV. On a
 * Raspberry Pi 4 (Cortex-A72) omitting this crashes ~95% of runs; with it, 0%.
 *
 * __builtin___clear_cache is the portable, compiler-blessed primitive: on AArch64
 * it emits the D-cache clean to PoU + I-cache invalidate + barriers (DC CVAU /
 * IC IVAU / DSB ISH / ISB), and on x86 it is a no-op -- hence safe and correct to
 * call unconditionally on every target. It must run AFTER the bytes are written
 * and BEFORE they are executed; the ctor calls it as the last step. Synchronize
 * the exact decrypted range [start, stop), not the page-rounded span. */
static void wbc_sync_icache(void *start, void *stop) {
    __builtin___clear_cache((char *)start, (char *)stop);
}

/* Single load-time constructor (B1: exactly one registration, owned by the
 * runtime, regardless of how many TUs the pass marked). Priority 101. */
__attribute__((constructor(101)))
void __wbc_ctor(void) {
    unsigned char *start = __start___wbc_enc;
    unsigned char *stop  = __stop___wbc_enc;
    if (!start || start == stop) return;            /* B3: nothing to do */
    if (wbc_defense_gate() != 0) return;            /* defense hook (no-op in PoC) */

    /* A2: force libcrypto initialization before this priority-101 ctor uses EVP,
     * so we never race libcrypto's own lazy init from an early constructor. */
    if (OPENSSL_init_crypto(0, NULL) != 1) _exit(126);

    long pg = sysconf(_SC_PAGESIZE);
    uintptr_t s = align_down((uintptr_t)start, (uintptr_t)pg);
    uintptr_t e = align_up((uintptr_t)stop,  (uintptr_t)pg);
    size_t span = (size_t)(e - s);

    /* Phase 0 finding: if __wbc_enc shares a page with bootstrap .text, RW (no X)
     * would de-exec the running code. Keep EXEC during the write (RWX-transient);
     * page isolation, when present, makes this a plain W^X transition.
     *
     * WBC_CLEAN_WX: when __wbc_enc is page-isolated from .text (no shared page),
     * the running ctor/decrypt code never lives on the pages being written, so we
     * never need EXEC during the write. Use a strict W^X sequence instead:
     *   RW (no X) -> decrypt -> R-X. W and X are never open at the same time, so
     * this loads under SELinux execmem / kernel MDWE / W^X-enforcing policies that
     * reject an RWX mprotect. Only safe with the page-isolation linker script. */
#ifdef WBC_CLEAN_WX
    if (mprotect((void *)s, span, PROT_READ | PROT_WRITE) != 0) _exit(127);
    wbc_decrypt_region(start, (size_t)(stop - start), __wbc_key, __wbc_key + 16);
    if (mprotect((void *)s, span, PROT_READ | PROT_EXEC) != 0) _exit(127);
#else
    if (mprotect((void *)s, span, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) _exit(127);
    wbc_decrypt_region(start, (size_t)(stop - start), __wbc_key, __wbc_key + 16);
    if (mprotect((void *)s, span, PROT_READ | PROT_EXEC) != 0) _exit(127);
#endif
    /* Make the freshly decrypted instructions visible to the fetch path. Required
     * for correctness on ARM/AArch64 (non-coherent I-cache); no-op on x86. */
    wbc_sync_icache(start, stop);
}
