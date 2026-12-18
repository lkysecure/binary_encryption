#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>

extern unsigned char __start___wbc_enc[];
extern unsigned char __stop___wbc_enc[];

/* protected function: placed in __wbc_enc, kept out-of-line */
__attribute__((section("__wbc_enc"), noinline, used))
int secret_fn(int x) { return x * 7 + 1; }

static uintptr_t adown(uintptr_t p, uintptr_t a){ return p & ~(a-1); }
static uintptr_t aup(uintptr_t p, uintptr_t a){ return (p + a - 1) & ~(a-1); }

int main(int argc, char **argv) {
    (void)argv;
    long pg = sysconf(_SC_PAGESIZE);
    uintptr_t s = adown((uintptr_t)__start___wbc_enc, pg);
    uintptr_t e = aup((uintptr_t)__stop___wbc_enc, pg);
    if (mprotect((void*)s, e - s, PROT_READ|PROT_WRITE|PROT_EXEC) != 0) { perror("mprotect RWX"); return 2; }
    for (unsigned char *p = __start___wbc_enc; p < __stop___wbc_enc; ++p) *p ^= 0xAA;  /* decrypt */
    if (mprotect((void*)s, e - s, PROT_READ|PROT_EXEC) != 0) { perror("mprotect RX"); return 3; }
    int r = secret_fn(argc + 5);   /* argc=1 -> secret_fn(6)=43 ; argc prevents const-fold */
    printf("secret_fn(%d)=%d\n", argc + 5, r);
    return r == 43 ? 0 : 1;
}
