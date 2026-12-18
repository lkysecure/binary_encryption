#include <stdio.h>
#include <string.h>
#include "../runtime/wbc_rt.h"

static int fail = 0;
#define CHECK(c) do { if(!(c)){ printf("FAIL: %s\n", #c); fail = 1; } } while(0)

int main(void) {
    unsigned char key[16], iv[16];
    for (int i = 0; i < 16; i++) { key[i] = (unsigned char)(i * 7 + 1); iv[i] = (unsigned char)(i + 3); }

    unsigned char plain[17], buf[17];
    for (int i = 0; i < 17; i++) plain[i] = (unsigned char)(i * 13 + 5);
    memcpy(buf, plain, sizeof buf);

    /* AES-CTR is symmetric: applying the same key/iv twice returns the input
     * (keystream XOR is self-inverse). This checks that property, not AES itself;
     * the cipher-specific proof is the cross-KAT in test_runtime_kat.c. */
    wbc_decrypt_region(buf, 17, key, iv);           /* first apply: keystream XOR */
    CHECK(memcmp(buf, plain, 17) != 0);             /* data changed */
    wbc_decrypt_region(buf, 17, key, iv);           /* second apply: recovers input */
    CHECK(memcmp(buf, plain, 17) == 0);             /* odd length fully recovered */

    if (!fail) printf("runtime region tests PASS\n");
    return fail;
}
