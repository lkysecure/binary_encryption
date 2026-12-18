#ifndef WBC_RT_H
#define WBC_RT_H
#include <stddef.h>

/* Decrypt `len` bytes at `base` in place with AES-128-CTR (OpenSSL EVP).
 * `key` is the 16-byte AES key; `iv` is the 16-byte initial counter block.
 * CTR is a stream cipher, so this call is length-preserving and in-place safe. */
void wbc_decrypt_region(unsigned char *base, size_t len,
                        const unsigned char key[16], const unsigned char iv[16]);

#endif /* WBC_RT_H */
