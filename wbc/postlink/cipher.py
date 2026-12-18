"""Ciphers for the postlink tool. Phase 1 = XOR (matches runtime). Phase 2 adds AES-CTR."""


def xor_encrypt(data: bytes, key: bytes) -> bytes:
    """Involutive XOR keystream: out[i] = data[i] ^ key[i % len(key)].
    Mirrors the runtime's wbc_decrypt_region (key[i % 16])."""
    if not key:
        raise ValueError("key must be non-empty")
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def aes_ctr_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    """AES-128-CTR (pyca/OpenSSL). CTR is symmetric: same call encrypts and
    decrypts. `iv` is the 16-byte initial counter block (matches EVP_aes_128_ctr
    and the runtime). Mirrors the C runtime's wbc_decrypt_region AES path."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    if len(iv) != 16:
        raise ValueError("CTR iv must be 16 bytes")
    enc = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return enc.update(data) + enc.finalize()
