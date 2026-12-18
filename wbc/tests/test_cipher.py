import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "postlink"))
from cipher import xor_encrypt


def test_xor_is_bytewise():
    # key[i]=i, so data[i]^i
    assert xor_encrypt(bytes([0, 1, 2]), bytes(range(16))) == bytes([0 ^ 0, 1 ^ 1, 2 ^ 2])


def test_xor_odd_length_roundtrip():
    data = os.urandom(17)
    key = os.urandom(16)
    assert xor_encrypt(xor_encrypt(data, key), key) == data  # involution over odd length


def test_xor_matches_runtime_indexing():
    # runtime does base[i]^=key[i%16]; verify wrap at 16
    data = bytes([0] * 20)
    key = bytes(range(1, 17))  # 1..16
    out = xor_encrypt(data, key)
    assert out[16] == key[0] and out[17] == key[1]


# --- AES-128-CTR (Phase 2) ---
# KAT precomputed with: openssl enc -aes-128-ctr -K <key> -iv <iv> -nosalt
_AES_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
_AES_IV = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
_AES_PT = bytes.fromhex("7762632d6165732d6374722d4b41542121")  # 17 bytes (odd)
_AES_CT = bytes.fromhex("709c8c5980b07043f37a9c3cc5d5c6b2b3")


def test_aes_ctr_kat():
    from cipher import aes_ctr_encrypt
    assert aes_ctr_encrypt(_AES_PT, _AES_KEY, _AES_IV) == _AES_CT


def test_aes_ctr_roundtrip_odd_length():
    from cipher import aes_ctr_encrypt
    ct = aes_ctr_encrypt(_AES_PT, _AES_KEY, _AES_IV)
    assert aes_ctr_encrypt(ct, _AES_KEY, _AES_IV) == _AES_PT  # CTR is symmetric
