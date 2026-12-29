"""Optional encrypted backups with the standard library only.

Construction (encrypt-then-MAC, unique salt+nonce per backup):
  key material = PBKDF2-HMAC-SHA256(MAHD_BACKUP_KEY, salt, iterations, 64)
  enc_key, mac_key = first/second 32 bytes
  keystream block i = HMAC-SHA256(enc_key, nonce || uint64be(i)); XOR
  tag = HMAC-SHA256(mac_key, header || ciphertext)
File layout: magic(8) | salt(16) | nonce(16) | iterations(uint32be) |
             ciphertext | tag(32)

Tampering or a wrong key fails tag verification before any plaintext is
returned. This exists because no crypto dependency is currently allowed;
if one becomes available, prefer a standard AEAD (e.g. Fernet/age) and
keep this reader for old backups.
"""
import hashlib
import hmac
import os
import secrets
import struct

MAGIC = b"MAHDENC1"
DEFAULT_ITERATIONS = 200_000
_HEADER_LEN = len(MAGIC) + 16 + 16 + 4
_TAG_LEN = 32


class BackupCryptoError(Exception):
    pass


def backup_key():
    return os.getenv("MAHD_BACKUP_KEY", "")


def _derive(key, salt, iterations):
    material = hashlib.pbkdf2_hmac("sha256", key.encode(), salt, iterations, dklen=64)
    return material[:32], material[32:]


def _xor_keystream(enc_key, nonce, data):
    out = bytearray(len(data))
    block_size = 32
    for offset in range(0, len(data), block_size):
        counter = offset // block_size
        stream = hmac.new(enc_key, nonce + struct.pack(">Q", counter),
                          hashlib.sha256).digest()
        chunk = data[offset:offset + block_size]
        for i, byte in enumerate(chunk):
            out[offset + i] = byte ^ stream[i]
    return bytes(out)


def encrypt_backup(plaintext: bytes, key: str, iterations=DEFAULT_ITERATIONS) -> bytes:
    if not key:
        raise BackupCryptoError("MAHD_BACKUP_KEY is not configured")
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    enc_key, mac_key = _derive(key, salt, iterations)
    header = MAGIC + salt + nonce + struct.pack(">I", iterations)
    ciphertext = _xor_keystream(enc_key, nonce, plaintext)
    tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    return header + ciphertext + tag


def decrypt_backup(blob: bytes, key: str) -> bytes:
    if not key:
        raise BackupCryptoError("MAHD_BACKUP_KEY is not configured; cannot decrypt backup")
    if len(blob) < _HEADER_LEN + _TAG_LEN or not blob.startswith(MAGIC):
        raise BackupCryptoError("Not a Mahd encrypted backup (bad magic or truncated)")
    salt = blob[8:24]
    nonce = blob[24:40]
    iterations = struct.unpack(">I", blob[40:44])[0]
    if iterations < 10_000 or iterations > 5_000_000:
        raise BackupCryptoError("Unreasonable PBKDF2 iteration count in backup header")
    ciphertext = blob[_HEADER_LEN:-_TAG_LEN]
    tag = blob[-_TAG_LEN:]
    enc_key, mac_key = _derive(key, salt, iterations)
    expected = hmac.new(mac_key, blob[:-_TAG_LEN], hashlib.sha256).digest()
    if not secrets.compare_digest(tag, expected):
        raise BackupCryptoError("Backup authentication failed: wrong key or tampered file")
    return _xor_keystream(enc_key, nonce, ciphertext)


def is_encrypted_name(filename: str) -> bool:
    return filename.endswith(".enc")
