# crypto_utils.py — AES-256-CBC encryption/decryption, SHA-256 hashing,
#                   and length-prefixed socket send/recv helpers.

import os
import hashlib
import struct
import socket

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sym_padding


# ── AES-256-CBC ──────────────────────────────────────────────────────────────

def aes_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """
    Encrypt *plaintext* with AES-256-CBC using a random 16-byte IV.
    Returns  IV (16 bytes) || ciphertext.
    """
    if len(key) != 32:
        raise ValueError(f"Key must be 32 bytes, got {len(key)}")

    iv = os.urandom(16)

    # PKCS-7 padding to 128-bit block boundary
    padder = sym_padding.PKCS7(128).padder()
    padded_pt = padder.update(plaintext) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    enc = cipher.encryptor()
    ciphertext = enc.update(padded_pt) + enc.finalize()

    return iv + ciphertext          # prepend IV so the receiver can extract it


def aes_decrypt(key: bytes, blob: bytes) -> bytes:
    """
    Decrypt a blob produced by *aes_encrypt*  (IV || ciphertext).
    Returns the original plaintext (padding stripped).
    """
    if len(key) != 32:
        raise ValueError(f"Key must be 32 bytes, got {len(key)}")
    if len(blob) < 16:
        raise ValueError("Blob too short to contain an IV")

    iv         = blob[:16]
    ciphertext = blob[16:]

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    dec = cipher.decryptor()
    padded_pt = dec.update(ciphertext) + dec.finalize()

    unpadder = sym_padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded_pt) + unpadder.finalize()
    return plaintext


# ── SHA-256 ──────────────────────────────────────────────────────────────────

def sha256(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest of *data*."""
    return hashlib.sha256(data).digest()


# ── Socket helpers (length-prefixed framing) ─────────────────────────────────

def send_msg(sock: socket.socket, data: bytes) -> None:
    """Send *data* prefixed with a 4-byte big-endian length header."""
    header = struct.pack('>I', len(data))
    sock.sendall(header + data)


def recv_msg(sock: socket.socket) -> bytes:
    """Receive a length-prefixed message and return its payload."""
    raw_len = _recv_exact(sock, 4)
    msg_len = struct.unpack('>I', raw_len)[0]
    return _recv_exact(sock, msg_len)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly *n* bytes from *sock*, blocking until available."""
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Socket closed before all bytes were received")
        buf += chunk
    return buf
