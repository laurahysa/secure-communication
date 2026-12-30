#!/usr/bin/env python3
"""
bob.py — Bob (Receiver)
Listens on BOB_PORT.  Expects two messages from Alice:
  1. E(K_B-KDC, K_S || ID_A)   — the ticket from KDC (forwarded by Alice).
  2. E(K_S, M || H(M))          — the actual encrypted message.

Bob:
  a. Decrypts the ticket with K_B-KDC to recover K_S and ID_A.
  b. Decrypts the message with K_S to recover M and H(M).
  c. Re-computes H(M) locally and compares — prints "OK" or "VERIFICATION FAILED".

Run with:
    python bob.py           — normal mode
    python bob.py --tamper  — flip one bit in received H(M) to test integrity check
"""

import sys
import json
import base64
import socket

from config       import KB_KDC, BOB_HOST, BOB_PORT
from crypto_utils import aes_decrypt, sha256, send_msg, recv_msg


HASH_LEN = 32   # SHA-256 produces 32 bytes


def handle_alice(conn: socket.socket, addr, tamper: bool):
    print(f"\n[Bob] Connection from {addr}")

    # ── Message 1: Receive ticket E(K_B-KDC, K_S || ID_A) ────────────────────
    ticket_blob = recv_msg(conn)
    print(f"[Bob] Received ticket (ciphertext) →  {ticket_blob.hex()}")

    ticket_plain = aes_decrypt(KB_KDC, ticket_blob)
    ks   = ticket_plain[:32]
    id_a = ticket_plain[32:].decode()
    print(f"[Bob] Decrypted ticket  →  K_S={ks.hex()}  |  ID_A='{id_a}'")

    # ── Message 2: Receive E(K_S, M || H(M)) ──────────────────────────────────
    msg_blob = recv_msg(conn)
    print(f"[Bob] Received message (ciphertext) →  {msg_blob.hex()}")

    msg_plain = aes_decrypt(ks, msg_blob)
    m          = msg_plain[:-HASH_LEN]
    received_h = bytearray(msg_plain[-HASH_LEN:])

    # ── Optional tamper: flip bit 0 of the first hash byte ───────────────────
    if tamper:
        received_h[0] ^= 0x01
        print("[Bob] *** TAMPER MODE: flipped 1 bit in received H(M) ***")

    print(f"[Bob] Decrypted M       →  {m.decode()!r}")
    print(f"[Bob] Received  H(M)    →  {bytes(received_h).hex()}")

    # ── Integrity check ───────────────────────────────────────────────────────
    computed_h = sha256(m)
    print(f"[Bob] Computed  H(M)    →  {computed_h.hex()}")

    if computed_h == bytes(received_h):
        print("[Bob] ✔  Integrity check PASSED — message is authentic.")
    else:
        print("[Bob] ✘  VERIFICATION FAILED — hash mismatch! Message may be tampered.")

    conn.close()


def main():
    tamper = '--tamper' in sys.argv

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((BOB_HOST, BOB_PORT))
        srv.listen(5)
        mode = "TAMPER" if tamper else "normal"
        print(f"[Bob] Listening on {BOB_HOST}:{BOB_PORT}  (mode: {mode}) …")

        while True:
            conn, addr = srv.accept()
            with conn:
                handle_alice(conn, addr, tamper)


if __name__ == '__main__':
    main()
