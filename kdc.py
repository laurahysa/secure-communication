#!/usr/bin/env python3
"""
kdc.py — Key Distribution Center
Listens on KDC_PORT.  When Alice connects and sends request(ID_A, ID_B):
  1. Generates a random 32-byte session key K_S.
  2. Sends E(K_A-KDC, K_S)          back to Alice.
  3. Sends E(K_B-KDC, K_S || ID_A)  back to Alice  (the "ticket" for Bob).
"""

import os
import json
import base64
import socket

from config      import KA_KDC, KB_KDC, KDC_HOST, KDC_PORT
from crypto_utils import aes_encrypt, send_msg, recv_msg


def handle_alice(conn: socket.socket, addr):
    print(f"\n[KDC] Connection from {addr}")

    # ── Step 1: Receive request(ID_A, ID_B) ──────────────────────────────────
    raw     = recv_msg(conn)
    request = json.loads(raw.decode())
    id_a    = request['ID_A']
    id_b    = request['ID_B']
    print(f"[KDC] Received request  →  ID_A='{id_a}'  ID_B='{id_b}'")

    # ── Step 2: Generate random session key K_S ───────────────────────────────
    ks = os.urandom(32)
    print(f"[KDC] Generated K_S     →  {ks.hex()}")

    # ── Step 3: Encrypt K_S with Alice's master key ───────────────────────────
    enc_for_alice = aes_encrypt(KA_KDC, ks)
    print(f"[KDC] E(K_A-KDC, K_S)  →  {enc_for_alice.hex()}")

    # ── Step 4: Build ticket = K_S || ID_A, encrypt with Bob's master key ─────
    ticket_plain  = ks + id_a.encode()
    enc_for_bob   = aes_encrypt(KB_KDC, ticket_plain)
    print(f"[KDC] Ticket plaintext  →  K_S || ID_A  =  {ticket_plain.hex()}")
    print(f"[KDC] E(K_B-KDC, K_S||ID_A) →  {enc_for_bob.hex()}")

    # ── Step 5: Send both blobs to Alice in one JSON message ──────────────────
    response = json.dumps({
        'enc_ks_for_alice': base64.b64encode(enc_for_alice).decode(),
        'ticket_for_bob'  : base64.b64encode(enc_for_bob).decode(),
    }).encode()

    send_msg(conn, response)
    print("[KDC] Response sent to Alice.\n")
    conn.close()


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((KDC_HOST, KDC_PORT))
        srv.listen(5)
        print(f"[KDC] Listening on {KDC_HOST}:{KDC_PORT} …")

        while True:
            conn, addr = srv.accept()
            with conn:
                handle_alice(conn, addr)


if __name__ == '__main__':
    main()
