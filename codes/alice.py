#!/usr/bin/env python3
"""
alice.py — Alice (Sender)
Full workflow:
  1. Connects to KDC, sends request(ID_A, ID_B).
  2. Receives E(K_A-KDC, K_S) and the ticket E(K_B-KDC, K_S||ID_A) from KDC.
  3. Decrypts E(K_A-KDC, K_S) to recover K_S.
  4. Connects to Bob:
       a. Forwards the ticket E(K_B-KDC, K_S||ID_A).
       b. Sends E(K_S, M || H(M)).

Run with:
    python alice.py           — normal mode
    python alice.py --tamper  — flip 1 bit in H(M) before sending (integrity test)
"""

import sys
import json
import base64
import socket

from config       import KA_KDC, ID_A, ID_B, MESSAGE
from config       import KDC_HOST, KDC_PORT, BOB_HOST, BOB_PORT
from crypto_utils import aes_encrypt, aes_decrypt, sha256, send_msg, recv_msg


def run(tamper: bool = False):
    m_bytes = MESSAGE.encode()

    # ════════════════════════════════════════════════════════════════════════
    # PHASE 1 — Talk to KDC
    # ════════════════════════════════════════════════════════════════════════
    print("\n[Alice] ── Contacting KDC ──────────────────────────────────────")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((KDC_HOST, KDC_PORT))

        # Step 1: Send request(ID_A, ID_B)
        request = json.dumps({'ID_A': ID_A, 'ID_B': ID_B}).encode()
        send_msg(s, request)
        print(f"[Alice] Sent request    →  ID_A='{ID_A}'  ID_B='{ID_B}'")

        # Step 2: Receive response from KDC
        raw      = recv_msg(s)
        response = json.loads(raw.decode())

    enc_ks_for_alice = base64.b64decode(response['enc_ks_for_alice'])
    ticket_for_bob   = base64.b64decode(response['ticket_for_bob'])

    print(f"[Alice] E(K_A-KDC, K_S) →  {enc_ks_for_alice.hex()}")
    print(f"[Alice] Ticket for Bob   →  {ticket_for_bob.hex()}")

    # Step 3: Decrypt K_S with Alice's master key
    ks = aes_decrypt(KA_KDC, enc_ks_for_alice)
    print(f"[Alice] Decrypted K_S    →  {ks.hex()}")

    # ════════════════════════════════════════════════════════════════════════
    # PHASE 2 — Talk to Bob
    # ════════════════════════════════════════════════════════════════════════
    print("\n[Alice] ── Contacting Bob ───────────────────────────────────────")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((BOB_HOST, BOB_PORT))

        # Step 4a: Forward ticket E(K_B-KDC, K_S || ID_A) to Bob
        send_msg(s, ticket_for_bob)
        print(f"[Alice] Forwarded ticket to Bob  →  {ticket_for_bob.hex()}")

        # Step 4b: Build M || H(M), encrypt with K_S, send to Bob
        h_m = sha256(m_bytes)
        if tamper:
            h_m_send = bytearray(h_m)
            h_m_send[0] ^= 0x01          # flip 1 bit
            h_m_send = bytes(h_m_send)
            print("[Alice] *** TAMPER MODE: flipped 1 bit in H(M) before sending ***")
        else:
            h_m_send = h_m

        print(f"[Alice] M               →  {m_bytes.decode()!r}")
        print(f"[Alice] H(M)            →  {h_m.hex()}")
        if tamper:
            print(f"[Alice] H(M) (tampered) →  {h_m_send.hex()}")

        payload     = m_bytes + h_m_send
        enc_payload = aes_encrypt(ks, payload)
        print(f"[Alice] E(K_S, M||H(M)) →  {enc_payload.hex()}")

        send_msg(s, enc_payload)
        print("[Alice] Encrypted message sent to Bob.")


def main():
    tamper = '--tamper' in sys.argv
    run(tamper)


if __name__ == '__main__':
    main()
