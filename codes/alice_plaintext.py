#!/usr/bin/env python3
"""
alice_plaintext.py — Baseline Alice (no encryption)
Sends M as raw plaintext to bob_plaintext for Wireshark baseline capture.
"""

import socket
from config       import BOB_HOST, BOB_PORT, MESSAGE
from crypto_utils import send_msg

def main():
    m_bytes = MESSAGE.encode()
    print(f"[Alice-Plaintext] Sending plaintext message → {m_bytes.decode()!r}")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((BOB_HOST, BOB_PORT))
        send_msg(s, m_bytes)
        print("[Alice-Plaintext] Message sent.")

if __name__ == '__main__':
    main()
