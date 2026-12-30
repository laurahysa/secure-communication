#!/usr/bin/env python3
"""
bob_plaintext.py — Baseline Bob (no encryption)
Receives M as raw plaintext for Wireshark baseline capture.
"""

import socket
from config       import BOB_HOST, BOB_PORT
from crypto_utils import recv_msg

def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((BOB_HOST, BOB_PORT))
        srv.listen(1)
        print(f"[Bob-Plaintext] Listening on {BOB_HOST}:{BOB_PORT} …")
        conn, addr = srv.accept()
        with conn:
            print(f"[Bob-Plaintext] Connection from {addr}")
            raw = recv_msg(conn)
            print(f"[Bob-Plaintext] Received plaintext message → {raw.decode()!r}")

if __name__ == '__main__':
    main()
