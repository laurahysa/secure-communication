#!/usr/bin/env python3
"""
run_demo.py — Runs all scenarios and prints labeled output for the report.
"""

import sys, os, time, threading, io
sys.path.insert(0, os.path.dirname(__file__))

# Redirect print to a captured string per entity
from contextlib import redirect_stdout

# ── Scenario helpers ──────────────────────────────────────────────────────────

def run_in_thread(fn, *args):
    t = threading.Thread(target=fn, args=args, daemon=True)
    t.start()
    return t

# ── Import modules ────────────────────────────────────────────────────────────
import socket, json, base64, os as _os
from config       import *
from crypto_utils import *

# ─────────────────────────────────────────────────────────────────────────────
# SCENARIO 1: Plaintext (baseline)
# ─────────────────────────────────────────────────────────────────────────────
print("=" * 70)
print("SCENARIO 1: BASELINE PLAINTEXT TRANSMISSION")
print("=" * 70)

bob_ready_pt = threading.Event()
bob_log_pt   = []
alice_log_pt = []

def bob_plaintext_thread():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((BOB_HOST, BOB_PORT))
        srv.listen(1)
        bob_log_pt.append(f"[Bob-Plaintext] Listening on {BOB_HOST}:{BOB_PORT}")
        bob_ready_pt.set()
        conn, addr = srv.accept()
        with conn:
            bob_log_pt.append(f"[Bob-Plaintext] Connection from {addr}")
            raw = recv_msg(conn)
            bob_log_pt.append(f"[Bob-Plaintext] Received plaintext → {raw.decode()!r}")

def alice_plaintext_thread():
    bob_ready_pt.wait()
    time.sleep(0.1)
    m_bytes = MESSAGE.encode()
    alice_log_pt.append(f"[Alice-Plaintext] Message to send  → {m_bytes.decode()!r}")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((BOB_HOST, BOB_PORT))
        send_msg(s, m_bytes)
        alice_log_pt.append(f"[Alice-Plaintext] Sent raw bytes   → {m_bytes.hex()}")

t_bob_pt = run_in_thread(bob_plaintext_thread)
t_ali_pt = run_in_thread(alice_plaintext_thread)
t_bob_pt.join(timeout=5)
t_ali_pt.join(timeout=5)

for line in alice_log_pt: print(line)
for line in bob_log_pt:   print(line)

# ─────────────────────────────────────────────────────────────────────────────
# SCENARIO 2: Secure (KDC + AES-256 + SHA-256)
# ─────────────────────────────────────────────────────────────────────────────
print()
print("=" * 70)
print("SCENARIO 2: SECURED TRANSMISSION (KDC + AES-256-CBC + SHA-256)")
print("=" * 70)

kdc_ready   = threading.Event()
bob_ready   = threading.Event()
kdc_log     = []
bob_log     = []
alice_log   = []
shared      = {}  # pass KS between threads for report

def kdc_thread():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((KDC_HOST, KDC_PORT))
        srv.listen(1)
        kdc_log.append(f"[KDC] Listening on {KDC_HOST}:{KDC_PORT}")
        kdc_ready.set()
        conn, addr = srv.accept()
        with conn:
            kdc_log.append(f"[KDC] Connection from {addr}")
            raw     = recv_msg(conn)
            request = json.loads(raw.decode())
            id_a, id_b = request['ID_A'], request['ID_B']
            kdc_log.append(f"[KDC] Request received  →  ID_A='{id_a}'  ID_B='{id_b}'")

            ks = _os.urandom(32)
            shared['ks'] = ks
            kdc_log.append(f"[KDC] Generated K_S     →  {ks.hex()}")

            enc_for_alice = aes_encrypt(KA_KDC, ks)
            kdc_log.append(f"[KDC] E(K_A-KDC, K_S)  →  {enc_for_alice.hex()}")

            ticket_plain = ks + id_a.encode()
            enc_for_bob  = aes_encrypt(KB_KDC, ticket_plain)
            kdc_log.append(f"[KDC] Ticket plain      →  K_S‖ID_A = {ticket_plain.hex()}")
            kdc_log.append(f"[KDC] E(K_B-KDC,K_S‖ID_A) → {enc_for_bob.hex()}")

            response = json.dumps({
                'enc_ks_for_alice': base64.b64encode(enc_for_alice).decode(),
                'ticket_for_bob'  : base64.b64encode(enc_for_bob).decode(),
            }).encode()
            send_msg(conn, response)
            kdc_log.append("[KDC] Response sent to Alice.")

def bob_thread():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((BOB_HOST, BOB_PORT))
        srv.listen(1)
        bob_log.append(f"[Bob] Listening on {BOB_HOST}:{BOB_PORT}")
        bob_ready.set()
        conn, addr = srv.accept()
        with conn:
            bob_log.append(f"[Bob] Connection from {addr}")

            ticket_blob  = recv_msg(conn)
            bob_log.append(f"[Bob] Received ticket (CT)   →  {ticket_blob.hex()}")
            ticket_plain = aes_decrypt(KB_KDC, ticket_blob)
            ks   = ticket_plain[:32]
            id_a = ticket_plain[32:].decode()
            bob_log.append(f"[Bob] Decrypted K_S          →  {ks.hex()}")
            bob_log.append(f"[Bob] Decrypted ID_A         →  '{id_a}'")

            msg_blob  = recv_msg(conn)
            bob_log.append(f"[Bob] Received message (CT)  →  {msg_blob.hex()}")
            msg_plain = aes_decrypt(ks, msg_blob)
            m          = msg_plain[:-32]
            received_h = msg_plain[-32:]
            bob_log.append(f"[Bob] Decrypted M            →  {m.decode()!r}")
            bob_log.append(f"[Bob] Received  H(M)         →  {received_h.hex()}")

            computed_h = sha256(m)
            bob_log.append(f"[Bob] Computed  H(M)         →  {computed_h.hex()}")
            if computed_h == received_h:
                bob_log.append("[Bob] ✔  Integrity check PASSED — message authentic.")
            else:
                bob_log.append("[Bob] ✘  VERIFICATION FAILED")

def alice_thread():
    kdc_ready.wait(); bob_ready.wait(); time.sleep(0.1)
    m_bytes = MESSAGE.encode()

    # Phase 1 – KDC
    alice_log.append(f"[Alice] Connecting to KDC at {KDC_HOST}:{KDC_PORT}")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((KDC_HOST, KDC_PORT))
        request = json.dumps({'ID_A': ID_A, 'ID_B': ID_B}).encode()
        send_msg(s, request)
        alice_log.append(f"[Alice] Sent request    →  ID_A='{ID_A}'  ID_B='{ID_B}'")
        raw      = recv_msg(s)
        response = json.loads(raw.decode())

    enc_ks_for_alice = base64.b64decode(response['enc_ks_for_alice'])
    ticket_for_bob   = base64.b64decode(response['ticket_for_bob'])
    alice_log.append(f"[Alice] E(K_A-KDC,K_S)  →  {enc_ks_for_alice.hex()}")
    alice_log.append(f"[Alice] Ticket for Bob   →  {ticket_for_bob.hex()}")

    ks = aes_decrypt(KA_KDC, enc_ks_for_alice)
    alice_log.append(f"[Alice] Decrypted K_S    →  {ks.hex()}")

    # Phase 2 – Bob
    alice_log.append(f"[Alice] Connecting to Bob at {BOB_HOST}:{BOB_PORT}")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((BOB_HOST, BOB_PORT))
        send_msg(s, ticket_for_bob)
        alice_log.append(f"[Alice] Forwarded ticket →  {ticket_for_bob.hex()}")

        h_m         = sha256(m_bytes)
        payload     = m_bytes + h_m
        enc_payload = aes_encrypt(ks, payload)
        alice_log.append(f"[Alice] M               →  {m_bytes.decode()!r}")
        alice_log.append(f"[Alice] H(M)            →  {h_m.hex()}")
        alice_log.append(f"[Alice] E(K_S,M‖H(M))   →  {enc_payload.hex()}")
        send_msg(s, enc_payload)
        alice_log.append("[Alice] Encrypted message sent to Bob.")

t_kdc = run_in_thread(kdc_thread)
t_bob = run_in_thread(bob_thread)
t_ali = run_in_thread(alice_thread)
t_kdc.join(timeout=5); t_bob.join(timeout=5); t_ali.join(timeout=5)
time.sleep(0.2)

for line in alice_log: print(line)
print()
for line in kdc_log:   print(line)
print()
for line in bob_log:   print(line)

# ─────────────────────────────────────────────────────────────────────────────
# SCENARIO 3: Tamper test
# ─────────────────────────────────────────────────────────────────────────────
print()
print("=" * 70)
print("SCENARIO 3: INTEGRITY TEST — 1-BIT TAMPER IN H(M)")
print("=" * 70)

bob_ready3 = threading.Event()
bob_log3   = []
alice_log3 = []

def bob_tamper_thread():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((BOB_HOST, BOB_PORT))
        srv.listen(1)
        bob_log3.append(f"[Bob] Listening on {BOB_HOST}:{BOB_PORT}")
        bob_ready3.set()
        conn, addr = srv.accept()
        with conn:
            ticket_blob  = recv_msg(conn)
            ticket_plain = aes_decrypt(KB_KDC, ticket_blob)
            ks   = ticket_plain[:32]
            id_a = ticket_plain[32:].decode()
            bob_log3.append(f"[Bob] Received ticket  →  K_S={ks.hex()[:16]}…  ID_A='{id_a}'")

            msg_blob  = recv_msg(conn)
            msg_plain = aes_decrypt(ks, msg_blob)
            m          = msg_plain[:-32]
            received_h = msg_plain[-32:]
            bob_log3.append(f"[Bob] Decrypted M       →  {m.decode()!r}")
            bob_log3.append(f"[Bob] Received  H(M)    →  {received_h.hex()}")
            computed_h = sha256(m)
            bob_log3.append(f"[Bob] Computed  H(M)    →  {computed_h.hex()}")
            if computed_h == received_h:
                bob_log3.append("[Bob] ✔  Integrity check PASSED")
            else:
                bob_log3.append("[Bob] ✘  VERIFICATION FAILED — hash mismatch! Message may be tampered.")

def alice_tamper_thread():
    bob_ready3.wait(); time.sleep(0.1)
    m_bytes = MESSAGE.encode()
    ks = shared['ks']   # reuse same KS for this demo (from scenario 2)

    # Build tampered H(M) — flip bit 0 of first byte
    h_m         = sha256(m_bytes)
    h_m_tampered = bytearray(h_m); h_m_tampered[0] ^= 0x01; h_m_tampered = bytes(h_m_tampered)
    alice_log3.append(f"[Alice] M               →  {m_bytes.decode()!r}")
    alice_log3.append(f"[Alice] True   H(M)     →  {h_m.hex()}")
    alice_log3.append(f"[Alice] Tampered H(M)   →  {h_m_tampered.hex()}  ← 1 bit flipped!")
    payload     = m_bytes + h_m_tampered
    enc_payload = aes_encrypt(ks, payload)
    alice_log3.append(f"[Alice] E(K_S,M‖H(M)*)  →  {enc_payload.hex()}")

    # We also need to send a valid ticket so Bob can get KS
    # Build a fake ticket using shared KS directly (bypass KDC for this test)
    ticket_plain = ks + ID_A.encode()
    ticket_blob  = aes_encrypt(KB_KDC, ticket_plain)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((BOB_HOST, BOB_PORT))
        send_msg(s, ticket_blob)
        send_msg(s, enc_payload)
        alice_log3.append("[Alice] Tampered message sent to Bob.")

t_bob3 = run_in_thread(bob_tamper_thread)
t_ali3 = run_in_thread(alice_tamper_thread)
t_bob3.join(timeout=5); t_ali3.join(timeout=5)
time.sleep(0.2)

for line in alice_log3: print(line)
print()
for line in bob_log3:   print(line)

print()
print("=" * 70)
print("ALL SCENARIOS COMPLETE")
print("=" * 70)
