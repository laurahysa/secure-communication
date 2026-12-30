# config.py — Shared configuration for KDC, Alice, and Bob
# Pre-shared master keys MUST be exactly 32 bytes for AES-256.

# Master key shared between Alice and KDC  (K_A-KDC)
KA_KDC: bytes = b'Alice_KDC_MasterKey_32bytes!!!!!'   # 32 bytes

# Master key shared between Bob and KDC  (K_B-KDC)
KB_KDC: bytes = b'Bob_KDC_MasterKey_32bytes_pad!!!'   # 32 bytes

# Network configuration
KDC_HOST = 'localhost'
KDC_PORT  = 9000

BOB_HOST  = 'localhost'
BOB_PORT  = 9001

# Entity identifiers
ID_A = 'Alice'
ID_B = 'Bob'

# Plaintext message — replace with your actual student number
MESSAGE = '150210914 Network Sec.'
