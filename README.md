# Secure Communication Using a Key Distribution Center

Alice sends an encrypted message to Bob. A Key Distribution Center (KDC) gives them a session key. I built this in Python for the Network Security course (BLG 478E) at Istanbul Technical University, Spring 2026.

## How it works

1. Alice asks the KDC for a key to talk to Bob.
2. The KDC creates a random 32-byte session key.
3. It sends Alice the key, encrypted with Alice's master key. It also sends a "ticket" for Bob, holding the session key and Alice's ID, encrypted with Bob's master key.
4. Alice forwards the ticket to Bob.
5. Alice hashes her message with SHA-256, then encrypts the message and hash with the session key.
6. Bob opens the ticket, decrypts the message and checks the hash.

The three programs talk over TCP sockets. Encryption is AES-256-CBC with a random IV.

## Files

| File | What it does |
|---|---|
| `config.py` | Demo keys, ports, IDs and the test message |
| `crypto_utils.py` | Encryption, hashing and socket helpers |
| `kdc.py` | KDC server |
| `alice.py` | Sender |
| `bob.py` | Receiver |
| `alice_plaintext.py`, `bob_plaintext.py` | The same transfer without encryption, for comparison |
| `run_demo.py` | Runs all scenarios |

## How to run

You need Python 3.

```
pip install cryptography
python run_demo.py
```

## What I tested

- Without encryption, the message can be read in Wireshark.
- With encryption, Wireshark shows only ciphertext.
- When I flipped one bit of the hash before encryption, Bob's check failed.

## Limitations

- All session keys are at risk if the KDC is compromised.
- There are no nonces or timestamps, so old messages can be replayed.
- Alice does not verify Bob's identity.
- A hash inside CBC encryption is weaker than a proper integrity check. AES-GCM or an HMAC would be better.

The keys in `config.py` are for the demo only. Never use hard-coded keys in a real system.
