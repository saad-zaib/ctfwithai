# AES-ECB Byte-at-a-Time Oracle

## Vulnerable Pattern
Server has an AES-ECB encryption oracle that appends the secret flag to player-controlled input
before encrypting. Attacker controls prefix, exploits ECB block structure to extract flag byte-by-byte.

```python
import socketserver, os
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import secrets

FLAG = os.environ.get("FLAG", "CTF{flag_not_set}").encode()
KEY = secrets.token_bytes(16)

def oracle(plaintext: bytes) -> bytes:
    combined = plaintext + FLAG
    cipher = AES.new(KEY, AES.MODE_ECB)
    return cipher.encrypt(pad(combined, 16))

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"AES-ECB Oracle\n")
        self.request.sendall(b"Send hex-encoded plaintext to encrypt (max 256 bytes):\n")
        while True:
            line = self.request.recv(512).strip()
            if not line:
                break
            try:
                pt = bytes.fromhex(line.decode())
                ct = oracle(pt[:256])
                self.request.sendall(ct.hex().encode() + b"\n")
            except Exception:
                self.request.sendall(b"ERROR: send hex-encoded bytes\n")
```

## Constraints
- Oracle MUST use AES-ECB (NOT CBC or GCM)
- Oracle MUST append FLAG to player-controlled input (attacker prefix + FLAG)
- Server MUST be interactive: accept repeated queries in a loop
- Server MUST return the ciphertext in hex encoding

## Must NOT
- Must NOT use AES-CBC or any mode with an IV
- Must NOT add random padding before the flag
- Must NOT limit queries to fewer than 200 (player needs many oracle calls)

## Exploit Path
Player fills the block with known bytes to isolate one unknown flag byte per query,
then brutes all 256 possible values comparing ciphertext blocks.
