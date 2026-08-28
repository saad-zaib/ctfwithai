# Hash Length Extension Attack

## Vulnerable Pattern
Server computes a MAC as `MD5(secret_key + message)` and verifies it.
Length extension attack allows forging a valid MAC for `original_message + attacker_data`
without knowing the secret key, only knowing its length.

```python
import socketserver, os, hashlib, json

FLAG = os.environ.get("FLAG", "CTF{flag_not_set}")
SECRET = os.environ.get("SECRET_KEY", os.urandom(16).hex())[:16].encode()

def compute_mac(message: bytes) -> str:
    return hashlib.md5(SECRET + message).hexdigest()

def verify_mac(message: bytes, mac: str) -> bool:
    return hashlib.md5(SECRET + message).hexdigest() == mac

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"MAC Forge Challenge\n")
        self.request.sendall(f"Secret key length: {len(SECRET)}\n".encode())
        original_msg = b"user=guest&action=view"
        original_mac = compute_mac(original_msg)
        self.request.sendall(f"Message (hex): {original_msg.hex()}\n".encode())
        self.request.sendall(f"MAC: {original_mac}\n".encode())
        self.request.sendall(b"Send forged message (hex) and MAC to get the flag:\n")
        data = self.request.recv(1024).decode().strip()
        parts = data.split()
        if len(parts) == 2:
            forged_msg = bytes.fromhex(parts[0])
            forged_mac = parts[1]
            if b"admin" in forged_msg and verify_mac(forged_msg, forged_mac):
                self.request.sendall(f"FLAG: {FLAG}\n".encode())
            else:
                self.request.sendall(b"Invalid MAC or missing admin\n")
```

## Constraints
- MAC MUST be computed as hash(secret + message), NOT HMAC
- Secret length MUST be provided to the player
- Server MUST accept one forged (message, mac) pair and return the flag if valid
- Forged message MUST contain "admin" (to show the player achieved privilege escalation)

## Must NOT
- Must NOT use HMAC (that's secure)
- Must NOT use SHA-256 unless the challenge explicitly targets SHA-256 length extension
- Must NOT require more than one round-trip to solve
