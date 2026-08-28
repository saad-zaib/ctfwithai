# AES-CBC Padding Oracle Attack

## Vulnerable Pattern
Server decrypts attacker-supplied AES-CBC ciphertext and leaks whether PKCS#7 padding is valid.
This padding oracle allows full plaintext recovery without the key.

```python
import socketserver, os
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import secrets, base64

FLAG = os.environ.get("FLAG", "CTF{flag_not_set}").encode()
KEY = secrets.token_bytes(16)
IV = secrets.token_bytes(16)

def encrypt_flag():
    cipher = AES.new(KEY, AES.MODE_CBC, IV)
    return IV + cipher.encrypt(pad(FLAG, 16))

def check_padding(ciphertext: bytes) -> bool:
    try:
        iv, ct = ciphertext[:16], ciphertext[16:]
        cipher = AES.new(KEY, AES.MODE_CBC, iv)
        unpad(cipher.decrypt(ct), 16)
        return True
    except ValueError:
        return False

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        token = base64.b64encode(encrypt_flag())
        self.request.sendall(b"CBC Padding Oracle\n")
        self.request.sendall(b"Encrypted token (base64): " + token + b"\n")
        self.request.sendall(b"Submit ciphertext (base64) to check padding:\n")
        while True:
            line = self.request.recv(1024).strip()
            if not line:
                break
            try:
                ct = base64.b64decode(line)
                if check_padding(ct):
                    self.request.sendall(b"VALID_PADDING\n")
                else:
                    self.request.sendall(b"INVALID_PADDING\n")
            except Exception:
                self.request.sendall(b"ERROR\n")
```

## Constraints
- Server MUST send the encrypted flag token at connection start
- Server MUST respond VALID_PADDING or INVALID_PADDING for submitted ciphertexts
- Oracle MUST be interactive (loop accepting multiple queries)
- Server MUST use AES-CBC with PKCS#7 padding

## Must NOT
- Must NOT use authenticated encryption (GCM, CCM)
- Must NOT add rate limiting that prevents ~3840 oracle queries
- Must NOT return the plaintext directly
