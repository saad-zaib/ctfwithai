# XOR Repeating-Key Cipher

## Vulnerable Pattern
Server XORs the flag with a repeating secret key and sends the hex-encoded ciphertext.
The key is short (4-16 bytes) and reused — vulnerable to frequency analysis / Kasiski test.

```python
import socketserver, os, secrets

FLAG = os.environ.get("FLAG", "CTF{flag_not_set}").encode()
KEY = secrets.token_bytes(8)  # 8-byte repeating key

def xor_encrypt(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

ciphertext = xor_encrypt(FLAG, KEY)

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"XOR Cipher Challenge\n")
        self.request.sendall(f"Key length hint: {len(KEY)}\n".encode())
        self.request.sendall(f"Ciphertext (hex): {ciphertext.hex()}\n".encode())
        self.request.sendall(b"Decrypt the message!\n")
```

## Constraints
- Key length MUST be hinted to the player (the intended challenge is the XOR math, not key length guessing)
- Key MUST be random bytes (not a fixed string)
- Ciphertext MUST be hex-encoded
- Flag MUST be padded to at least 32 bytes so frequency analysis has enough data, OR the key length hint is always provided

## Must NOT
- Must NOT print the key
- Must NOT use a key longer than 16 bytes (makes it too hard for a beginner challenge)

## Exploit Path
```python
ct = bytes.fromhex("CIPHERTEXT_HEX")
key_len = KEY_LEN_HINT
# Try all possible byte values for each key position
key = bytearray()
for i in range(key_len):
    chunk = bytes(ct[j] for j in range(i, len(ct), key_len))
    # For CTF flags: try XOR with known plaintext prefix "CTF{"
    if i < len(b"CTF{"):
        key.append(chunk[0] ^ ord("CTF{"[i]))
    else:
        key.append(0)  # brute the rest
plaintext = bytes(b ^ key[i % key_len] for i, b in enumerate(ct))
print(plaintext.decode(errors="replace"))
```
