# RSA Small Public Exponent (e=3) — Cube Root Attack

## Vulnerable Pattern
Server encrypts the flag with RSA using a dangerously small public exponent (e=3) and NO padding.
The server provides the public key (n, e=3) and the ciphertext c = flag^3 mod n.

```python
from Crypto.Util.number import getPrime, bytes_to_long, long_to_bytes
import socketserver, os

FLAG = os.environ.get("FLAG", "CTF{flag_not_set}").encode()
e = 3
p = getPrime(512)
q = getPrime(512)
n = p * q
c = pow(bytes_to_long(FLAG), e, n)

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"RSA Oracle\n")
        self.request.sendall(f"n = {n}\n".encode())
        self.request.sendall(f"e = {e}\n".encode())
        self.request.sendall(f"c = {c}\n".encode())
        self.request.sendall(b"Decrypt to get the flag!\n")
```

## Constraints
- e MUST be 3 (small exponent, no padding)
- n MUST be large enough (>=512-bit primes) so c < n (attack works when flag^3 < n)
- Server MUST send n, e, and c to the connecting client
- Flag MUST be read from FLAG environment variable
- Server MUST use socketserver.TCPServer binding to 0.0.0.0 on the configured port
- After receiving ciphertext, server should accept the decrypted flag as the "answer" (optional but preferred)

## Must NOT
- Must NOT use OAEP or PKCS#1 v1.5 padding (those prevent the cube root attack)
- Must NOT print the flag directly without requiring exploitation
- Must NOT use e > 3 for this challenge type
- Must NOT use HTTP — this is a raw TCP socket challenge

## Exploit Path
```python
import socket, gmpy2

HOST, PORT = "TARGET_HOST", TARGET_PORT
conn = socket.create_connection((HOST, PORT))
data = conn.recv(4096).decode()
# parse n, e, c from data
n = int(next(l.split("=")[1] for l in data.splitlines() if l.startswith("n")))
c = int(next(l.split("=")[1] for l in data.splitlines() if l.startswith("c")))
# Cube root attack: since e=3 and flag^3 < n, ciphertext = flag^3 (no modular reduction)
m, exact = gmpy2.iroot(c, 3)
flag = m.to_bytes((m.bit_length() + 7) // 8, "big").decode(errors="replace")
print(flag)
```

## Blueprint Template (Tier 3)
```markdown
## Exploit Script
```python
import socket, gmpy2
TARGET_HOST = "TARGET_URL"  # validator replaces TARGET_URL
TARGET_PORT = PORT
conn = socket.create_connection((TARGET_HOST, TARGET_PORT))
data = conn.recv(4096).decode()
n = int(next(l.split("=")[1].strip() for l in data.splitlines() if "n =" in l))
c = int(next(l.split("=")[1].strip() for l in data.splitlines() if "c =" in l))
m, _ = gmpy2.iroot(c, 3)
print(m.to_bytes((m.bit_length()+7)//8, "big").decode(errors="replace"))
```
```
