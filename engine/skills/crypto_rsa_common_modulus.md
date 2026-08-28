# RSA Common Modulus Attack

## Vulnerable Pattern
Server uses the SAME modulus n to encrypt the same message (flag) under two different public exponents e1 and e2.
Both ciphertexts are provided. Extended GCD on (e1, e2) recovers the plaintext.

```python
from Crypto.Util.number import getPrime, bytes_to_long, long_to_bytes, inverse
import socketserver, os

FLAG = os.environ.get("FLAG", "CTF{flag_not_set}").encode()
p = getPrime(512)
q = getPrime(512)
n = p * q
e1, e2 = 17, 65537
m = bytes_to_long(FLAG)
c1 = pow(m, e1, n)
c2 = pow(m, e2, n)

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"RSA Common Modulus Server\n")
        self.request.sendall(f"n = {n}\ne1 = {e1}\ne2 = {e2}\nc1 = {c1}\nc2 = {c2}\n".encode())
        self.request.sendall(b"Recover the plaintext!\n")
```

## Constraints
- Same n MUST be used for both encryptions
- e1 and e2 MUST be coprime (gcd(e1,e2) = 1)
- Both c1 and c2 MUST be sent to the client
- Flag MUST come from FLAG environment variable

## Must NOT
- Must NOT use padding
- Must NOT use different moduli

## Exploit Path
```python
from math import gcd
def extended_gcd(a, b):
    if b == 0: return a, 1, 0
    g, x, y = extended_gcd(b, a % b)
    return g, y, x - (a // b) * y

# parse n, e1, e2, c1, c2 from server output
_, a, b = extended_gcd(e1, e2)
if a < 0:
    c1 = pow(inverse(c1, n), -a, n)
else:
    c1 = pow(c1, a, n)
if b < 0:
    c2 = pow(inverse(c2, n), -b, n)
else:
    c2 = pow(c2, b, n)
m = (c1 * c2) % n
print(m.to_bytes((m.bit_length()+7)//8, "big").decode(errors="replace"))
```
