# Weak Cryptographic Storage
CWE-327 | OWASP A02:2021 Cryptographic Failures

## Vulnerable Pattern
```python
import hashlib
password_hash = hashlib.md5(password.encode()).hexdigest()  # Weak hash, no salt
db.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, password_hash))
```

## Constraints
- Passwords MUST be stored using a weak/broken hash (MD5, SHA1, or unsalted SHA256)
- No salt MUST be used in hashing
- Admin's password hash MUST be crackable via rainbow tables or brute force
- Flag MUST be on admin's dashboard, accessible after cracking the hash and logging in

## Must NOT
- Use bcrypt, scrypt, argon2, or PBKDF2
- Use salted hashes
- Use pepper or HMAC
- Store passwords in plaintext (too obvious — use weak hash)
