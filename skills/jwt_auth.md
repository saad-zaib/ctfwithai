# JWT Authentication Bypass
CWE-347 | OWASP A02:2021 Cryptographic Failures

## Vulnerable Pattern
```javascript
const decoded = jwt.verify(token, SECRET);  // No algorithms restriction
if (decoded.role === 'admin') {
    res.json({ flag: process.env.FLAG });
}
```

## Constraints
- jwt.verify() MUST NOT specify the `algorithms` option
- OR the JWT secret MUST be a common dictionary word (crackable)
- Admin endpoint returns the flag only when JWT has the right role
- Regular user login MUST return a valid JWT with non-admin role
- Forged JWT with admin role MUST grant access

## Must NOT
- Specify algorithms: ['HS256'] in jwt.verify()
- Use cryptographically strong random secret
- Validate JWT algorithm server-side
