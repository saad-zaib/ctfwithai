# Broken Session Management
CWE-384 | OWASP A07:2021 Identification and Auth Failures

## Vulnerable Pattern
```javascript
app.post('/login', (req, res) => {
    if (validCredentials(req.body)) {
        const token = Buffer.from(`user:${req.body.username}:${Date.now()}`).toString('base64');
        res.cookie('session', token);
        res.json({ success: true });
    }
});
```

## Constraints
- Session token MUST be predictable (sequential, base64-encoded, timestamp-based)
- Forging admin's session token MUST grant access to admin panel
- Admin panel MUST contain the flag
- Token generation algorithm MUST be reversible/guessable

## Must NOT
- Use cryptographically secure random tokens (crypto.randomBytes)
- Use signed cookies or JWTs with strong secrets
- Bind sessions to IP or additional factors
- Regenerate session on privilege change
