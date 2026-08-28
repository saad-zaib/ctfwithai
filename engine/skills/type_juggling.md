# Type Juggling / Confusion
CWE-843 | OWASP A04:2021 Insecure Design

## Vulnerable Pattern
```javascript
app.post('/login', (req, res) => {
    const { password } = req.body;
    if (password == storedHash) {  // Loose comparison ==, not ===
        res.json({ flag: FLAG });
    }
});
```

## Constraints
- Authentication MUST use loose comparison (== not ===) or equivalent
- Sending `true`, `0`, `[]`, or type-coerced values MUST bypass the check
- JSON parsing MUST preserve types (express.json() keeps booleans/numbers)
- Flag returned on successful auth bypass

## Must NOT
- Use strict equality (===)
- Validate input types before comparison
- Use bcrypt.compare() or crypto.timingSafeEqual()
- Parse input as string before comparing
