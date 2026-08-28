# CORS Misconfiguration
CWE-942 | OWASP A05:2021 Security Misconfiguration

## Vulnerable Pattern
```javascript
app.use((req, res, next) => {
    res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    next();
});
```

## Constraints
- Origin header MUST be reflected as Access-Control-Allow-Origin
- Access-Control-Allow-Credentials MUST be true
- An authenticated API endpoint MUST return the flag
- Cross-origin requests with credentials MUST succeed from any domain

## Must NOT
- Whitelist allowed origins
- Reject unknown origins
- Omit Access-Control-Allow-Credentials
- Use a fixed origin value
