# Open Redirect
CWE-601 | OWASP A01:2021 Broken Access Control

## Vulnerable Pattern
```javascript
app.get('/redirect', (req, res) => {
    const url = req.query.url;
    res.redirect(url);  // No validation
});
```

## Constraints
- User-supplied URL MUST be used directly in redirect with NO validation
- `/redirect?url=https://evil.com` MUST redirect to external site
- Flag MUST be leaked via redirect to attacker-controlled callback
  (e.g., token/session in redirect URL, or accessible after auth bypass via redirect)
- App MUST have a login flow that uses redirect parameter

## Must NOT
- Validate URL against allowlist
- Check URL scheme (http/https only)
- Ensure redirect stays on same domain
- Reject absolute URLs
