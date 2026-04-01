# Insecure Direct Object Reference
CWE-639 | OWASP A01:2021 Broken Access Control

## Vulnerable Pattern
```javascript
app.get('/api/users/:id', (req, res) => {
    const user = db.prepare("SELECT * FROM users WHERE id = ?").get(req.params.id);
    res.json(user);  // No ownership check
});
```

## Constraints
- Endpoint MUST accept a user-controllable ID parameter
- NO ownership or access control check before returning data
- Changing the ID MUST expose other users' data
- Flag MUST be in admin's record (id=1), accessible by changing ID
- Use sequential integer IDs (not UUIDs)

## Must NOT
- Check ownership: if (user.id !== req.session.userId)
- Use UUIDs or non-guessable identifiers
- Role-based access control on the vulnerable endpoint
