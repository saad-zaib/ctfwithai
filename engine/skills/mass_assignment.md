# Mass Assignment / Over-Posting
CWE-915 | OWASP A04:2021 Insecure Design

## Vulnerable Pattern
```javascript
app.put('/api/profile', (req, res) => {
    Object.assign(user, req.body);  // All fields accepted blindly
    db.run("UPDATE users SET role=?, name=? WHERE id=?", [user.role, user.name, user.id]);
    res.json(user);
});
```

## Constraints
- User update endpoint MUST accept ALL fields from request body
- Adding `"role": "admin"` to request body MUST elevate privileges
- Admin role MUST grant access to flag on a protected endpoint
- No field filtering or allowlist on incoming data

## Must NOT
- Whitelist allowed update fields
- Ignore role/admin/privilege fields in updates
- Use separate DTOs for input vs database
- Validate user cannot change their own role
