# IDOR — Profile / Account Access
CWE-639 | OWASP A01:2021 Broken Access Control

## Vulnerable Pattern
```python
@app.route('/profile/<int:user_id>')
def profile(user_id):
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return jsonify(dict(user))  # No check if user owns this profile
```

## Constraints
- Profile/account endpoint MUST accept user-controllable ID
- Authenticated user MUST be able to view ANY profile by changing ID
- Admin profile (id=1) MUST contain the flag
- No authorization check on resource access

## Must NOT
- Verify session user matches requested profile
- Use non-sequential identifiers
- Filter sensitive fields based on requester
