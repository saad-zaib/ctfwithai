# SQL Injection — Authentication Bypass
CWE-89 | OWASP A03:2021 Injection

## Vulnerable Pattern
```python
query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
cursor.execute(query)
user = cursor.fetchone()
if user:
    login_success()
```

## Constraints
- User input MUST reach SQL via string concatenation
- `' OR 1=1 --` in username MUST bypass authentication
- Flag MUST be shown only after successful login (e.g., admin dashboard)

## Must NOT
- Parameterized queries
- ORM safe methods
- Input validation or escaping
