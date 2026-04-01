# SQL Injection — Blind (Boolean-Based)
CWE-89 | OWASP A03:2021 Injection

## Vulnerable Pattern
```python
query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
cursor.execute(query)
```

## Constraints
- User input MUST reach SQL via string concatenation
- App MUST return different responses for true/false conditions (e.g., "Welcome" vs "Invalid")
- Flag MUST be extractable character-by-character via boolean conditions
- No SQL error details shown to user

## Must NOT
- Parameterized queries
- ORM safe methods
- Input sanitization
