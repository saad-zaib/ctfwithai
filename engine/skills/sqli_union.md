# SQL Injection — UNION-Based
CWE-89 | OWASP A03:2021 Injection

## Vulnerable Pattern
```javascript
const query = `SELECT * FROM users WHERE username = '${username}'`;
const row = db.prepare(query).get();
```

## Constraints
- User input MUST reach SQL via string concatenation or template literals
- UNION SELECT MUST extract data from a separate `secrets` table
- Query results MUST appear in the HTTP response body

## Must NOT
- Parameterized queries (?, %s, $1)
- ORM (SQLAlchemy, Sequelize, Mongoose)
- Input sanitization or escaping
