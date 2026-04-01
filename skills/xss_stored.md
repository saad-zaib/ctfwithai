# Cross-Site Scripting — Stored
CWE-79 | OWASP A03:2021 Injection

## Vulnerable Pattern
```python
# Store raw input
db.execute("INSERT INTO comments (body) VALUES (?)", (user_input,))

# Render without escaping
comments = db.execute("SELECT body FROM comments").fetchall()
return render_template_string("<div>{{ comments|safe }}</div>")
```

## Constraints
- User input MUST be stored in database WITHOUT sanitization
- Stored content MUST be rendered WITHOUT escaping
- Flag MUST be accessible via admin session/cookie theft

## Must NOT
- Output escaping or encoding
- bleach.clean(), sanitize(), DOMPurify
- Content-Security-Policy headers
