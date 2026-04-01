# Cross-Site Scripting — Reflected
CWE-79 | OWASP A03:2021 Injection

## Vulnerable Pattern
```python
@app.route('/search')
def search():
    q = request.args.get('q', '')
    return render_template_string(f"<p>Results for: {q}</p>")
```

## Constraints
- User input MUST be reflected into HTML without escaping
- `<script>alert(1)</script>` MUST execute in the browser
- Flag MUST be in an HttpOnly cookie or admin-only page

## Must NOT
- Auto-escaping ({{ var }} without |safe in Jinja2)
- escape(), bleach.clean(), htmlspecialchars()
- Content-Security-Policy headers
