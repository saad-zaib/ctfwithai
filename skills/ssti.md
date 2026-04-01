# Server-Side Template Injection (Jinja2)
CWE-1336 | OWASP A03:2021 Injection

## Vulnerable Pattern
```python
name = request.args.get('name', 'Guest')
template = f"<h1>Hello, {name}!</h1>"
return render_template_string(template)
```

## Constraints
- User input MUST be interpolated INTO the template string itself
- `{{7*7}}` in input MUST render as `49`
- Flag MUST be in `/flag.txt` or an environment variable, readable via RCE

## Must NOT
- Pass input as template variable: render_template('page.html', name=name)
- Sandboxed template environment
- Strip or filter template delimiters ({ } %)
