# CRLF / HTTP Header Injection
CWE-93 | OWASP A03:2021 Injection

## Vulnerable Pattern
```python
@app.route('/set-lang')
def set_lang():
    lang = request.args.get('lang', 'en')
    response = make_response(redirect('/'))
    response.headers['Set-Cookie'] = f'lang={lang}; Path=/'  # No CRLF filtering
    return response
```

## Constraints
- User input MUST be injected into HTTP response headers
- `lang=en%0d%0aSet-Cookie:%20admin=true` MUST inject a new header
- Header injection MUST allow setting arbitrary cookies or headers
- Flag accessible when injected admin cookie/header is present

## Must NOT
- Strip or encode CR (\r) and LF (\n) characters
- Use framework's built-in safe cookie/header setters
- Validate header values against special characters
