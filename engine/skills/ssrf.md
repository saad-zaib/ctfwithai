# Server-Side Request Forgery
CWE-918 | OWASP A10:2021 SSRF

## Vulnerable Pattern
```python
url = request.form.get('url')
resp = requests.get(url)
return resp.text
```

## Constraints
- User-supplied URL MUST be fetched server-side with NO validation
- An internal-only endpoint (e.g., `/internal/flag`) MUST exist that returns the flag
- Internal endpoint MUST only be reachable from localhost/127.0.0.1
- Response content MUST be returned to the user

## Must NOT
- URL allowlists or blocklists
- URL scheme filtering
- urlparse validation
