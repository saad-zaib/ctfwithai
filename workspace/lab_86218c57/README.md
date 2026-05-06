# Coupon Redemption Portal

A small coupon redemption service with authentication and account balances.

## Endpoints
- `POST /register` `{ username, password }`
- `POST /login` `{ username, password }`
- `POST /redeem` `{ code }` with `Authorization: Bearer <token>`
- `GET /me` with `Authorization: Bearer <token>`

Seed coupon: `WELCOME100`
