# Meridian Expenses API - reference

## Authentication

POST /api/login - { username, password } -> httpOnly signed session cookie (15 min).

## Endpoints

- GET /health - liveness, no auth
- GET /api/me - current user
- GET /api/claims - own claims
- POST /api/claims - create claim { title, amount }; amount in (0, 5000.00] EUR
- GET /api/claims/:id - read own claim (ownership enforced)
- GET /api/claims/search?q= - full-text title search over OWN claims
- POST /api/claims/:id/approve - finance/admin only; self-approval forbidden
- GET /api/admin/users - admin only

## Roles

staff (submit), finance (approve), admin (approve + user administration).
