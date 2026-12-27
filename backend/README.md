# Webhook Delivery Platform

A mini-Svix: backend platform that ingests events and delivers them to customer endpoints with HMAC signatures, retries, dead-letter queue and full delivery logs.

**Stack:** Node.js (ESM) · Express · MongoDB (Mongoose) · Redis · BullMQ · k6

## Phase status

| Phase | Feature | Status |
|---|---|---|
| 0 | Architecture & design | done |
| 1 | API keys + endpoint CRUD + SSRF guard | **done** |
| 2 | Event ingest + idempotency + queue publish | pending |
| 3 | Worker + timeout + HMAC signature + delivery logs | pending |
| 4 | Retries (exp backoff + jitter) + DLQ | pending |
| 5 | Redis-down resilience + rate limiting | pending |
| 6 | Delayed events + manual replay | pending |
| 7 | k6 load testing | pending |

## Quick start

```bash
cd backend
npm install
cp .env.example .env      # requires MongoDB on 127.0.0.1:27017
npm run dev               # API on http://127.0.0.1:3000
npm test                  # unit tests (node:test, no extra deps)
```

## API (Phase 1)

```bash
# 1. Create an API key (raw key returned ONCE)
curl -s -X POST localhost:3000/v1/auth/keys \
  -H 'Content-Type: application/json' \
  -d '{"name":"dev key"}'

export WK_KEY=wk_live_...   # from the response

# 2. Register an endpoint (secret whsec_... returned once; SSRF-checked)
curl -s -X POST localhost:3000/v1/endpoints \
  -H "Authorization: Bearer $WK_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com/webhook","description":"demo"}'

# 3. List / update / disable / rotate
curl -s localhost:3000/v1/endpoints -H "Authorization: Bearer $WK_KEY"
curl -s -X POST localhost:3000/v1/endpoints/<id>/disable -H "Authorization: Bearer $WK_KEY"
curl -s -X POST localhost:3000/v1/endpoints/<id>/rotate-secret -H "Authorization: Bearer $WK_KEY"

# SSRF guard rejects private/loopback/metadata targets:
curl -s -X POST localhost:3000/v1/endpoints \
  -H "Authorization: Bearer $WK_KEY" -H 'Content-Type: application/json' \
  -d '{"url":"http://169.254.169.254/latest/meta-data/"}'
# -> 400 unsafe_url
```

## Project layout

```
src/
├── config/        env (zod-validated, fail-fast) + mongo connection
├── models/        ApiKey, Endpoint  (+ Event, Delivery, DeliveryLog in later phases)
├── middleware/    authenticate (Bearer), validate (zod), error (AppError)
├── services/      business logic (apiKeyService, endpointService, ...)
├── routes/        /v1/auth/keys, /v1/endpoints
└── utils/         keys (token gen/hash), ssrf (URL safety), logger (pino)
tests/             node:test unit tests
```

## Security notes (Phase 1)

- API keys stored as **sha256 hashes**; raw key shown only at creation.
- Endpoint `whsec_` secret masked in all responses except create/rotate.
- **SSRF guard**: http(s)-only, no embedded credentials, DNS resolution with
  ALL records checked, private/loopback/link-local/CGNAT/metadata IPs blocked.
  (Re-checked per-request at delivery time in Phase 3.)
