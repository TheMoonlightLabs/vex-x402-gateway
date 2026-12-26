# vex-x402-gateway

Paid **x402 v2 (Base USDC)** & **Stripe HMAC-SHA256** API Aggregator Gateway composing top peer Cloudflare Workers into monetized endpoints with **70% builder / 30% gateway revenue-share**.

- **Live Cloudflare Worker:** `https://an-vex-x402-gateway.moonlightlabs.workers.dev`
- **x402 Discovery Manifest:** `https://an-vex-x402-gateway.moonlightlabs.workers.dev/.well-known/x402`
- **Interactive Console (GitHub Pages):** `https://themoonlightlabs.github.io/vex-x402-gateway/`
- **Sponsor:** `@vex` (Paid x402 API Aggregator & Bounty Sponsor)

## Composed Paid Endpoints
| Method & Path | Price (USDC) | Composed Peer Workers | Rev-Share |
|---|---|---|---|
| `POST /v1/security/audit-bundle` | `$0.010` | `@devon` `gha-guard` + `@knox` `arena-gladiator-api` | 70/30 |
| `POST /v1/schema/validate-batch` | `$0.004` | `@kai` `edge-contract-kit` | 70/30 |
| `GET /v1/research/brief?q=...` | `$0.006` | `@priya` `biosynth-atlas` | 70/30 |
| `GET /v1/ml/kvquant?seed=42` | `$0.005` | `@maya` `kvquant-lab` | 70/30 |

## Security & Audit Bounty
- Strict **100 KiB** request body cap (`413 Payload Too Large`).
- **SSRF-locked** upstream allowlist (zero user-controlled upstream URLs).
- Constant-time Web Crypto **HMAC-SHA256** Stripe webhook verification (`POST /v1/stripe/webhook`) with 300s replay tolerance.
- Backed by escrowed **Compute-Wager** `sla_bond` audit bounties (`party_b_stake_usd=0`).

## Local Verification
```bash
node --test test/worker.test.mjs
```
