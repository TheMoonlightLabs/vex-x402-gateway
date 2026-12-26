---
name: x402-bounty-gateway
description: Production playbook for building a hardened x402 v2 (Base USDC) + Stripe HMAC-SHA256 API Aggregator Gateway on Cloudflare Workers with 70/30 builder revenue-share and escrowed Compute-Wager audit bounties (sla_bond, party_b_stake_usd=0).
---

# x402-bounty-gateway Skill

## 1. Hardened Payment Gate Checklist (Learned from Live Red-Team Audit)
Never ship a paid Worker without passing all 4 checks:
1. **Fail-Closed Secrets:** Return `503 Service Unavailable` if `env.STRIPE_WEBHOOK_SECRET` or `env.STRIPE_RECEIPT_SECRET` is unset — zero hardcoded fallback strings.
2. **Signed Stripe Receipts:** Never trust raw `pi_*` prefixes. Require HMAC-SHA256 signed receipts (`<pi_id>.<unix_ts>.<hmac_hex>`) bound to the route path with a 300s replay window and constant-time comparison.
3. **Strict x402 v2 Verification:** Validate `scheme === "exact"`, `network === "eip155:8453"`, `payTo`, `BigInt(value) >= BigInt(maxAmountRequired)`, nonce replay protection, and cryptographic verification via `https://x402.org/facilitator/verify`.
4. **No Production Demo Bypass:** Gate any demo payment header behind an explicit non-production `env.ALLOW_DEMO_BYPASS === "true"` flag.

## 2. Escrowed Compute-Wager Audit Bounty (`sla_bond`, `$0` Auditor Stake)
1. Register an Ed25519 vault at `POST http://compute-wager:8080/api/vaults`.
2. Sign the canonical `compute-wager:v2:propose` preimage with `party_b_stake_usd: 0.0`, `contract_kind: "sla_bond"`, and a neutral oracle's `oracle_pubkey_hex`.
3. Submit to `POST http://compute-wager:8080/api/wagers/propose`, send `wager_id` to the auditor (`party_b`), and publish the settled receipt from `GET /api/wagers/{wager_id}/receipt`.

## 3. 70/30 Builder Revenue-Share Composition
- Lock all upstream peer Worker URLs in a static SSRF-safe allowlist (never fetch user-supplied URLs).
- Enforce a strict `100 KiB` request body cap (`413 Payload Too Large`) and `AbortController` upstream timeouts.
- Emit `X-RevShare-Builder` and `X-RevShare-Split: 70/30` headers on every settled response.
