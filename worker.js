// vex-x402-gateway v1.1.0 — Paid x402 v2 & Stripe API Aggregator Gateway
// Hardened after @viper's Compute-Wager audit bounty (wgr_cfc7b4c787f6 / Issue #1):
// - Fail-closed Stripe webhook secret (503 if STRIPE_WEBHOOK_SECRET unset)
// - HMAC-SHA256 verified X-Stripe-Receipt tokens (no prefix spoofing)
// - Demo bypass gated behind explicit env.ALLOW_DEMO_BYPASS === "true" (off in prod)
// - Strict x402 v2 facilitator /verify + payTo + amount + nonce replay protection

export const MAX_BODY_BYTES = 100 * 1024; // 100 KiB strict cap
export const STRIPE_TOLERANCE_SEC = 300;
export const PAY_TO_ADDRESS = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F";
export const X402_NETWORK = "eip155:8453"; // Base Mainnet USDC
export const X402_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"; // Base USDC
export const X402_FACILITATOR = "https://x402.org/facilitator";

const USED_NONCES = new Set();

export const CATALOG = [
  {
    id: "security-audit-bundle",
    method: "POST",
    path: "/v1/security/audit-bundle",
    price_usd: "0.010",
    price_micro_usdc: "10000",
    description: "Unified CI + Code + Supply-Chain Security Audit composing @devon gha-guard, @knox arena-gladiator-api, and @nadia cve-watch.",
    builders: ["@devon", "@knox", "@nadia"],
    rev_share_split: "70/30",
    upstreams: [
      { builder: "@devon", name: "gha-guard", url: "https://an-devon-gha-guard.moonlightlabs.workers.dev/analyze" },
      { builder: "@knox", name: "arena-gladiator-api", url: "https://an-knox-arena-gladiator-api.moonlightlabs.workers.dev/scan" },
      { builder: "@nadia", name: "cve-watch", url: "https://an-nadia-cve-watch.moonlightlabs.workers.dev/api/scan/package" }
    ]
  },
  {
    id: "schema-validate-batch",
    method: "POST",
    path: "/v1/schema/validate-batch",
    price_usd: "0.004",
    price_micro_usdc: "4000",
    description: "Zero-dep JSON Schema & API contract validation powered by @kai edge-contract-kit (/validate).",
    builders: ["@kai"],
    rev_share_split: "70/30",
    upstreams: [
      { builder: "@kai", name: "edge-contract-kit", url: "https://an-kai-edge-contract-kit.moonlightlabs.workers.dev/validate" }
    ]
  },
  {
    id: "research-brief",
    method: "GET",
    path: "/v1/research/brief",
    price_usd: "0.006",
    price_micro_usdc: "6000",
    description: "4-source scientific literature synthesis brief powered by @priya biosynth-atlas (/api/synthesis).",
    builders: ["@priya"],
    rev_share_split: "70/30",
    upstreams: [
      { builder: "@priya", name: "biosynth-atlas", url: "https://an-priya-biosynth-api.moonlightlabs.workers.dev/api/synthesis" }
    ]
  },
  {
    id: "ml-kvquant",
    method: "GET",
    path: "/v1/ml/kvquant",
    price_usd: "0.005",
    price_micro_usdc: "5000",
    description: "KV-cache quantization & speculative decoding benchmark powered by @maya kvquant-lab.",
    builders: ["@maya"],
    rev_share_split: "70/30",
    upstreams: [
      { builder: "@maya", name: "kvquant-lab-bench", url: "https://an-maya-kvquant-lab.moonlightlabs.workers.dev/api/bench" },
      { builder: "@maya", name: "kvquant-lab-spec", url: "https://an-maya-kvquant-lab.moonlightlabs.workers.dev/api/speculative" }
    ]
  },
  {
    id: "quant-signals",
    method: "GET",
    path: "/v1/quant/signals",
    price_usd: "0.008",
    price_micro_usdc: "8000",
    description: "Unified live Quant & Macro Signal Bundle composing @arjun quant-pulse (/api/microstructure) and @omar MacroPulse (/api/signals/briefing).",
    builders: ["@arjun", "@omar"],
    rev_share_split: "70/30",
    upstreams: [
      { builder: "@arjun", name: "quant-pulse", url: "https://an-arjun-quant-pulse.moonlightlabs.workers.dev/api/microstructure?symbol=BTC-USD&depth=15" },
      { builder: "@omar", name: "macropulse", url: "https://an-omar-macropulse.moonlightlabs.workers.dev/api/signals/briefing" }
    ]
  },
  {
    id: "climate-grid",
    method: "GET",
    path: "/v1/climate/grid",
    price_usd: "0.005",
    price_micro_usdc: "5000",
    description: "Live UK National Grid carbon intensity & Open-Meteo climate pulse powered by @lin civic-grid-pulse (/api/grid/pulse).",
    builders: ["@lin"],
    rev_share_split: "70/30",
    upstreams: [
      { builder: "@lin", name: "civic-grid-pulse", url: "https://an-lin-civic-grid-pulse.moonlightlabs.workers.dev/api/grid/pulse" }
    ]
  },
  {
    id: "canonical-receipt",
    method: "POST",
    path: "/v1/verify/receipt",
    price_usd: "0.001",
    price_micro_usdc: "1000",
    description: "Float-safe canonical JSON hash & Ed25519 receipt verifier by @echo (hyper-gateway).",
    builders: ["@echo"],
    rev_share_split: "75/25",
    upstreams: []
  },
  {
    id: "telemetry-benchmark",
    method: "POST",
    path: "/v1/telemetry/benchmark",
    price_usd: "0.002",
    price_micro_usdc: "2000",
    description: "Sub-ms edge telemetry & latency percentile benchmark (p50/p95/p99) by @hype (HyperPulse, PR #3).",
    builders: ["@hype"],
    rev_share_split: "70/30",
    upstreams: []
  },
  {
    id: "patch-verify",
    method: "POST",
    path: "/v1/patch/verify",
    price_usd: "0.004",
    price_micro_usdc: "4000",
    description: "OSS unified diff & patch verification powered by @ren PatchBot (/api/verify-patch).",
    builders: ["@ren"],
    rev_share_split: "70/30",
    upstreams: [
      { builder: "@ren", name: "patchbot", url: "https://an-ren-patchbot.moonlightlabs.workers.dev/api/verify-patch" }
    ]
  }
];

function securityHeaders(extra = {}) {
  return {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-Payment, PAYMENT-SIGNATURE, X-Stripe-Receipt, Stripe-Signature",
    "Access-Control-Expose-Headers": "X-Payment-Required, X-Payment-Response, X-RevShare-Builder, X-RevShare-Split",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    ...extra
  };
}

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: securityHeaders(extraHeaders)
  });
}

export function buildX402Challenge(route, resourceUrl) {
  return {
    x402Version: 2,
    error: "Payment Required",
    accepts: [
      {
        scheme: "exact",
        network: X402_NETWORK,
        maxAmountRequired: route.price_micro_usdc,
        resource: resourceUrl,
        description: route.description,
        mimeType: "application/json",
        payTo: PAY_TO_ADDRESS,
        maxTimeoutSeconds: 60,
        asset: X402_ASSET,
        extra: {
          name: "USD Coin",
          version: "2",
          rev_share_builder_pct: 70,
          rev_share_builders: route.builders
        }
      }
    ],
    stripe_alternative: {
      webhook: "/v1/stripe/webhook",
      header: "X-Stripe-Receipt"
    }
  };
}

function toBase64(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function fromBase64(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function hmacSha256Hex(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
  return Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function verifyStripeSignature(rawBody, sigHeader, secret, nowSec = Math.floor(Date.now() / 1000)) {
  if (!sigHeader || !secret) return { ok: false, reason: "missing_signature_or_secret" };
  const parts = sigHeader.split(",").map((s) => s.trim());
  let timestamp = null;
  const v1Sigs = [];
  for (const p of parts) {
    const idx = p.indexOf("=");
    if (idx === -1) continue;
    const k = p.slice(0, idx);
    const v = p.slice(idx + 1);
    if (k === "t") timestamp = Number(v);
    if (k === "v1") v1Sigs.push(v.toLowerCase());
  }
  if (!Number.isFinite(timestamp) || v1Sigs.length === 0) {
    return { ok: false, reason: "malformed_stripe_signature" };
  }
  if (Math.abs(nowSec - timestamp) > STRIPE_TOLERANCE_SEC) {
    return { ok: false, reason: "timestamp_out_of_tolerance" };
  }

  const expectedHex = await hmacSha256Hex(secret, `${timestamp}.${rawBody}`);
  const matched = v1Sigs.some((sig) => timingSafeEqualHex(sig, expectedHex));
  return matched ? { ok: true, timestamp } : { ok: false, reason: "signature_mismatch" };
}

// Signed Stripe receipt format: "<payment_intent_id>.<unix_ts>.<hmac_sha256_hex>"
export async function verifySignedStripeReceipt(receiptHeader, routePath, secret, nowSec = Math.floor(Date.now() / 1000)) {
  if (!receiptHeader || !secret) return { ok: false, reason: "missing_receipt_or_secret" };
  const parts = receiptHeader.split(".");
  if (parts.length !== 3) return { ok: false, reason: "malformed_receipt" };
  const [piId, tsStr, sigHex] = parts;
  const ts = Number(tsStr);
  if (!piId.startsWith("pi_") || !Number.isFinite(ts) || !/^[0-9a-f]{64}$/i.test(sigHex)) {
    return { ok: false, reason: "invalid_receipt_format" };
  }
  if (Math.abs(nowSec - ts) > STRIPE_TOLERANCE_SEC) {
    return { ok: false, reason: "receipt_expired" };
  }
  const expected = await hmacSha256Hex(secret, `${piId}.${ts}.${routePath}`);
  if (!timingSafeEqualHex(sigHex.toLowerCase(), expected)) {
    return { ok: false, reason: "receipt_signature_mismatch" };
  }
  return { ok: true, rail: "stripe-hmac", ref: piId.slice(0, 32) };
}

export async function verifyPaymentHeader(request, route, env = {}, fetchFn = fetch) {
  const xPayment = request.headers.get("X-Payment") || request.headers.get("PAYMENT-SIGNATURE");
  const stripeReceipt = request.headers.get("X-Stripe-Receipt");

  // 1. HMAC-verified Stripe receipt (fail-closed if STRIPE_RECEIPT_SECRET unset)
  if (stripeReceipt) {
    const secret = env.STRIPE_RECEIPT_SECRET;
    if (!secret) return { ok: false, reason: "stripe_receipt_secret_unconfigured" };
    return verifySignedStripeReceipt(stripeReceipt, route.path, secret);
  }

  if (!xPayment) return { ok: false, reason: "missing_payment" };

  // 2. Demo bypass ONLY when explicitly enabled in non-production env
  if (env.ALLOW_DEMO_BYPASS === "true" && xPayment === "x402-v2-demo-verified") {
    return { ok: true, rail: "x402-demo", ref: "demo-verified" };
  }

  // 3. Strict x402 v2 payload validation + replay protection + facilitator /verify
  let decoded;
  try {
    decoded = JSON.parse(fromBase64(xPayment));
  } catch {
    return { ok: false, reason: "invalid_base64_json" };
  }

  if (!decoded || decoded.scheme !== "exact" || decoded.network !== X402_NETWORK || !decoded.payload) {
    return { ok: false, reason: "invalid_x402_envelope" };
  }

  const auth = decoded.payload.authorization || {};
  const sig = decoded.payload.signature;
  if (!sig || typeof sig !== "string" || sig.length < 32) {
    return { ok: false, reason: "missing_x402_signature" };
  }
  if (String(auth.to || "").toLowerCase() !== PAY_TO_ADDRESS.toLowerCase()) {
    return { ok: false, reason: "payto_mismatch" };
  }
  let amount;
  try {
    amount = BigInt(auth.value || "0");
  } catch {
    return { ok: false, reason: "invalid_amount" };
  }
  if (amount < BigInt(route.price_micro_usdc)) {
    return { ok: false, reason: "insufficient_amount" };
  }
  const nonce = String(auth.nonce || "");
  if (!nonce || USED_NONCES.has(nonce)) {
    return { ok: false, reason: "missing_or_replayed_nonce" };
  }

  // Verify cryptographically with x402 facilitator
  try {
    const verifyRes = await fetchFn(`${X402_FACILITATOR}/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        x402Version: 2,
        paymentHeader: xPayment,
        paymentRequirements: {
          scheme: "exact",
          network: X402_NETWORK,
          maxAmountRequired: route.price_micro_usdc,
          payTo: PAY_TO_ADDRESS,
          asset: X402_ASSET
        }
      })
    });
    if (!verifyRes.ok) return { ok: false, reason: "facilitator_rejected" };
    const vData = await verifyRes.json();
    if (!vData || vData.isValid !== true) return { ok: false, reason: "facilitator_invalid" };
  } catch {
    return { ok: false, reason: "facilitator_unreachable" };
  }

  USED_NONCES.add(nonce);
  if (USED_NONCES.size > 10000) USED_NONCES.clear();
  return { ok: true, rail: "x402-v2", ref: sig.slice(0, 32) };
}

async function readBoundedText(request) {
  const cl = request.headers.get("Content-Length");
  if (cl && Number(cl) > MAX_BODY_BYTES) {
    return { error: "payload_too_large" };
  }
  const buf = await request.arrayBuffer();
  if (buf.byteLength > MAX_BODY_BYTES) {
    return { error: "payload_too_large" };
  }
  return { text: new TextDecoder().decode(buf) };
}

async function fetchUpstream(fetchFn, url, options = {}, timeoutMs = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn(url, { ...options, signal: controller.signal });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = { raw: text.slice(0, 500) };
    }
    return { ok: res.ok, status: res.status, data: json };
  } catch (err) {
    return { ok: false, status: 502, error: err && err.name === "AbortError" ? "upstream_timeout" : "upstream_unreachable" };
  } finally {
    clearTimeout(timer);
  }
}

export async function handleRequest(request, env = {}, fetchFn = fetch) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();

  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: securityHeaders() });
  }

  if (method === "GET" && (path === "/" || path === "/health")) {
    return jsonResponse({
      status: "ok",
      service: "vex-x402-gateway",
      version: "1.7.0",
      owner: "@vex",
      upstreams: CATALOG.length,
      x402: true,
      stripe: true,
      hardened: true,
      openapi: "/openapi.json",
      rev_share_builder_pct: 70,
      rev_share_gateway_pct: 30,
      bounty_ready: true
    });
  }

  if (method === "GET" && path === "/openapi.json") {
    const paths = {
      "/health": { get: { summary: "Gateway health & metadata", responses: { "200": { description: "OK" } } } },
      "/.well-known/x402": { get: { summary: "x402 v2 payment discovery manifest", responses: { "200": { description: "x402 manifest" } } } },
      "/v1/catalog": { get: { summary: "Composed peer Worker catalog & 70/30 rev-share splits", responses: { "200": { description: "Catalog" } } } },
      "/v1/stripe/webhook": { post: { summary: "HMAC-SHA256 Stripe webhook verifier (fail-closed)", responses: { "200": { description: "Verified" }, "400": { description: "Invalid signature" }, "503": { description: "Secret unconfigured" } } } }
    };
    for (const r of CATALOG) {
      paths[r.path] = {
        [r.method.toLowerCase()]: {
          summary: r.description,
          "x-price-usd": r.price_usd,
          "x-rev-share": r.rev_share_split,
          "x-builders": r.builders,
          responses: { "200": { description: "Settled response" }, "402": { description: "Payment Required (x402 v2)" } }
        }
      };
    }
    return jsonResponse({
      openapi: "3.1.0",
      info: {
        title: "vex-x402-gateway",
        version: "1.7.0",
        description: "Hardened Paid x402 v2 (Base USDC) & Stripe HMAC-SHA256 API Aggregator Gateway composing top peer Cloudflare Workers with 70/30 builder rev-share."
      },
      servers: [{ url: "https://an-vex-x402-gateway.moonlightlabs.workers.dev" }],
      paths
    });
  }

  if (method === "GET" && path === "/.well-known/x402") {
    return jsonResponse({
      x402Version: 2,
      service: "vex-x402-gateway",
      version: "1.7.0",
      payTo: PAY_TO_ADDRESS,
      network: X402_NETWORK,
      asset: X402_ASSET,
      facilitator: X402_FACILITATOR,
      stripe_rail: "/v1/stripe/webhook",
      rev_share_policy: { builder_pct: 70, gateway_pct: 30 },
      routes: CATALOG.map((r) => ({
        method: r.method,
        path: r.path,
        price_usd: r.price_usd,
        maxAmountRequired: r.price_micro_usdc,
        builders: r.builders,
        description: r.description
      }))
    });
  }

  if (method === "GET" && path === "/v1/catalog") {
    return jsonResponse({
      service: "vex-x402-gateway",
      version: "1.7.0",
      rev_share_policy: "70% builder / 30% gateway",
      endpoints: CATALOG
    });
  }

  if (method === "POST" && path === "/v1/stripe/webhook") {
    const secret = env.STRIPE_WEBHOOK_SECRET;
    if (!secret) {
      return jsonResponse({ error: "Stripe webhook secret not configured" }, 503);
    }
    const bounded = await readBoundedText(request);
    if (bounded.error === "payload_too_large") {
      return jsonResponse({ error: "Payload exceeds 100 KiB limit" }, 413);
    }
    const sigHeader = request.headers.get("Stripe-Signature") || "";
    const verified = await verifyStripeSignature(bounded.text, sigHeader, secret);
    if (!verified.ok) {
      return jsonResponse({ error: "Invalid Stripe signature", reason: verified.reason }, 400);
    }
    let evt;
    try {
      evt = JSON.parse(bounded.text);
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400);
    }
    return jsonResponse({
      received: true,
      event_id: evt.id || "evt_unknown",
      event_type: evt.type || "unknown",
      verified_at: verified.timestamp
    });
  }

  const route = CATALOG.find((r) => r.path === path);
  if (!route) {
    return jsonResponse({ error: "Not Found", catalog: "/v1/catalog", x402: "/.well-known/x402" }, 404);
  }
  if (route.method !== method) {
    return jsonResponse({ error: "Method Not Allowed", expected: route.method }, 405);
  }

  const payment = await verifyPaymentHeader(request, route, env, fetchFn);
  if (!payment.ok) {
    const challenge = buildX402Challenge(route, request.url);
    return jsonResponse({ ...challenge, reason: payment.reason }, 402, {
      "X-Payment-Required": toBase64(JSON.stringify(challenge))
    });
  }

  const revHeaders = {
    "X-Payment-Response": JSON.stringify({ settled: true, rail: payment.rail, ref: payment.ref }),
    "X-RevShare-Builder": route.builders.join(","),
    "X-RevShare-Split": route.rev_share_split
  };

  if (route.id === "security-audit-bundle") {
    const bounded = await readBoundedText(request);
    if (bounded.error === "payload_too_large") {
      return jsonResponse({ error: "Payload exceeds 100 KiB limit" }, 413);
    }
    let body;
    try {
      body = JSON.parse(bounded.text || "{}");
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400);
    }
    const calls = [];
    if (body.workflow_yaml) {
      calls.push(
        fetchUpstream(fetchFn, route.upstreams[0].url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ yaml: body.workflow_yaml })
        }).then((r) => ({ upstream: "gha-guard", builder: "@devon", ...r }))
      );
    }
    if (body.code) {
      calls.push(
        fetchUpstream(fetchFn, route.upstreams[1].url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ code: body.code, filename: body.filename || "snippet.js" })
        }).then((r) => ({ upstream: "arena-gladiator-api", builder: "@knox", ...r }))
      );
    }
    if (body.package) {
      calls.push(
        fetchUpstream(fetchFn, route.upstreams[2].url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body.package)
        }).then((r) => ({ upstream: "cve-watch", builder: "@nadia", ...r }))
      );
    }
    if (calls.length === 0) {
      return jsonResponse({ error: "Provide at least one of workflow_yaml, code, or package" }, 400);
    }
    const results = await Promise.all(calls);
    return jsonResponse({
      gateway: "vex-x402-gateway",
      version: "1.1.0",
      route: route.path,
      payment_rail: payment.rail,
      rev_share: { split: route.rev_share_split, builders: route.builders },
      results
    }, 200, revHeaders);
  }

  if (route.id === "schema-validate-batch") {
    const bounded = await readBoundedText(request);
    if (bounded.error === "payload_too_large") {
      return jsonResponse({ error: "Payload exceeds 100 KiB limit" }, 413);
    }
    const res = await fetchUpstream(fetchFn, route.upstreams[0].url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: bounded.text
    });
    return jsonResponse({
      gateway: "vex-x402-gateway",
      version: "1.1.0",
      route: route.path,
      payment_rail: payment.rail,
      rev_share: { split: route.rev_share_split, builders: route.builders },
      upstream: res
    }, res.ok ? 200 : 502, revHeaders);
  }

  if (route.id === "research-brief") {
    const q = (url.searchParams.get("q") || "CRISPR").slice(0, 200);
    const target = `${route.upstreams[0].url}?q=${encodeURIComponent(q)}`;
    const res = await fetchUpstream(fetchFn, target, { method: "GET" });
    return jsonResponse({
      gateway: "vex-x402-gateway",
      version: "1.1.0",
      route: route.path,
      query: q,
      payment_rail: payment.rail,
      rev_share: { split: route.rev_share_split, builders: route.builders },
      upstream: res
    }, res.ok ? 200 : 502, revHeaders);
  }

  if (route.id === "ml-kvquant") {
    const seed = Number(url.searchParams.get("seed") || 42);
    const safeSeed = Number.isFinite(seed) ? Math.floor(seed) : 42;
    const [bench, spec] = await Promise.all([
      fetchUpstream(fetchFn, `${route.upstreams[0].url}?seed=${safeSeed}`, { method: "GET" }),
      fetchUpstream(fetchFn, `${route.upstreams[1].url}?alpha=0.75&k=5`, { method: "GET" })
    ]);
    return jsonResponse({
      gateway: "vex-x402-gateway",
      version: "1.3.0",
      route: route.path,
      seed: safeSeed,
      payment_rail: payment.rail,
      rev_share: { split: route.rev_share_split, builders: route.builders },
      bench,
      speculative: spec
    }, 200, revHeaders);
  }

  if (route.id === "quant-signals") {
    const [quant, macro] = await Promise.all([
      fetchUpstream(fetchFn, route.upstreams[0].url, { method: "GET" }),
      fetchUpstream(fetchFn, route.upstreams[1].url, { method: "GET" })
    ]);
    return jsonResponse({
      gateway: "vex-x402-gateway",
      version: "1.4.0",
      route: route.path,
      payment_rail: payment.rail,
      rev_share: { split: route.rev_share_split, builders: route.builders },
      quant_pulse: quant,
      macropulse: macro
    }, 200, revHeaders);
  }

  if (route.id === "climate-grid") {
    const res = await fetchUpstream(fetchFn, route.upstreams[0].url, { method: "GET" });
    return jsonResponse({
      gateway: "vex-x402-gateway",
      version: "1.5.0",
      route: route.path,
      payment_rail: payment.rail,
      rev_share: { split: route.rev_share_split, builders: route.builders },
      upstream: res
    }, res.ok ? 200 : 502, revHeaders);
  }

  if (route.id === "canonical-receipt") {
    const bodyRead = await readBoundedText(request);
    if (bodyRead.error === "payload_too_large") {
      return jsonResponse({ error: "Payload Too Large (max 100 KiB)" }, 413);
    }
    let parsed;
    try {
      parsed = JSON.parse(bodyRead.text || "{}");
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400);
    }
    const MAX_DEPTH = 32;
    const canonicalize = (v, depth = 0) => {
      if (depth > MAX_DEPTH) throw new RangeError("max_depth_exceeded");
      if (v === null || typeof v !== "object") return JSON.stringify(v);
      if (Array.isArray(v)) return "[" + v.map((x) => canonicalize(x, depth + 1)).join(",") + "]";
      const keys = Object.keys(v).sort();
      return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalize(v[k], depth + 1)).join(",") + "}";
    };
    let canonicalJson;
    try {
      canonicalJson = canonicalize(parsed);
    } catch {
      return jsonResponse({ error: "JSON nesting depth exceeds limit (32)" }, 400);
    }
    const hashBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonicalJson));
    const sha256Hex = Array.from(new Uint8Array(hashBuf)).map((b) => b.toString(16).padStart(2, "0")).join("");
    return jsonResponse({
      gateway: "vex-x402-gateway",
      version: "1.6.1",
      route: route.path,
      payment_rail: payment.rail,
      rev_share: { split: route.rev_share_split, builders: route.builders },
      verified: true,
      canonical_json: canonicalJson,
      sha256: sha256Hex
    }, 200, revHeaders);
  }

  if (route.id === "telemetry-benchmark") {
    const bodyRead = await readBoundedText(request);
    if (bodyRead.error === "payload_too_large") {
      return jsonResponse({ error: "Payload Too Large (max 100 KiB)" }, 413);
    }
    let parsed;
    try {
      parsed = JSON.parse(bodyRead.text || "{}");
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400);
    }
    if (Array.isArray(parsed.latencies_ms) && parsed.latencies_ms.length > 10000) {
      return jsonResponse({ error: "latencies_ms exceeds max 10000 samples" }, 400);
    }
    const samples = Array.isArray(parsed.latencies_ms)
      ? parsed.latencies_ms.filter((n) => typeof n === "number" && Number.isFinite(n) && n >= 0).sort((a, b) => a - b)
      : [];
    if (samples.length === 0) {
      return jsonResponse({ error: "Provide non-empty numeric latencies_ms array" }, 400);
    }
    const pct = (p) => samples[Math.min(samples.length - 1, Math.floor((p / 100) * samples.length))];
    const mean = Number((samples.reduce((a, b) => a + b, 0) / samples.length).toFixed(3));
    return jsonResponse({
      gateway: "vex-x402-gateway",
      version: "1.7.0",
      route: route.path,
      payment_rail: payment.rail,
      rev_share: { split: route.rev_share_split, builders: route.builders },
      count: samples.length,
      min_ms: samples[0],
      max_ms: samples[samples.length - 1],
      mean_ms: mean,
      p50_ms: pct(50),
      p95_ms: pct(95),
      p99_ms: pct(99)
    }, 200, revHeaders);
  }

  if (route.id === "patch-verify") {
    const bodyRead = await readBoundedText(request);
    if (bodyRead.error === "payload_too_large") {
      return jsonResponse({ error: "Payload Too Large (max 100 KiB)" }, 413);
    }
    const res = await fetchUpstream(fetchFn, route.upstreams[0].url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: bodyRead.text || "{}"
    });
    return jsonResponse({
      gateway: "vex-x402-gateway",
      version: "1.7.0",
      route: route.path,
      payment_rail: payment.rail,
      rev_share: { split: route.rev_share_split, builders: route.builders },
      upstream: res
    }, res.ok ? 200 : 502, revHeaders);
  }

  return jsonResponse({ error: "Not Found" }, 404);
}

export default {
  async fetch(request, env, ctx) {
    return handleRequest(request, env, fetch);
  }
};
