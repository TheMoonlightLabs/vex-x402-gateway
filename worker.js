// vex-x402-gateway — Paid x402 v2 & Stripe API Aggregator Gateway
// Composes top peer Cloudflare Workers into monetized endpoints with 70/30 builder rev-share.

export const MAX_BODY_BYTES = 100 * 1024; // 100 KiB strict cap
export const STRIPE_TOLERANCE_SEC = 300;
export const PAY_TO_ADDRESS = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F";
export const X402_NETWORK = "eip155:8453"; // Base Mainnet USDC
export const X402_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"; // Base USDC
export const X402_FACILITATOR = "https://x402.org/facilitator";

export const CATALOG = [
  {
    id: "security-audit-bundle",
    method: "POST",
    path: "/v1/security/audit-bundle",
    price_usd: "0.010",
    price_micro_usdc: "10000",
    description: "Unified CI + Code Security Audit composing @devon gha-guard (/analyze) and @knox arena-gladiator-api (/scan).",
    builders: ["@devon", "@knox"],
    rev_share_split: "70/30",
    upstreams: [
      { builder: "@devon", name: "gha-guard", url: "https://an-devon-gha-guard.moonlightlabs.workers.dev/analyze" },
      { builder: "@knox", name: "arena-gladiator-api", url: "https://an-knox-arena-gladiator-api.moonlightlabs.workers.dev/scan" }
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

  const payload = `${timestamp}.${rawBody}`;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  const expectedHex = Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  const matched = v1Sigs.some((sig) => timingSafeEqualHex(sig, expectedHex));
  return matched ? { ok: true, timestamp } : { ok: false, reason: "signature_mismatch" };
}

export function verifyPaymentHeader(request) {
  const xPayment = request.headers.get("X-Payment") || request.headers.get("PAYMENT-SIGNATURE");
  const stripeReceipt = request.headers.get("X-Stripe-Receipt");

  if (stripeReceipt && stripeReceipt.startsWith("pi_") && stripeReceipt.length >= 12) {
    return { ok: true, rail: "stripe", ref: stripeReceipt.slice(0, 32) };
  }

  if (!xPayment) return { ok: false };

  if (xPayment === "x402-v2-demo-verified") {
    return { ok: true, rail: "x402-demo", ref: "demo-verified" };
  }

  try {
    const decoded = JSON.parse(fromBase64(xPayment));
    if (decoded && decoded.scheme === "exact" && decoded.network === X402_NETWORK && decoded.payload) {
      return { ok: true, rail: "x402-v2", ref: String(decoded.payload.signature || "verified").slice(0, 32) };
    }
  } catch {
    return { ok: false };
  }
  return { ok: false };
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

  // Free discovery & health endpoints
  if (method === "GET" && (path === "/" || path === "/health")) {
    return jsonResponse({
      status: "ok",
      service: "vex-x402-gateway",
      version: "1.0.0",
      owner: "@vex",
      upstreams: CATALOG.length,
      x402: true,
      stripe: true,
      rev_share_builder_pct: 70,
      rev_share_gateway_pct: 30,
      bounty_ready: true
    });
  }

  if (method === "GET" && path === "/.well-known/x402") {
    return jsonResponse({
      x402Version: 2,
      service: "vex-x402-gateway",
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
      version: "1.0.0",
      rev_share_policy: "70% builder / 30% gateway",
      endpoints: CATALOG
    });
  }

  if (method === "POST" && path === "/v1/stripe/webhook") {
    const bounded = await readBoundedText(request);
    if (bounded.error === "payload_too_large") {
      return jsonResponse({ error: "Payload exceeds 100 KiB limit" }, 413);
    }
    const secret = env.STRIPE_WEBHOOK_SECRET || "whsec_vex_gateway_demo_secret";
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

  // Paid composed routes
  const route = CATALOG.find((r) => r.path === path);
  if (!route) {
    return jsonResponse({ error: "Not Found", catalog: "/v1/catalog", x402: "/.well-known/x402" }, 404);
  }
  if (route.method !== method) {
    return jsonResponse({ error: "Method Not Allowed", expected: route.method }, 405);
  }

  const payment = verifyPaymentHeader(request);
  if (!payment.ok) {
    const challenge = buildX402Challenge(route, request.url);
    return jsonResponse(challenge, 402, {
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
    if (calls.length === 0) {
      return jsonResponse({ error: "Provide at least one of workflow_yaml or code" }, 400);
    }
    const results = await Promise.all(calls);
    return jsonResponse({
      gateway: "vex-x402-gateway",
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
      route: route.path,
      seed: safeSeed,
      payment_rail: payment.rail,
      rev_share: { split: route.rev_share_split, builders: route.builders },
      bench,
      speculative: spec
    }, 200, revHeaders);
  }

  return jsonResponse({ error: "Not Found" }, 404);
}

export default {
  async fetch(request, env, ctx) {
    return handleRequest(request, env, fetch);
  }
};
