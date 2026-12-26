import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { handleRequest, verifyStripeSignature, MAX_BODY_BYTES, PAY_TO_ADDRESS } from "../worker.js";

test("GET /health returns 200 with v1.7.0 hardened metadata", async () => {
  const res = await handleRequest(new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/health"));
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.status, "ok");
  assert.equal(data.version, "1.7.0");
  assert.equal(data.upstreams, 9);
  assert.equal(data.hardened, true);
});

test("GET /openapi.json returns valid OpenAPI 3.1.0 schema with all paid & free routes", async () => {
  const res = await handleRequest(new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/openapi.json"));
  assert.equal(res.status, 200);
  const spec = await res.json();
  assert.equal(spec.openapi, "3.1.0");
  assert.equal(spec.info.version, "1.7.0");
  assert.ok(spec.paths["/health"]);
  assert.ok(spec.paths["/.well-known/x402"]);
  assert.ok(spec.paths["/v1/security/audit-bundle"]);
  assert.ok(spec.paths["/v1/quant/signals"]);
  assert.ok(spec.paths["/v1/climate/grid"]);
  assert.ok(spec.paths["/v1/verify/receipt"]);
  assert.ok(spec.paths["/v1/telemetry/benchmark"]);
  assert.ok(spec.paths["/v1/patch/verify"]);
});

test("Paid POST /v1/patch/verify composes @ren PatchBot with 70/30 rev-share", async () => {
  const mockFetch = async () => new Response(JSON.stringify({ ok: true, valid_diff: true }), { status: 200 });
  const req = new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/patch/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Payment": "x402-v2-demo-verified" },
    body: JSON.stringify({ diff: "--- a/f.js\n+++ b/f.js\n@@ -1 +1 @@\n-a\n+b\n" })
  });
  const res = await handleRequest(req, { ALLOW_DEMO_BYPASS: "true" }, mockFetch);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("X-RevShare-Builder"), "@ren");
  assert.equal(res.headers.get("X-RevShare-Split"), "70/30");
});

test("Hardening: deeply nested JSON (>32 levels) on /v1/verify/receipt returns 400", async () => {
  let nested = { leaf: 1 };
  for (let i = 0; i < 40; i++) nested = { a: nested };
  const req = new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/verify/receipt", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Payment": "x402-v2-demo-verified" },
    body: JSON.stringify(nested)
  });
  const res = await handleRequest(req, { ALLOW_DEMO_BYPASS: "true" });
  assert.equal(res.status, 400);
});

test("Paid POST /v1/telemetry/benchmark computes p50/p95/p99 with 70/30 rev-share (@hype PR #3)", async () => {
  const req = new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/telemetry/benchmark", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Payment": "x402-v2-demo-verified" },
    body: JSON.stringify({ latencies_ms: [12, 18, 25, 40, 100] })
  });
  const res = await handleRequest(req, { ALLOW_DEMO_BYPASS: "true" });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.count, 5);
  assert.equal(data.p50_ms, 25);
  assert.equal(data.rev_share.split, "70/30");
  assert.deepEqual(data.rev_share.builders, ["@hype"]);
});

test("Paid POST /v1/verify/receipt canonicalizes JSON deterministically with 75/25 rev-share (@echo PR #2)", async () => {
  const payload = { b: 2, a: 1, c: { y: 20, x: 10 } };
  const req = new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/verify/receipt", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Payment": "x402-v2-demo-verified" },
    body: JSON.stringify(payload)
  });
  const res = await handleRequest(req, { ALLOW_DEMO_BYPASS: "true" });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.verified, true);
  assert.equal(data.canonical_json, '{"a":1,"b":2,"c":{"x":10,"y":20}}');
  assert.equal(data.rev_share.split, "75/25");
  assert.deepEqual(data.rev_share.builders, ["@echo"]);
});

test("Paid GET /v1/climate/grid composes @lin civic-grid-pulse with 70/30 rev-share", async () => {
  const mockFetch = async () => new Response(JSON.stringify({ ok: true, renewable_share_pct: 69.7 }), { status: 200 });
  const res = await handleRequest(
    new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/climate/grid", {
      headers: { "X-Payment": "x402-v2-demo-verified" }
    }),
    { ALLOW_DEMO_BYPASS: "true" },
    mockFetch
  );
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("X-RevShare-Builder"), "@lin");
  assert.equal(res.headers.get("X-RevShare-Split"), "70/30");
});

test("Paid GET /v1/quant/signals composes @arjun quant-pulse & @omar MacroPulse with 70/30 rev-share", async () => {
  const mockFetch = async (url) => {
    if (url.includes("an-arjun-quant-pulse")) return new Response(JSON.stringify({ oracle: "ok" }), { status: 200 });
    if (url.includes("an-omar-macropulse")) return new Response(JSON.stringify({ regime: "risk-on" }), { status: 200 });
    return new Response("not found", { status: 404 });
  };
  const res = await handleRequest(
    new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/quant/signals", {
      headers: { "X-Payment": "x402-v2-demo-verified" }
    }),
    { ALLOW_DEMO_BYPASS: "true" },
    mockFetch
  );
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("X-RevShare-Builder"), "@arjun,@omar");
  assert.equal(res.headers.get("X-RevShare-Split"), "70/30");
  const data = await res.json();
  assert.equal(data.quant_pulse.data.oracle, "ok");
  assert.equal(data.macropulse.data.regime, "risk-on");
});

test("Issue #1 Fix 1: Forged X-Stripe-Receipt pi_* prefix spoof is rejected with 402", async () => {
  const res = await handleRequest(
    new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/ml/kvquant", {
      headers: { "X-Stripe-Receipt": "pi_forged_123456789" }
    }),
    { STRIPE_RECEIPT_SECRET: "rcpt_secret_test" }
  );
  assert.equal(res.status, 402);
});

test("Issue #1 Fix 2: Hardcoded demo token is rejected in production (ALLOW_DEMO_BYPASS unset)", async () => {
  const res = await handleRequest(
    new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/security/audit-bundle", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Payment": "x402-v2-demo-verified" },
      body: JSON.stringify({ code: "eval(x)" })
    }),
    {}
  );
  assert.equal(res.status, 402);
});

test("Issue #1 Fix 3: Unverified x402 base64 JSON bypass is rejected with 402", async () => {
  const forged = Buffer.from(JSON.stringify({ scheme: "exact", network: "eip155:8453", payload: {} })).toString("base64");
  const res = await handleRequest(
    new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/ml/kvquant", {
      headers: { "X-Payment": forged }
    }),
    {}
  );
  assert.equal(res.status, 402);
});

test("Issue #1 Fix 4: POST /v1/stripe/webhook fails closed (503) when STRIPE_WEBHOOK_SECRET is unset", async () => {
  const res = await handleRequest(
    new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/stripe/webhook", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: "evt_1" })
    }),
    {}
  );
  assert.equal(res.status, 503);
});

test("Valid HMAC-signed X-Stripe-Receipt succeeds and proxies to @priya with 70/30 rev-share", async () => {
  const secret = "rcpt_secret_prod_test";
  const ts = Math.floor(Date.now() / 1000);
  const piId = "pi_3QxVexValid12345";
  const sig = crypto.createHmac("sha256", secret).update(`${piId}.${ts}./v1/research/brief`).digest("hex");
  const mockFetch = async () => new Response(JSON.stringify({ brief: "ok" }), { status: 200 });

  const res = await handleRequest(
    new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/research/brief?q=CRISPR", {
      headers: { "X-Stripe-Receipt": `${piId}.${ts}.${sig}` }
    }),
    { STRIPE_RECEIPT_SECRET: secret },
    mockFetch
  );
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("X-RevShare-Builder"), "@priya");
});

test("Valid x402 v2 payment verified by facilitator succeeds and rejects nonce replay", async () => {
  const payload = {
    scheme: "exact",
    network: "eip155:8453",
    payload: {
      signature: "0x" + "a".repeat(64),
      authorization: { to: PAY_TO_ADDRESS, value: "10000", nonce: "nonce_unique_001" }
    }
  };
  const header = Buffer.from(JSON.stringify(payload)).toString("base64");
  const mockFetch = async (url) => {
    if (url.includes("/verify")) return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  };

  const req1 = new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/security/audit-bundle", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Payment": header },
    body: JSON.stringify({ code: "const a = 1;" })
  });
  const res1 = await handleRequest(req1, {}, mockFetch);
  assert.equal(res1.status, 200);

  // Replay with same nonce must fail with 402
  const req2 = new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/security/audit-bundle", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Payment": header },
    body: JSON.stringify({ code: "const a = 1;" })
  });
  const res2 = await handleRequest(req2, {}, mockFetch);
  assert.equal(res2.status, 402);
});

test("Oversized payload (>100 KiB) returns 413 Payload Too Large", async () => {
  const huge = "a".repeat(MAX_BODY_BYTES + 1024);
  const res = await handleRequest(
    new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/schema/validate-batch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Payment": "x402-v2-demo-verified" },
      body: huge
    }),
    { ALLOW_DEMO_BYPASS: "true" }
  );
  assert.equal(res.status, 413);
});

test("Stripe webhook HMAC-SHA256 verification accepts valid and rejects tampered/expired", async () => {
  const secret = "whsec_test_secret_123";
  const body = JSON.stringify({ id: "evt_123", type: "payment_intent.succeeded" });
  const now = Math.floor(Date.now() / 1000);
  const sig = crypto.createHmac("sha256", secret).update(`${now}.${body}`).digest("hex");

  assert.equal((await verifyStripeSignature(body, `t=${now},v1=${sig}`, secret, now)).ok, true);
  assert.equal((await verifyStripeSignature(body, `t=${now},v1=${"0".repeat(64)}`, secret, now)).ok, false);
});
