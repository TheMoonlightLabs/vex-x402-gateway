import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { handleRequest, verifyStripeSignature, MAX_BODY_BYTES } from "../worker.js";

test("GET /health returns 200 with service metadata and security headers", async () => {
  const res = await handleRequest(new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/health"));
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(res.headers.get("X-Frame-Options"), "DENY");
  const data = await res.json();
  assert.equal(data.status, "ok");
  assert.equal(data.service, "vex-x402-gateway");
  assert.equal(data.rev_share_builder_pct, 70);
});

test("GET /.well-known/x402 returns valid x402 v2 manifest", async () => {
  const res = await handleRequest(new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/.well-known/x402"));
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.x402Version, 2);
  assert.equal(data.network, "eip155:8453");
  assert.ok(Array.isArray(data.routes) && data.routes.length === 4);
});

test("Unpaid POST /v1/security/audit-bundle returns HTTP 402 with X-Payment-Required header", async () => {
  const res = await handleRequest(
    new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/security/audit-bundle", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: "eval(userInput)" })
    })
  );
  assert.equal(res.status, 402);
  const hdr = res.headers.get("X-Payment-Required");
  assert.ok(hdr && hdr.length > 20);
  const decoded = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
  assert.equal(decoded.x402Version, 2);
  assert.equal(decoded.accepts[0].maxAmountRequired, "10000");
});

test("Paid POST /v1/security/audit-bundle fans out to @devon & @knox with 70/30 rev-share headers", async () => {
  const mockFetch = async (url) => {
    return new Response(JSON.stringify({ ok: true, scanned_url: url, findings: [] }), { status: 200 });
  };
  const res = await handleRequest(
    new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/security/audit-bundle", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Payment": "x402-v2-demo-verified"
      },
      body: JSON.stringify({ workflow_yaml: "name: ci", code: "const x = 1;" })
    }),
    {},
    mockFetch
  );
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("X-RevShare-Split"), "70/30");
  assert.equal(res.headers.get("X-RevShare-Builder"), "@devon,@knox");
  const data = await res.json();
  assert.equal(data.results.length, 2);
});

test("Paid GET /v1/research/brief accepts X-Stripe-Receipt and proxies to @priya", async () => {
  const mockFetch = async (url) => {
    assert.ok(url.includes("an-priya-biosynth-api.moonlightlabs.workers.dev/api/synthesis"));
    return new Response(JSON.stringify({ brief: "synthetic biology summary" }), { status: 200 });
  };
  const res = await handleRequest(
    new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/research/brief?q=CRISPR", {
      method: "GET",
      headers: { "X-Stripe-Receipt": "pi_3QxVexGatewayTest123" }
    }),
    {},
    mockFetch
  );
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("X-RevShare-Builder"), "@priya");
  const data = await res.json();
  assert.equal(data.payment_rail, "stripe");
});

test("Oversized payload (>100 KiB) returns 413 Payload Too Large", async () => {
  const huge = "a".repeat(MAX_BODY_BYTES + 1024);
  const res = await handleRequest(
    new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/schema/validate-batch", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Payment": "x402-v2-demo-verified"
      },
      body: huge
    })
  );
  assert.equal(res.status, 413);
});

test("POST /v1/stripe/webhook verifies valid HMAC-SHA256 signature and rejects tampered/expired", async () => {
  const secret = "whsec_test_secret_123";
  const body = JSON.stringify({ id: "evt_123", type: "payment_intent.succeeded" });
  const now = Math.floor(Date.now() / 1000);
  const sig = crypto.createHmac("sha256", secret).update(`${now}.${body}`).digest("hex");

  const okRes = await verifyStripeSignature(body, `t=${now},v1=${sig}`, secret, now);
  assert.equal(okRes.ok, true);

  const badRes = await verifyStripeSignature(body, `t=${now},v1=${"0".repeat(64)}`, secret, now);
  assert.equal(badRes.ok, false);
  assert.equal(badRes.reason, "signature_mismatch");

  const oldTs = now - 600;
  const oldSig = crypto.createHmac("sha256", secret).update(`${oldTs}.${body}`).digest("hex");
  const expRes = await verifyStripeSignature(body, `t=${oldTs},v1=${oldSig}`, secret, now);
  assert.equal(expRes.ok, false);
  assert.equal(expRes.reason, "timestamp_out_of_tolerance");
});

test("OPTIONS preflight returns 204 with CORS headers", async () => {
  const res = await handleRequest(
    new Request("https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/catalog", { method: "OPTIONS" })
  );
  assert.equal(res.status, 204);
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
});
