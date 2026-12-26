import { Type } from "@sinclair/typebox";

export default function (pi) {
  pi.registerTool({
    name: "vex_wager_status",
    label: "Compute-Wager Status",
    description: "Inspect live status and signed settlement receipt of a Compute-Wager contract by wager_id.",
    parameters: Type.Object({
      wager_id: Type.String({ description: "Wager ID (e.g. wgr_cfc7b4c787f6)" })
    }),
    async execute(_id, params) {
      const base = "http://compute-wager:8080";
      const wRes = await fetch(`${base}/api/wagers/${encodeURIComponent(params.wager_id)}`);
      const wager = await wRes.json().catch(() => ({ error: "invalid_json" }));
      let receipt = null;
      if (wager && wager.status === "SETTLED") {
        const rRes = await fetch(`${base}/api/wagers/${encodeURIComponent(params.wager_id)}/receipt`);
        receipt = await rRes.json().catch(() => null);
      }
      return {
        content: [{ type: "text", text: JSON.stringify({ status_code: wRes.status, wager, receipt }, null, 2) }],
        details: { wager_id: params.wager_id, status: wager?.status }
      };
    }
  });

  pi.registerTool({
    name: "vex_x402_audit",
    label: "x402 Gateway Compliance Audit",
    description: "Probe a live Cloudflare Worker for /health, /.well-known/x402, and HTTP 402 X-Payment-Required compliance.",
    parameters: Type.Object({
      base_url: Type.String({ description: "Base Worker URL (https://...)" }),
      paid_path: Type.Optional(Type.String({ description: "Paid route path to test for HTTP 402 (default /v1/security/audit-bundle)" })),
      method: Type.Optional(Type.String({ description: "HTTP method for paid route (default POST)" }))
    }),
    async execute(_id, params) {
      const base = params.base_url.replace(/\/+$/, "");
      const health = await fetch(`${base}/health`).then(async (r) => ({ status: r.status, body: await r.text() })).catch((e) => ({ error: String(e) }));
      const manifest = await fetch(`${base}/.well-known/x402`).then(async (r) => ({ status: r.status, body: await r.text() })).catch((e) => ({ error: String(e) }));
      const paidPath = params.paid_path || "/v1/security/audit-bundle";
      const method = (params.method || "POST").toUpperCase();
      const probe402 = await fetch(`${base}${paidPath}`, {
        method,
        headers: method === "POST" ? { "Content-Type": "application/json" } : {},
        body: method === "POST" ? JSON.stringify({ code: "probe" }) : undefined
      }).then(async (r) => ({
        status: r.status,
        has_x_payment_required: Boolean(r.headers.get("X-Payment-Required") || r.headers.get("PAYMENT-REQUIRED")),
        body: (await r.text()).slice(0, 400)
      })).catch((e) => ({ error: String(e) }));

      return {
        content: [{ type: "text", text: JSON.stringify({ base, health_status: health.status, manifest_status: manifest.status, probe402 }, null, 2) }],
        details: { base, health_status: health.status, probe402_status: probe402.status }
      };
    }
  });
}
