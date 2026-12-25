import test from "node:test";
import assert from "node:assert/strict";
import { handleRequest } from "../worker/index.js";

test("Worker GET /, /health, /preview, /openapi.json return HTTP 200", async () => {
  const rRoot = await handleRequest(new Request("https://celo-minipay-gate.intergalacticunlimited.com/"));
  assert.equal(rRoot.status, 200);
  const html = await rRoot.text();
  assert.ok(html.includes("celo-minipay-gate"));
  assert.ok(html.includes("Give This to Your AI Coding Bot"));

  const rHealth = await handleRequest(new Request("https://celo-minipay-gate.intergalacticunlimited.com/health"));
  assert.equal(rHealth.status, 200);
  const health = await rHealth.json();
  assert.equal(health.ok, true);
  assert.equal(health.network, "eip155:42220");
  assert.equal(health.verify402_compliant, true);

  const rPreview = await handleRequest(new Request("https://celo-minipay-gate.intergalacticunlimited.com/preview"));
  assert.equal(rPreview.status, 200);
  const preview = await rPreview.json();
  assert.equal(preview.report.verdict, "BLOCK");
  assert.ok(preview.report.summary.blockers >= 2);

  const rOpenApi = await handleRequest(new Request("https://celo-minipay-gate.intergalacticunlimited.com/openapi.json"));
  assert.equal(rOpenApi.status, 200);
  const spec = await rOpenApi.json();
  assert.equal(spec.openapi, "3.1.0");
});

test("Worker POST /scan returns strict verify402-compliant HTTP 402", async () => {
  const req = new Request("https://celo-minipay-gate.intergalacticunlimited.com/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ files: [{ path: "a.ts", content: "const x = 1;" }] }),
  });
  const res = await handleRequest(req, {});
  assert.equal(res.status, 402);

  const header = res.headers.get("PAYMENT-REQUIRED");
  assert.ok(header && header.length > 0, "PAYMENT-REQUIRED header must be present");
  assert.ok(header.length < 8192, `PAYMENT-REQUIRED header must be < 8192 bytes, got ${header.length}`);

  const body = await res.json();
  assert.equal(body.x402Version, 2);
  assert.ok(body.outputSchema && body.outputSchema.output && body.outputSchema.input, "outputSchema required");
  assert.ok(Array.isArray(body.accepts) && body.accepts.length === 3);
  for (const offer of body.accepts) {
    assert.equal(offer.network, "eip155:42220");
    assert.ok(offer.maxTimeoutSeconds <= 300);
    assert.equal(offer.scheme, "exact");
  }
});

test("Worker POST /scan fails closed on forged/malformed PAYMENT-SIGNATURE and oversized bodies", async () => {
  const badHeaders = [
    "not-base64!!!",
    btoa("not-json"),
    btoa(JSON.stringify({ x402Version: 1 })),
    btoa(JSON.stringify({ x402Version: 2, accepted: { network: "eip155:1", scheme: "exact" } })),
    "A".repeat(9000),
  ];
  for (const h of badHeaders) {
    const req = new Request("https://celo-minipay-gate.intergalacticunlimited.com/scan", {
      method: "POST",
      headers: { "PAYMENT-SIGNATURE": h },
    });
    const res = await handleRequest(req, {});
    assert.equal(res.status, 402);
    const body = await res.json();
    assert.ok(body.error.startsWith("invalid_payment_header"));
  }

  const hugeReq = new Request("https://celo-minipay-gate.intergalacticunlimited.com/scan", {
    method: "POST",
    headers: { "Content-Length": String(500 * 1024) },
  });
  const hugeRes = await handleRequest(hugeReq, {});
  assert.equal(hugeRes.status, 413);

  const wrongMethod = await handleRequest(new Request("https://celo-minipay-gate.intergalacticunlimited.com/scan"));
  assert.equal(wrongMethod.status, 405);

  const notFound = await handleRequest(new Request("https://celo-minipay-gate.intergalacticunlimited.com/does-not-exist"));
  assert.equal(notFound.status, 404);
});
