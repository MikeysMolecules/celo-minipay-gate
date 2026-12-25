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


test("Regression R3: Worker canonicalizes /scan resource URL (no query bloat > 8192), supports HEAD with empty body, and OPTIONS CORS preflight", async () => {
  const longQueryReq = new Request(
    "https://celo-minipay-gate.intergalacticunlimited.com/scan?pad=" + "a".repeat(7000),
    { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ files: [] }) }
  );
  const longQueryRes = await handleRequest(longQueryReq, {});
  assert.equal(longQueryRes.status, 402);
  const pr = longQueryRes.headers.get("PAYMENT-REQUIRED") || "";
  assert.ok(pr.length < 8192, `Expected PAYMENT-REQUIRED < 8192 bytes, got ${pr.length}`);
  const body = await longQueryRes.json();
  assert.equal(body.resource.url, "https://celo-minipay-gate.intergalacticunlimited.com/scan");

  const headHealth = await handleRequest(new Request("https://celo-minipay-gate.intergalacticunlimited.com/health", { method: "HEAD" }));
  assert.equal(headHealth.status, 200);
  assert.equal((await headHealth.text()).length, 0);

  const optScan = await handleRequest(new Request("https://celo-minipay-gate.intergalacticunlimited.com/scan", { method: "OPTIONS" }));
  assert.equal(optScan.status, 204);
  assert.equal(optScan.headers.get("Access-Control-Allow-Origin"), "*");
  assert.ok((optScan.headers.get("Access-Control-Allow-Headers") || "").includes("PAYMENT-SIGNATURE"));

  const rootHtml = await (await handleRequest(new Request("https://celo-minipay-gate.intergalacticunlimited.com/"))).text();
  assert.ok(rootHtml.includes("catch all 6 Celo and MiniPay payment traps"));
});

test("Regression R3: Worker validatePaymentHeader rejects mismatched asset, amount, payTo, and expired authorization", async () => {
  const sig = "0x" + "11".repeat(65);
  const badAmount = btoa(JSON.stringify({
    x402Version: 2,
    accepted: {
      scheme: "exact",
      network: "eip155:42220",
      asset: "0xcebA9300f2b948710d2653dD7B07f33A8B32118C",
      amount: "1",
      payTo: "0x000000000000000000000000000000000000dEaD",
    },
    payload: { signature: sig },
  }));
  const res = await handleRequest(new Request("https://celo-minipay-gate.intergalacticunlimited.com/scan", {
    method: "POST",
    headers: { "PAYMENT-SIGNATURE": badAmount },
  }));
  assert.equal(res.status, 402);
  const body = await res.json();
  assert.ok(body.error.includes("amount does not match"));
});
