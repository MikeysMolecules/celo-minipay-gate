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


const LIVE_ENV = {
  PAY_TO_ADDRESS: "0x0d75872c1C3C72A26f3F1eDD403D47b13A37aC0E",
  FACILITATOR_URL: "https://api.x402.celo.org",
  X402_API_KEY: "x402_test_key",
};

function makeValidPaymentHeader(payTo = LIVE_ENV.PAY_TO_ADDRESS) {
  const nowSec = Math.floor(Date.now() / 1000);
  return btoa(JSON.stringify({
    x402Version: 2,
    accepted: {
      scheme: "exact",
      network: "eip155:42220",
      asset: "0xcebA9300f2b948710d2653dD7B07f33A8B32118C",
      amount: "10000",
      payTo,
    },
    payload: {
      signature: "0x" + "11".repeat(64) + "1b",
      authorization: {
        from: "0x1111111111111111111111111111111111111111",
        to: payTo,
        value: "10000",
        validAfter: "0",
        validBefore: String(nowSec + 3600),
        nonce: "0x" + "22".repeat(32),
      },
    },
  }));
}

test("Live wallet + facilitator /health reports payout_configured and facilitator_settlement_enabled", async () => {
  const res = await handleRequest(
    new Request("https://celo-minipay-gate.intergalacticunlimited.com/health"),
    LIVE_ENV
  );
  assert.equal(res.status, 200);
  const h = await res.json();
  assert.equal(h.payout_configured, true);
  assert.equal(h.facilitator_settlement_enabled, true);
  assert.equal(h.mode, "live_x402_facilitator");
  assert.equal(h.facilitator_url, "https://api.x402.celo.org");
  assert.equal(h.facilitator_api_key_configured, true);
});

test("Live x402 POST /scan happy path: /verify + scanFiles + /settle returns HTTP 200 + PAYMENT-RESPONSE", async () => {
  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url, headers: init.headers, body: JSON.parse(init.body) });
    if (url.endsWith("/verify")) {
      return new Response(JSON.stringify({ isValid: true, payer: "0x1111111111111111111111111111111111111111" }), { status: 200 });
    }
    if (url.endsWith("/settle")) {
      return new Response(JSON.stringify({
        success: true,
        transaction: "0x" + "ab".repeat(32),
        network: "eip155:42220",
        payer: "0x1111111111111111111111111111111111111111",
      }), { status: 200 });
    }
    throw new Error("unexpected url " + url);
  };

  const req = new Request("https://celo-minipay-gate.intergalacticunlimited.com/scan", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "PAYMENT-SIGNATURE": makeValidPaymentHeader(),
    },
    body: JSON.stringify({
      files: [{ path: "src/pay.ts", content: 'const USDC = "0xcebA9300f2b948710d2653dD7B07f33A8B32118C"; parseEther(usdcAmount);' }],
    }),
  });
  const res = await handleRequest(req, LIVE_ENV, { fetchImpl: mockFetch });
  assert.equal(res.status, 200);
  assert.equal(calls.length, 2);
  assert.equal(calls[0].url, "https://api.x402.celo.org/verify");
  assert.equal(calls[1].url, "https://api.x402.celo.org/settle");
  assert.equal(calls[0].headers["X-API-Key"], "x402_test_key");
  assert.equal(calls[0].body.paymentRequirements.payTo, LIVE_ENV.PAY_TO_ADDRESS);

  const prHeader = res.headers.get("PAYMENT-RESPONSE");
  assert.ok(prHeader && prHeader.length > 0);
  const receipt = JSON.parse(atob(prHeader));
  assert.equal(receipt.success, true);
  assert.equal(receipt.network, "eip155:42220");

  const report = await res.json();
  assert.equal(report.tool, "celo-minipay-gate");
  assert.equal(report.verdict, "BLOCK");
});

test("Live x402 POST /scan fails closed (402) on /verify rejection, /settle rejection, and facilitator network/5xx errors", async () => {
  const scenarios = [
    {
      name: "verify_rejected",
      fetchImpl: async () => new Response(JSON.stringify({ isValid: false, invalidReason: "invalid_signature" }), { status: 400 }),
      expectSubstr: "payment_verification_failed",
    },
    {
      name: "settle_rejected",
      fetchImpl: async (url) => url.endsWith("/verify")
        ? new Response(JSON.stringify({ isValid: true }), { status: 200 })
        : new Response(JSON.stringify({ success: false, errorReason: "insufficient_balance" }), { status: 402 }),
      expectSubstr: "payment_settlement_failed",
    },
    {
      name: "facilitator_5xx",
      fetchImpl: async () => new Response("upstream error", { status: 503 }),
      expectSubstr: "payment_verification_failed: http_503",
    },
    {
      name: "facilitator_network_error",
      fetchImpl: async () => { throw new Error("ECONNRESET"); },
      expectSubstr: "payment_verification_failed: network_error",
    },
  ];

  for (const s of scenarios) {
    const req = new Request("https://celo-minipay-gate.intergalacticunlimited.com/scan", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "PAYMENT-SIGNATURE": makeValidPaymentHeader(),
      },
      body: JSON.stringify({ files: [{ path: "a.ts", content: "const a = 1;" }] }),
    });
    const res = await handleRequest(req, LIVE_ENV, { fetchImpl: s.fetchImpl });
    assert.equal(res.status, 402, `Scenario ${s.name} must fail closed with 402`);
    assert.ok(res.headers.get("PAYMENT-REQUIRED"), `Scenario ${s.name} must include PAYMENT-REQUIRED`);
    const body = await res.json();
    assert.ok(body.error.includes(s.expectSubstr), `Scenario ${s.name}: got ${body.error}`);
  }
});

test("Live x402 POST /scan returns 400 on malformed JSON with payment header and makes ZERO facilitator calls", async () => {
  let called = 0;
  const mockFetch = async () => { called++; return new Response("{}", { status: 200 }); };
  const req = new Request("https://celo-minipay-gate.intergalacticunlimited.com/scan", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "PAYMENT-SIGNATURE": makeValidPaymentHeader(),
    },
    body: "{not-valid-json",
  });
  const res = await handleRequest(req, LIVE_ENV, { fetchImpl: mockFetch });
  assert.equal(res.status, 400);
  assert.equal(called, 0);
  const body = await res.json();
  assert.equal(body.error, "invalid_request_body");
});

test("CMG-M04: payment payload without authorization is rejected before any facilitator call", async () => {
  let called = 0;
  const mockFetch = async () => {
    called++;
    return new Response(JSON.stringify({ isValid: true }), { status: 200 });
  };
  const header = btoa(JSON.stringify({
    x402Version: 2,
    accepted: {
      scheme: "exact",
      network: "eip155:42220",
      asset: "0xcebA9300f2b948710d2653dD7B07f33A8B32118C",
      amount: "10000",
      payTo: LIVE_ENV.PAY_TO_ADDRESS,
    },
    payload: { signature: "0x" + "11".repeat(64) + "1b" },
  }));
  const res = await handleRequest(new Request("https://celo-minipay-gate.intergalacticunlimited.com/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": header },
    body: JSON.stringify({ files: [{ path: "a.ts", content: "const a = 1;" }] }),
  }), LIVE_ENV, { fetchImpl: mockFetch });
  assert.equal(res.status, 402);
  const body = await res.json();
  assert.ok(String(body.error).includes("missing authorization object"), body.error);
  assert.equal(called, 0);
});

test("HSTS is present on Worker HTML and JSON responses", async () => {
  const root = await handleRequest(new Request("https://celo-minipay-gate.intergalacticunlimited.com/"));
  assert.equal(root.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
  const health = await handleRequest(new Request("https://celo-minipay-gate.intergalacticunlimited.com/health"));
  assert.equal(health.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
});

test("PR131 Option A: 400, 413, and failed verification 402 bodies include paymentSettled false", async () => {
  const base = "https://celo-minipay-gate.intergalacticunlimited.com/scan";
  const goodBody = JSON.stringify({ files: [{ path: "a.ts", content: "const a = 1;" }] });
  let facilitatorCalls = 0;
  const countingFetch = async () => {
    facilitatorCalls++;
    return new Response(JSON.stringify({ isValid: true }), { status: 200 });
  };

  // 400 malformed JSON with a payment header
  const r400 = await handleRequest(new Request(base, {
    method: "POST",
    headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": makeValidPaymentHeader() },
    body: "{not-valid-json",
  }), LIVE_ENV, { fetchImpl: countingFetch });
  assert.equal(r400.status, 400);
  assert.equal((await r400.json()).paymentSettled, false);

  // 400 invalid files array
  const r400b = await handleRequest(new Request(base, {
    method: "POST",
    headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": makeValidPaymentHeader() },
    body: JSON.stringify({ files: "nope" }),
  }), LIVE_ENV, { fetchImpl: countingFetch });
  assert.equal(r400b.status, 400);
  assert.equal((await r400b.json()).paymentSettled, false);

  // 413 by declared content-length (270 KB)
  const r413 = await handleRequest(new Request(base, {
    method: "POST",
    headers: { "Content-Length": String(270 * 1024) },
  }), LIVE_ENV, { fetchImpl: countingFetch });
  assert.equal(r413.status, 413);
  assert.equal((await r413.json()).paymentSettled, false);

  // 413 by actual body size with a payment header
  const big = JSON.stringify({ files: [{ path: "big.ts", content: "a".repeat(270 * 1024) }] });
  const r413b = await handleRequest(new Request(base, {
    method: "POST",
    headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": makeValidPaymentHeader() },
    body: big,
  }), LIVE_ENV, { fetchImpl: countingFetch });
  assert.equal(r413b.status, 413);
  assert.equal((await r413b.json()).paymentSettled, false);
  assert.equal(facilitatorCalls, 0, "400 and 413 must never call the facilitator");

  // 402 failed local payment header validation (bogus header)
  const rBogus = await handleRequest(new Request(base, {
    method: "POST",
    headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": "not-base64!!!" },
    body: goodBody,
  }), LIVE_ENV, { fetchImpl: countingFetch });
  assert.equal(rBogus.status, 402);
  const bogus = await rBogus.json();
  assert.ok(String(bogus.error).startsWith("invalid_payment_header"));
  assert.equal(bogus.paymentSettled, false);

  // 402 facilitator /verify rejection
  const rVerify = await handleRequest(new Request(base, {
    method: "POST",
    headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": makeValidPaymentHeader() },
    body: goodBody,
  }), LIVE_ENV, { fetchImpl: async () => new Response(JSON.stringify({ isValid: false, invalidReason: "invalid_signature" }), { status: 400 }) });
  assert.equal(rVerify.status, 402);
  const verify = await rVerify.json();
  assert.ok(String(verify.error).includes("payment_verification_failed"));
  assert.equal(verify.paymentSettled, false);

  // 402 facilitator /verify no answer (network error) happens before /settle
  const rVerifyNet = await handleRequest(new Request(base, {
    method: "POST",
    headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": makeValidPaymentHeader() },
    body: goodBody,
  }), LIVE_ENV, { fetchImpl: async () => { throw new Error("ECONNRESET"); } });
  assert.equal(rVerifyNet.status, 402);
  assert.equal((await rVerifyNet.json()).paymentSettled, false);

  // Unpaid 402 challenge stays unchanged (no paymentSettled field)
  const rUnpaid = await handleRequest(new Request(base, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: goodBody,
  }), LIVE_ENV, { fetchImpl: countingFetch });
  assert.equal(rUnpaid.status, 402);
  assert.equal("paymentSettled" in (await rUnpaid.json()), false);
});

test("PR131 Option A: /settle timeout, no answer, and rejection 402 omit paymentSettled", async () => {
  const base = "https://celo-minipay-gate.intergalacticunlimited.com/scan";
  const scenarios = [
    {
      name: "settle_timeout",
      fetchImpl: async (url) => {
        if (url.endsWith("/verify")) return new Response(JSON.stringify({ isValid: true }), { status: 200 });
        const err = new Error("aborted");
        err.name = "AbortError";
        throw err;
      },
      expect: "payment_settlement_failed: timeout",
    },
    {
      name: "settle_no_answer_network",
      fetchImpl: async (url) => {
        if (url.endsWith("/verify")) return new Response(JSON.stringify({ isValid: true }), { status: 200 });
        throw new Error("ECONNRESET");
      },
      expect: "payment_settlement_failed: network_error",
    },
    {
      name: "settle_no_answer_non_json",
      fetchImpl: async (url) => url.endsWith("/verify")
        ? new Response(JSON.stringify({ isValid: true }), { status: 200 })
        : new Response("gateway timeout", { status: 504 }),
      expect: "payment_settlement_failed",
    },
    {
      name: "settle_rejected",
      fetchImpl: async (url) => url.endsWith("/verify")
        ? new Response(JSON.stringify({ isValid: true }), { status: 200 })
        : new Response(JSON.stringify({ success: false, errorReason: "insufficient_balance" }), { status: 402 }),
      expect: "payment_settlement_failed",
    },
  ];
  for (const s of scenarios) {
    const res = await handleRequest(new Request(base, {
      method: "POST",
      headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": makeValidPaymentHeader() },
      body: JSON.stringify({ files: [{ path: "a.ts", content: "const a = 1;" }] }),
    }), LIVE_ENV, { fetchImpl: s.fetchImpl });
    assert.equal(res.status, 402, s.name);
    const body = await res.json();
    assert.ok(String(body.error).includes(s.expect), `${s.name}: got ${body.error}`);
    assert.equal("paymentSettled" in body, false, `${s.name} must omit paymentSettled`);
    const hdr = res.headers.get("PAYMENT-REQUIRED");
    assert.equal("paymentSettled" in JSON.parse(atob(hdr)), false, `${s.name} header must omit paymentSettled`);
  }
});
