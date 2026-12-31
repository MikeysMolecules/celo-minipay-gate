import test from "node:test";
import assert from "node:assert/strict";
import { handleRequest } from "../worker/index.js";
import { computeScanHash } from "../src/scan-hash.js";
import { issueScanReceipt } from "../src/scan-receipt.js";
import { checkReceiptReuse } from "../src/remote-reuse.js";

const ORIGIN = "https://celo-minipay-gate.intergalacticunlimited.com";
const SECRET = "dummy-scan-receipt-secret-for-tests-only-0001";
const ENV = {
  PAY_TO_ADDRESS: "0x0d75872c1C3C72A26f3F1eDD403D47b13A37aC0E",
  FACILITATOR_URL: "https://api.x402.celo.org",
  X402_API_KEY: "x402_test_key",
  SCAN_RECEIPT_SECRET: SECRET,
};
const FILES = [
  { path: "src/pay.ts", content: 'const USDC = "0xcebA9300f2b948710d2653dD7B07f33A8B32118C"; parseEther(usdcAmount);' },
  { path: "src/ok.ts", content: "export const a = 1;" },
];

function paymentHeader() {
  const nowSec = Math.floor(Date.now() / 1000);
  return btoa(JSON.stringify({
    x402Version: 2,
    accepted: { scheme: "exact", network: "eip155:42220", asset: "0xcebA9300f2b948710d2653dD7B07f33A8B32118C", amount: "10000", payTo: ENV.PAY_TO_ADDRESS },
    payload: {
      signature: "0x" + "11".repeat(64) + "1b",
      authorization: {
        from: "0x1111111111111111111111111111111111111111",
        to: ENV.PAY_TO_ADDRESS,
        value: "10000",
        validAfter: String(nowSec - 10),
        validBefore: String(nowSec + 100),
        nonce: "0x" + "22".repeat(32),
      },
    },
  }));
}

function mockFacilitator(calls) {
  return async (url) => {
    calls.push(url);
    if (url.endsWith("/verify")) return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    if (url.endsWith("/settle")) return new Response(JSON.stringify({ success: true, network: "eip155:42220" }), { status: 200 });
    throw new Error("unexpected url " + url);
  };
}

async function paidScan(files = FILES, env = ENV, nowMs) {
  const calls = [];
  const res = await handleRequest(
    new Request(ORIGIN + "/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": paymentHeader() },
      body: JSON.stringify({ files }),
    }),
    env,
    { fetchImpl: mockFacilitator(calls), nowMs }
  );
  return { res, calls, body: await res.json() };
}

async function lookup(hash, receipt, opts = {}) {
  const res = await handleRequest(
    new Request(ORIGIN + "/result/" + hash + (opts.query || ""), { method: "GET", headers: receipt ? { "X-Scan-Receipt": receipt } : {} }),
    opts.env || ENV,
    { nowMs: opts.nowMs }
  );
  return { status: res.status, body: await res.json() };
}

test("paid scan issues a receipt bound to the scan hash", async () => {
  const { res, calls, body } = await paidScan();
  assert.equal(res.status, 200);
  assert.equal(calls.length, 2);
  assert.equal(body.scan_hash, await computeScanHash(FILES));
  assert.ok(body.scan_receipt && body.scan_receipt.token.startsWith("cmg1."));
  assert.equal(body.scan_receipt.ttl_seconds, 86400);
  assert.equal(res.headers.get("X-Scan-Receipt"), body.scan_receipt.token);
  assert.equal(body.verdict, "BLOCK");
});

test("no receipt secret: paid scan still works and issues no receipt", async () => {
  const { res, body } = await paidScan(FILES, { ...ENV, SCAN_RECEIPT_SECRET: undefined });
  assert.equal(res.status, 200);
  assert.equal(body.scan_receipt, undefined);
  assert.equal(body.verdict, "BLOCK");
});

test("reuse hit: same files in a different order and with backslash paths return the prior result free", async () => {
  const { body } = await paidScan();
  const reordered = [FILES[1], { ...FILES[0], path: "src\\pay.ts" }];
  const hash = await computeScanHash(reordered);
  assert.equal(hash, body.scan_hash);
  const hit = await lookup(hash, body.scan_receipt.token);
  assert.equal(hit.status, 200);
  assert.equal(hit.body.reuse, true);
  assert.equal(hit.body.report.verdict, "BLOCK");
  assert.deepEqual(hit.body.report.findings, body.findings);

  const post = await handleRequest(
    new Request(ORIGIN + "/result", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ hash, receipt: body.scan_receipt.token }) }),
    ENV
  );
  assert.equal(post.status, 200);
  assert.equal((await post.json()).reuse, true);
});

test("reuse miss: no receipt, or a receipt for other files, is refused", async () => {
  const { body } = await paidScan();
  const none = await lookup(body.scan_hash, "");
  assert.equal(none.status, 404);
  assert.equal(none.body.reuse, false);
  assert.equal(none.body.reason, "missing_receipt");

  const otherHash = await computeScanHash([{ path: "src/other.ts", content: "x" }]);
  const wrong = await lookup(otherHash, body.scan_receipt.token);
  assert.equal(wrong.status, 404);
  assert.equal(wrong.body.reason, "hash_mismatch");
  assert.equal(wrong.body.report, undefined);
});

test("reuse refuses an expired receipt", async () => {
  const t0 = Date.now();
  const { body } = await paidScan(FILES, ENV, t0);
  const ok = await lookup(body.scan_hash, body.scan_receipt.token, { nowMs: t0 + 3600 * 1000 });
  assert.equal(ok.status, 200);
  const old = await lookup(body.scan_hash, body.scan_receipt.token, { nowMs: t0 + 25 * 3600 * 1000 });
  assert.equal(old.status, 404);
  assert.equal(old.body.reason, "expired");
});

test("reuse refuses a tampered receipt", async () => {
  const { body } = await paidScan();
  const parts = body.scan_receipt.token.split(".");
  const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString());
  payload.report.verdict = "PASS";
  payload.report.findings = [];
  const forged = parts[0] + "." + Buffer.from(JSON.stringify(payload)).toString("base64url") + "." + parts[2];
  const res = await lookup(body.scan_hash, forged);
  assert.equal(res.status, 404);
  assert.equal(res.body.reason, "bad_signature");
  assert.equal(res.body.report, undefined);
});

test("reuse refuses a receipt signed for another ruleset", async () => {
  const hash = await computeScanHash(FILES);
  const token = await issueScanReceipt({ hash, report: { verdict: "PASS", summary: {} }, secret: SECRET });
  const parts = token.split(".");
  // Re-sign is impossible without the secret; simulate a ruleset change by checking a payload whose ruleset differs.
  const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString());
  payload.ruleset = "0.9.0+ruleset.0";
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const bodyPart = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = Buffer.from(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(parts[0] + "." + bodyPart))).toString("base64url");
  const res = await lookup(hash, parts[0] + "." + bodyPart + "." + sig);
  assert.equal(res.status, 404);
  assert.equal(res.body.reason, "ruleset_mismatch");
});

test("reuse refuses when the Worker has a different secret or none", async () => {
  const { body } = await paidScan();
  const rotated = await lookup(body.scan_hash, body.scan_receipt.token, { env: { ...ENV, SCAN_RECEIPT_SECRET: SECRET + "-rotated" } });
  assert.equal(rotated.body.reuse, false);
  const off = await lookup(body.scan_hash, body.scan_receipt.token, { env: { ...ENV, SCAN_RECEIPT_SECRET: undefined } });
  assert.equal(off.status, 503);
  assert.equal(off.body.reason, "receipts_disabled");
});

test("final mode refuses reuse even with a valid receipt", async () => {
  const { body } = await paidScan();
  const viaQuery = await lookup(body.scan_hash, body.scan_receipt.token, { query: "?final=1" });
  assert.equal(viaQuery.status, 409);
  assert.equal(viaQuery.body.reason, "final_mode_requires_fresh_scan");
  const viaPost = await handleRequest(
    new Request(ORIGIN + "/result", { method: "POST", body: JSON.stringify({ hash: body.scan_hash, receipt: body.scan_receipt.token, final: true }) }),
    ENV
  );
  assert.equal(viaPost.status, 409);
});

test("client helper accepts a real hit and rejects final mode", async () => {
  const { body } = await paidScan();
  const fetchImpl = (url, init) => handleRequest(new Request(url, init), ENV);
  const hit = await checkReceiptReuse({ baseUrl: ORIGIN, files: [...FILES].reverse(), receipt: body.scan_receipt.token, fetchImpl });
  assert.equal(hit.reuse, true);
  assert.equal(hit.report.verdict, "BLOCK");
  const changed = await checkReceiptReuse({ baseUrl: ORIGIN, files: [{ ...FILES[0], content: "changed" }, FILES[1]], receipt: body.scan_receipt.token, fetchImpl });
  assert.equal(changed.reuse, false);
  const fin = await checkReceiptReuse({ baseUrl: ORIGIN, files: FILES, receipt: body.scan_receipt.token, final: true, fetchImpl });
  assert.equal(fin.reuse, false);
});

test("unpaid POST /scan is still 402 and reuse lookup is rate limited per client", async () => {
  const unpaid = await handleRequest(new Request(ORIGIN + "/scan", { method: "POST", body: "{}" }), ENV);
  assert.equal(unpaid.status, 402);
  let last;
  for (let i = 0; i < 61; i++) {
    last = await handleRequest(new Request(ORIGIN + "/result/" + "a".repeat(64), { headers: { "cf-connecting-ip": "203.0.113.77" } }), ENV);
  }
  assert.equal(last.status, 429);
});
