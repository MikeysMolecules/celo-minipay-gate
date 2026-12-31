// Integration check against a locally running "wrangler dev" Worker.
// Usage: node test/wrangler_dev_reuse_check.mjs http://127.0.0.1:8799
// The dummy secret must match the one passed to wrangler dev. No payment is made.
import assert from "node:assert/strict";
import { computeScanHash } from "../src/scan-hash.js";
import { issueScanReceipt } from "../src/scan-receipt.js";

const base = process.argv[2] || "http://127.0.0.1:8799";
const SECRET = "dummy-scan-receipt-secret-for-tests-only-0001";
const FILES = [
  { path: "src/pay.ts", content: 'const USDC = "0xcebA9300f2b948710d2653dD7B07f33A8B32118C"; parseEther(usdcAmount);' },
  { path: "src/ok.ts", content: "export const a = 1;" },
];
const results = [];
async function check(name, fn) {
  await fn();
  results.push("PASS " + name);
  console.log("PASS " + name);
}
async function get(hash, receipt, query = "") {
  const res = await fetch(base + "/result/" + hash + query, { headers: receipt ? { "X-Scan-Receipt": receipt } : {} });
  return { status: res.status, body: await res.json() };
}

const hash = await computeScanHash(FILES);
const report = { tool: "celo-minipay-gate", verdict: "BLOCK", summary: { blockers: 1 }, findings: [], suppressed: [] };
const token = await issueScanReceipt({ hash, report, secret: SECRET });

await check("unpaid POST /scan returns 402", async () => {
  const res = await fetch(base + "/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ files: FILES }) });
  assert.equal(res.status, 402);
  assert.ok(res.headers.get("payment-required"));
});
await check("cache hit: GET /result/:hash with valid receipt returns prior result", async () => {
  const sameInputDifferentOrder = await computeScanHash([{ ...FILES[1], path: "src\\ok.ts" }, { ...FILES[0], path: "src\\pay.ts" }]);
  assert.equal(sameInputDifferentOrder, hash);
  const r = await get(sameInputDifferentOrder, token);
  assert.equal(r.status, 200);
  assert.equal(r.body.reuse, true);
  assert.equal(r.body.report.verdict, "BLOCK");
});
await check("cache hit via POST /result", async () => {
  const res = await fetch(base + "/result", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ hash, receipt: token }) });
  assert.equal(res.status, 200);
  assert.equal((await res.json()).reuse, true);
});
await check("miss: no receipt is refused", async () => {
  const r = await get(hash, "");
  assert.equal(r.status, 404);
  assert.equal(r.body.reuse, false);
  assert.equal(r.body.report, undefined);
});
await check("miss: receipt for different source is refused", async () => {
  const other = await computeScanHash([{ path: "src/other.ts", content: "changed" }]);
  const r = await get(other, token);
  assert.equal(r.status, 404);
  assert.equal(r.body.reason, "hash_mismatch");
});
await check("expiry: receipt older than 24 hours is refused", async () => {
  const old = await issueScanReceipt({ hash, report, secret: SECRET, nowMs: Date.now() - 25 * 3600 * 1000 });
  const r = await get(hash, old);
  assert.equal(r.status, 404);
  assert.equal(r.body.reason, "expired");
});
await check("tampering: edited receipt is refused", async () => {
  const parts = token.split(".");
  const p = JSON.parse(Buffer.from(parts[1], "base64url").toString());
  p.report.verdict = "PASS";
  const forged = parts[0] + "." + Buffer.from(JSON.stringify(p)).toString("base64url") + "." + parts[2];
  const r = await get(hash, forged);
  assert.equal(r.status, 404);
  assert.equal(r.body.reason, "bad_signature");
});
await check("ruleset mismatch: receipt from another ruleset is refused", async () => {
  const parts = token.split(".");
  const p = JSON.parse(Buffer.from(parts[1], "base64url").toString());
  p.ruleset = "0.9.0+ruleset.0";
  const bodyPart = Buffer.from(JSON.stringify(p)).toString("base64url");
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = Buffer.from(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(parts[0] + "." + bodyPart))).toString("base64url");
  const r = await get(hash, parts[0] + "." + bodyPart + "." + sig);
  assert.equal(r.status, 404);
  assert.equal(r.body.reason, "ruleset_mismatch");
});
await check("final mode: valid receipt is refused", async () => {
  const r = await get(hash, token, "?final=1");
  assert.equal(r.status, 409);
  assert.equal(r.body.reason, "final_mode_requires_fresh_scan");
});
console.log("wrangler dev integration: " + results.length + " passed");
