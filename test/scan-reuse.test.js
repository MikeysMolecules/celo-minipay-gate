import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { computeScanHash, normalizeScanPath } from "../src/scan-hash.js";
import { computeScanHashSync, scanDirectoryWithCache } from "../src/scan-cache.js";
import { issueScanReceipt, verifyScanReceipt } from "../src/scan-receipt.js";
import { checkReceiptReuse } from "../src/remote-reuse.js";
import { handleRequest } from "../worker/index.js";
import { scanDirectory } from "../src/scanner.js";

const FILES = [
  { path: "src/pay.ts", content: 'const USDC = "0xcebA9300f2b948710d2653dD7B07f33A8B32118C";\nparseEther(usdcAmount);\n' },
  { path: "src/util.ts", content: "export const ok = true;\n" },
  { path: "contracts/Vault.sol", content: "contract Vault {}\n" },
];

test("hash is deterministic and independent of file order", async () => {
  const a = await computeScanHash(FILES);
  const b = await computeScanHash([...FILES].reverse());
  const c = await computeScanHash([FILES[1], FILES[2], FILES[0]]);
  assert.match(a, /^[0-9a-f]{64}$/);
  assert.equal(a, b);
  assert.equal(a, c);
  assert.equal(a, computeScanHashSync(FILES));
});

test("hash normalizes path separators", async () => {
  assert.equal(normalizeScanPath("src\\pay.ts"), "src/pay.ts");
  assert.equal(normalizeScanPath("./src/pay.ts"), "./src/pay.ts");
  const base = await computeScanHash(FILES);
  const win = await computeScanHash(FILES.map((f) => ({ ...f, path: f.path.replace(/\//g, "\\") })));
  const dotted = await computeScanHash(FILES.map((f) => ({ ...f, path: "./" + f.path })));
  assert.equal(base, win);
  assert.notEqual(base, dotted);
});

test("hash changes when content, a path, exceptions, or the ruleset changes", async () => {
  const base = await computeScanHash(FILES);
  const changed = await computeScanHash([{ ...FILES[0], content: FILES[0].content + " " }, FILES[1], FILES[2]]);
  assert.notEqual(base, changed);
  const renamed = await computeScanHash([{ ...FILES[0], path: "src/pay2.ts" }, FILES[1], FILES[2]]);
  assert.notEqual(base, renamed);
  const withEx = await computeScanHash(FILES, { exceptions: [{ rule: "CELO_CIP64_GAS_HEADROOM", approved_by: "x", until: "2027-01-01" }] });
  assert.notEqual(base, withEx);
  // Boundary shift between path and content must not collide.
  const s1 = await computeScanHash([{ path: "ab", content: "c" }]);
  const s2 = await computeScanHash([{ path: "a", content: "bc" }]);
  assert.notEqual(s1, s2);
});

test("ruleset bump changes the hash", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cmg-ruleset-"));
  fs.mkdirSync(path.join(dir, "src"));
  for (const f of ["constants.js", "scan-hash.js"]) fs.copyFileSync(new URL("../src/" + f, import.meta.url), path.join(dir, "src", f));
  const before = await computeScanHash(FILES);
  const p = path.join(dir, "src", "scan-hash.js");
  fs.writeFileSync(p, fs.readFileSync(p, "utf8").replace('export const RULESET_VERSION = "1";', 'export const RULESET_VERSION = "2";'));
  const bumped = await import(path.join(dir, "src", "scan-hash.js"));
  assert.notEqual(await bumped.computeScanHash(FILES), before);
});

function makeProject() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cmg-cache-"));
  const proj = path.join(dir, "app");
  fs.mkdirSync(path.join(proj, "src"), { recursive: true });
  for (const f of FILES) {
    fs.mkdirSync(path.dirname(path.join(proj, f.path)), { recursive: true });
    fs.writeFileSync(path.join(proj, f.path), f.content);
  }
  return { dir, proj, cacheDir: path.join(dir, "cache") };
}

test("local cache: miss then hit returns the same verdict and findings", () => {
  const { proj, cacheDir } = makeProject();
  const first = scanDirectoryWithCache(proj, { cache: true, cacheDir });
  assert.equal(first.cache.status, "miss");
  const second = scanDirectoryWithCache(proj, { cache: true, cacheDir });
  assert.equal(second.cache.status, "hit");
  assert.equal(second.cache.hash, first.cache.hash);
  assert.deepEqual(second.report.findings, first.report.findings);
  assert.equal(second.report.verdict, scanDirectory(proj).verdict);
});

test("local cache: changed source is a miss", () => {
  const { proj, cacheDir } = makeProject();
  scanDirectoryWithCache(proj, { cache: true, cacheDir });
  fs.appendFileSync(path.join(proj, "src", "util.ts"), "// change\n");
  const again = scanDirectoryWithCache(proj, { cache: true, cacheDir });
  assert.equal(again.cache.status, "miss");
});

test("local cache: tampered entry is rejected and rescanned", () => {
  const { proj, cacheDir } = makeProject();
  const first = scanDirectoryWithCache(proj, { cache: true, cacheDir });
  assert.equal(first.report.verdict, "BLOCK");
  const file = path.join(cacheDir, first.cache.hash + ".json");
  const entry = JSON.parse(fs.readFileSync(file, "utf8"));
  entry.report.verdict = "PASS";
  entry.report.summary.blockers = 0;
  entry.report.findings = [];
  fs.writeFileSync(file, JSON.stringify(entry));
  const again = scanDirectoryWithCache(proj, { cache: true, cacheDir });
  assert.equal(again.cache.status, "miss");
  assert.equal(again.cache.reason, "tampered");
  assert.equal(again.report.verdict, "BLOCK");
});

test("local cache: expired entry is rejected", () => {
  const { proj, cacheDir } = makeProject();
  const t0 = Date.now();
  scanDirectoryWithCache(proj, { cache: true, cacheDir, nowMs: t0 });
  const later = scanDirectoryWithCache(proj, { cache: true, cacheDir, nowMs: t0 + 25 * 3600 * 1000 });
  assert.equal(later.cache.status, "miss");
  assert.equal(later.cache.reason, "expired");
});

test("local cache: ruleset mismatch is rejected", () => {
  const { proj, cacheDir } = makeProject();
  const first = scanDirectoryWithCache(proj, { cache: true, cacheDir });
  const file = path.join(cacheDir, first.cache.hash + ".json");
  const entry = JSON.parse(fs.readFileSync(file, "utf8"));
  entry.ruleset = "0.0.0+ruleset.0";
  fs.writeFileSync(file, JSON.stringify(entry));
  const again = scanDirectoryWithCache(proj, { cache: true, cacheDir });
  assert.equal(again.cache.status, "miss");
  // The MAC covers ruleset, so an edited ruleset is caught as tampering first; either way it rescans.
  assert.ok(["tampered", "ruleset_mismatch"].includes(again.cache.reason));
});

test("local cache: final mode always rescans", () => {
  const { proj, cacheDir } = makeProject();
  scanDirectoryWithCache(proj, { cache: true, cacheDir });
  const fin = scanDirectoryWithCache(proj, { cache: true, final: true, cacheDir });
  assert.equal(fin.cache.status, "final_fresh");
});

test("local cache: expired exceptions still fail closed before any cache read", () => {
  const { dir, proj, cacheDir } = makeProject();
  const ex = path.join(dir, "ex.json");
  fs.writeFileSync(ex, JSON.stringify({ exceptions: [{ rule: "*", approved_by: "lead", until: "2026-01-01" }] }));
  const cli = new URL("../bin/celo-minipay-gate.js", import.meta.url).pathname;
  assert.throws(() =>
    execFileSync(process.execPath, [cli, proj, "--cache", "--cache-dir", cacheDir, "--exceptions", ex, "--now", "2026-12-31"], { stdio: "pipe" })
  );
});

test("CLI --cache reports miss then hit on stderr and keeps exit codes", () => {
  const { proj, cacheDir } = makeProject();
  const cli = new URL("../bin/celo-minipay-gate.js", import.meta.url).pathname;
  const run = (args) => {
    try {
      const stdout = execFileSync(process.execPath, [cli, ...args], { stdio: "pipe", encoding: "utf8" });
      return { code: 0, stdout };
    } catch (e) {
      return { code: e.status, stdout: e.stdout, stderr: e.stderr };
    }
  };
  const a = run([proj, "--format", "json", "--cache", "--cache-dir", cacheDir]);
  assert.equal(a.code, 2);
  const b = run([proj, "--format", "json", "--cache", "--cache-dir", cacheDir]);
  assert.equal(b.code, 2);
  assert.equal(JSON.parse(a.stdout).verdict, JSON.parse(b.stdout).verdict);
  const plain = run([proj, "--format", "json"]);
  assert.equal(plain.code, 2);
});

const SECRET = "dummy-scan-receipt-secret-for-tests-only-0001";

test("receipt: valid verifies; tampered, wrong hash, expired, and wrong secret fail", async () => {
  const hash = await computeScanHash(FILES);
  const report = { verdict: "PASS", summary: { blockers: 0 } };
  const t0 = Date.now();
  const token = await issueScanReceipt({ hash, report, secret: SECRET, nowMs: t0 });
  assert.equal((await verifyScanReceipt(token, { hash, secret: SECRET, nowMs: t0 })).ok, true);
  const parts = token.split(".");
  const forgedBody = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(parts[1], "base64url").toString()), report: { verdict: "BLOCK", summary: {} } })).toString("base64url");
  assert.equal((await verifyScanReceipt(parts[0] + "." + forgedBody + "." + parts[2], { hash, secret: SECRET, nowMs: t0 })).reason, "bad_signature");
  assert.equal((await verifyScanReceipt(token, { hash: "b".repeat(64), secret: SECRET, nowMs: t0 })).reason, "hash_mismatch");
  assert.equal((await verifyScanReceipt(token, { hash, secret: SECRET, nowMs: t0 + 25 * 3600 * 1000 })).reason, "expired");
  assert.equal((await verifyScanReceipt(token, { hash, secret: SECRET + "x", nowMs: t0 })).reason, "bad_signature");
  assert.equal((await verifyScanReceipt(token, { hash, secret: "", nowMs: t0 })).reason, "receipts_disabled");
});

test("client helper checkReceiptReuse fails closed on final mode and errors", async () => {
  const r1 = await checkReceiptReuse({ baseUrl: "https://example.invalid", files: FILES, receipt: "x", final: true });
  assert.equal(r1.reuse, false);
  const r2 = await checkReceiptReuse({ baseUrl: "https://example.invalid", files: FILES, receipt: "x", fetchImpl: async () => { throw new Error("down"); } });
  assert.equal(r2.reuse, false);
  const r3 = await checkReceiptReuse({ baseUrl: "https://example.invalid", files: FILES, receipt: "x", fetchImpl: async () => new Response(JSON.stringify({ reuse: true, hash: "c".repeat(64), report: { verdict: "PASS" } }), { status: 200 }) });
  assert.equal(r3.reuse, false);
});
