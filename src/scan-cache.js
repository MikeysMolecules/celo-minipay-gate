// Local scan-result reuse for the CLI and Node API.
// Cache entries are authenticated with a local HMAC key so an edited entry is rejected
// and the scan runs again. Any problem with an entry means a fresh scan, never a pass.

import fs from "node:fs";
import path from "node:path";
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { canonicalScanBytes, rulesetId, SCAN_RECEIPT_TTL_SECONDS } from "./scan-hash.js";
import { collectScanInputs, scanDirectory } from "./scanner.js";

export const DEFAULT_CACHE_DIR = ".celo-minipay-gate-cache";
export const DEFAULT_CACHE_TTL_SECONDS = SCAN_RECEIPT_TTL_SECONDS;
const CLOCK_SKEW_MS = 5 * 60 * 1000;
const KEY_FILE = "cache.key";

export function computeScanHashSync(files, options = {}) {
  return createHash("sha256").update(canonicalScanBytes(files, options)).digest("hex");
}

function loadOrCreateKey(cacheDir) {
  const keyPath = path.join(cacheDir, KEY_FILE);
  try {
    const key = fs.readFileSync(keyPath);
    if (key.length >= 32) return key;
  } catch {
    // create below
  }
  fs.mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
  const key = randomBytes(32);
  try {
    fs.writeFileSync(keyPath, key, { mode: 0o600, flag: "wx" });
    return key;
  } catch {
    const existing = fs.readFileSync(keyPath);
    if (existing.length < 32) throw new Error("cache key unreadable");
    return existing;
  }
}

function mac(key, entry) {
  const { mac: _ignored, ...rest } = entry;
  return createHmac("sha256", key).update(JSON.stringify(rest)).digest("hex");
}

function readValidEntry(cacheDir, hash, nowMs, maxAgeSeconds) {
  let key;
  let entry;
  try {
    key = fs.readFileSync(path.join(cacheDir, KEY_FILE));
    if (key.length < 32) return { ok: false, reason: "missing_key" };
    entry = JSON.parse(fs.readFileSync(path.join(cacheDir, hash + ".json"), "utf8"));
  } catch {
    return { ok: false, reason: "missing" };
  }
  if (!entry || typeof entry !== "object" || typeof entry.mac !== "string" || !/^[0-9a-f]{64}$/.test(entry.mac)) {
    return { ok: false, reason: "malformed" };
  }
  const expected = Buffer.from(mac(key, entry), "hex");
  const actual = Buffer.from(entry.mac, "hex");
  if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) return { ok: false, reason: "tampered" };
  if (entry.v !== 1 || entry.hash !== hash) return { ok: false, reason: "hash_mismatch" };
  if (entry.ruleset !== rulesetId()) return { ok: false, reason: "ruleset_mismatch" };
  if (!Number.isFinite(entry.stored_at_ms) || !Number.isFinite(entry.expires_at_ms)) return { ok: false, reason: "malformed" };
  if (entry.stored_at_ms > nowMs + CLOCK_SKEW_MS) return { ok: false, reason: "stored_in_future" };
  if (nowMs >= entry.expires_at_ms) return { ok: false, reason: "expired" };
  if (nowMs - entry.stored_at_ms > maxAgeSeconds * 1000) return { ok: false, reason: "too_old" };
  const r = entry.report;
  if (!r || typeof r !== "object" || !["PASS", "REVIEW", "BLOCK"].includes(r.verdict) || !r.summary) {
    return { ok: false, reason: "malformed" };
  }
  return { ok: true, entry };
}

function writeEntry(cacheDir, hash, report, nowMs, ttlSeconds) {
  try {
    const key = loadOrCreateKey(cacheDir);
    const entry = {
      v: 1,
      hash,
      ruleset: rulesetId(),
      stored_at_ms: nowMs,
      expires_at_ms: nowMs + ttlSeconds * 1000,
      report,
    };
    entry.mac = mac(key, entry);
    const target = path.join(cacheDir, hash + ".json");
    const tmp = target + "." + randomBytes(6).toString("hex") + ".tmp";
    fs.writeFileSync(tmp, JSON.stringify(entry), { mode: 0o600 });
    fs.renameSync(tmp, target);
    return true;
  } catch {
    return false;
  }
}

// Scan a file or directory, reusing a cached result for identical input when allowed.
// options: exceptions, cache (bool), final (bool), cacheDir, cacheTtlSeconds, nowMs.
// Returns { report, cache: { hash, status, reason? } }.
// status: "disabled" | "final_fresh" | "hit" | "miss" | "miss_not_stored" | "bypassed_empty"
export function scanDirectoryWithCache(targetPath, options = {}) {
  const exceptions = Array.isArray(options.exceptions) ? options.exceptions : [];
  // Final (pre-deploy) mode always runs a fresh scan and never reads the cache.
  const useCache = options.cache === true && options.final !== true;
  if (!useCache) {
    return {
      report: scanDirectory(targetPath, { exceptions }),
      cache: { status: options.final === true ? "final_fresh" : "disabled" },
    };
  }
  const cacheDir = options.cacheDir || DEFAULT_CACHE_DIR;
  const ttl = Number.isFinite(options.cacheTtlSeconds) ? options.cacheTtlSeconds : DEFAULT_CACHE_TTL_SECONDS;
  const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
  const inputs = collectScanInputs(targetPath);
  if (inputs.length === 0) {
    // scanFiles rejects an empty list, so keep scanDirectory's own behavior here.
    return { report: scanDirectory(targetPath, { exceptions }), cache: { status: "bypassed_empty" } };
  }
  const hash = computeScanHashSync(inputs, { exceptions });
  const found = readValidEntry(cacheDir, hash, nowMs, ttl);
  if (found.ok) {
    return { report: found.entry.report, cache: { hash, status: "hit" } };
  }
  const report = scanDirectory(targetPath, { exceptions });
  const stored = writeEntry(cacheDir, hash, report, nowMs, ttl);
  return { report, cache: { hash, status: stored ? "miss" : "miss_not_stored", reason: found.reason } };
}
