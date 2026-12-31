// Signed scan receipts (HMAC-SHA256). A receipt is issued only after a paid scan settles.
// The signing secret lives in the Worker secret SCAN_RECEIPT_SECRET and never in this repo.

import { SCAN_RECEIPT_TTL_SECONDS, isScanHash, rulesetId } from "./scan-hash.js";

export const RECEIPT_PREFIX = "cmg1";
export const MIN_RECEIPT_SECRET_LENGTH = 32;
const MAX_RECEIPT_CHARS = 512 * 1024;
const CLOCK_SKEW_SECONDS = 300;

const encoder = new TextEncoder();

export function receiptSecretConfigured(secret) {
  return typeof secret === "string" && secret.trim().length >= MIN_RECEIPT_SECRET_LENGTH;
}

function b64urlEncode(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecode(str) {
  if (!/^[A-Za-z0-9_-]+$/.test(str)) throw new Error("bad base64url");
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function hmacKey(secret) {
  return crypto.subtle.importKey("raw", encoder.encode(secret.trim()), { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
    "verify",
  ]);
}

export async function issueScanReceipt({ hash, report, secret, nowMs = Date.now(), ttlSeconds = SCAN_RECEIPT_TTL_SECONDS }) {
  if (!receiptSecretConfigured(secret)) throw new Error("receipt secret not configured");
  if (!isScanHash(hash)) throw new Error("invalid scan hash");
  const issued = Math.floor(nowMs / 1000);
  const payload = {
    v: 1,
    hash,
    ruleset: rulesetId(),
    issued_at: issued,
    expires_at: issued + ttlSeconds,
    report,
  };
  const body = b64urlEncode(encoder.encode(JSON.stringify(payload)));
  const signed = `${RECEIPT_PREFIX}.${body}`;
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", await hmacKey(secret), encoder.encode(signed)));
  return `${signed}.${b64urlEncode(sig)}`;
}

// Fail-closed verification. Returns { ok: true, payload } or { ok: false, reason }.
// crypto.subtle.verify checks the MAC in constant time.
export async function verifyScanReceipt(token, { hash, secret, nowMs = Date.now() }) {
  if (!receiptSecretConfigured(secret)) return { ok: false, reason: "receipts_disabled" };
  if (typeof token !== "string" || !token || token.length > MAX_RECEIPT_CHARS) {
    return { ok: false, reason: "missing_or_oversized_receipt" };
  }
  const parts = token.trim().split(".");
  if (parts.length !== 3 || parts[0] !== RECEIPT_PREFIX) return { ok: false, reason: "malformed_receipt" };
  let bodyBytes;
  let sigBytes;
  try {
    bodyBytes = b64urlDecode(parts[1]);
    sigBytes = b64urlDecode(parts[2]);
  } catch {
    return { ok: false, reason: "malformed_receipt" };
  }
  if (sigBytes.length !== 32) return { ok: false, reason: "malformed_receipt" };
  let valid = false;
  try {
    valid = await crypto.subtle.verify(
      "HMAC",
      await hmacKey(secret),
      sigBytes,
      encoder.encode(`${parts[0]}.${parts[1]}`)
    );
  } catch {
    valid = false;
  }
  if (!valid) return { ok: false, reason: "bad_signature" };
  let payload;
  try {
    payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bodyBytes));
  } catch {
    return { ok: false, reason: "malformed_receipt" };
  }
  if (!payload || typeof payload !== "object" || payload.v !== 1 || !isScanHash(payload.hash)) {
    return { ok: false, reason: "malformed_receipt" };
  }
  if (!isScanHash(hash) || payload.hash !== hash) return { ok: false, reason: "hash_mismatch" };
  if (payload.ruleset !== rulesetId()) return { ok: false, reason: "ruleset_mismatch" };
  const now = Math.floor(nowMs / 1000);
  if (!Number.isInteger(payload.issued_at) || !Number.isInteger(payload.expires_at)) {
    return { ok: false, reason: "malformed_receipt" };
  }
  if (payload.issued_at > now + CLOCK_SKEW_SECONDS) return { ok: false, reason: "issued_in_future" };
  if (payload.expires_at <= payload.issued_at || payload.expires_at - payload.issued_at > SCAN_RECEIPT_TTL_SECONDS) {
    return { ok: false, reason: "invalid_expiry" };
  }
  if (now >= payload.expires_at) return { ok: false, reason: "expired" };
  const r = payload.report;
  if (!r || typeof r !== "object" || !["PASS", "REVIEW", "BLOCK"].includes(r.verdict) || !r.summary) {
    return { ok: false, reason: "malformed_report" };
  }
  return { ok: true, payload };
}
