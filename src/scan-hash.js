// Deterministic scan-input hash shared by the CLI, the Node API, and the Worker.
// Works in Node 18+ and Cloudflare Workers (Web Crypto only, no Node built-ins).

import { RULES, VERSION } from "./constants.js";

// Bump this whenever scanner behavior or rules change without a VERSION bump.
// It is part of every scan hash, so a bump invalidates every cached result and receipt.
export const RULESET_VERSION = "1";

// How long a reusable result stays valid after the paid scan that produced it.
export const SCAN_RECEIPT_TTL_SECONDS = 24 * 60 * 60;

const encoder = new TextEncoder();

export function rulesetId() {
  return `${VERSION}+ruleset.${RULESET_VERSION}`;
}

// Paths: only backslashes become forward slashes, matching how the directory scanner
// reports relative paths. The scanner treats "./a.ts", "a//b.ts" and "a.ts" as different
// labels, so they deliberately stay different here too.
export function normalizeScanPath(p) {
  return String(p ?? "").trim().replace(/\\/g, "/");
}

function canonicalJson(value) {
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  if (value && typeof value === "object") {
    const keys = Object.keys(value).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
  }
  return JSON.stringify(value === undefined ? null : value);
}

function compareBytes(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

function lenPrefixed(bytes) {
  const head = encoder.encode(String(bytes.length) + ":");
  const out = new Uint8Array(head.length + bytes.length);
  out.set(head, 0);
  out.set(bytes, head.length);
  return out;
}

function concat(chunks) {
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

// Canonical bytes: domain tag, ruleset id, rules table, exceptions, then files sorted by
// normalized path bytes and then content bytes. Every field is length prefixed, so no
// combination of paths and contents can collide by shifting a boundary.
export function canonicalScanBytes(files, options = {}) {
  if (!Array.isArray(files)) throw new TypeError("files must be an array");
  const entries = files.map((f) => {
    const path = normalizeScanPath(f && f.path);
    const content = f && typeof f.content === "string" ? f.content : "";
    return { pathBytes: encoder.encode(path), contentBytes: encoder.encode(content) };
  });
  entries.sort((a, b) => compareBytes(a.pathBytes, b.pathBytes) || compareBytes(a.contentBytes, b.contentBytes));
  const exceptions = Array.isArray(options.exceptions) ? options.exceptions : [];
  const chunks = [
    encoder.encode("celo-minipay-gate/scan-hash/v1\n"),
    lenPrefixed(encoder.encode(rulesetId())),
    lenPrefixed(encoder.encode(canonicalJson(RULES))),
    lenPrefixed(encoder.encode(canonicalJson(exceptions))),
    encoder.encode("files:" + entries.length + "\n"),
  ];
  for (const e of entries) {
    chunks.push(lenPrefixed(e.pathBytes), lenPrefixed(e.contentBytes));
  }
  return concat(chunks);
}

export async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function computeScanHash(files, options = {}) {
  return sha256Hex(canonicalScanBytes(files, options));
}

export function isScanHash(value) {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}
