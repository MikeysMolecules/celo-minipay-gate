import {
  CELO_MAINNET_ADDRESSES,
  CELO_MAINNET_CAIP2,
  RULES,
  VERSION,
  X402_CELO_TOKENS,
} from "../src/constants.js";
import { scanFiles } from "../src/core-scanner.js";
import { SCAN_RECEIPT_TTL_SECONDS, computeScanHash, isScanHash, rulesetId } from "../src/scan-hash.js";
import { issueScanReceipt, receiptSecretConfigured, verifyScanReceipt } from "../src/scan-receipt.js";
import { detectCdpKeyType, generateCdpJwt } from "../src/cdp-auth.js";

const DEFAULT_PLACEHOLDER_PAY_TO = "0x000000000000000000000000000000000000dEaD";
const MAX_REQUEST_BYTES = 256 * 1024;
const MAX_PAYMENT_HEADER_BYTES = 8192;
const MAX_TIMEOUT_SECONDS = 120;
const MAX_FILES_PER_SCAN = 200;
const FACILITATOR_VERIFY_TIMEOUT_MS = 10000;
const FACILITATOR_SETTLE_TIMEOUT_MS = 15000;
const ATOMIC_PRICE_SIX_DEC = "10000"; // 0.01 USDC / USDT / USAT (6 decimals)

// Base mainnet USDC offer, settled through the Coinbase CDP Facilitator.
// USDC on Base and its EIP-712 domain (name "USD Coin", version "2") match the x402 default asset table.
const BASE_MAINNET_CAIP2 = "eip155:8453";
const BASE_MAINNET_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const BASE_USDC_EXTRA = Object.freeze({ name: "USD Coin", version: "2" });
const CDP_FACILITATOR_ORIGIN = "https://api.cdp.coinbase.com";
const CDP_FACILITATOR_BASE_PATH = "/platform/v2/x402";

const SECURITY_HEADERS = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
};

const SCAN_CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE",
  "Access-Control-Max-Age": "86400",
};

const SAMPLE_PREVIEW_FILES = [
  {
    path: "src/pay.ts",
    content: [
      'const USDC = "0xcebA9300f2b948710d2653dD7B07f33A8B32118C";',
      "const amount = parseEther(usdcInput);",
      "const estGas = await client.estimateGas({ to, data, feeCurrency: USDC });",
      "if (balance >= amount) {",
      "  await wallet.sendTransaction({ to, data, gas: estGas, feeCurrency: USDC });",
      "}",
    ].join("\n"),
  },
];

export const SCAN_OUTPUT_SCHEMA = {
  input: {
    type: "http",
    method: "POST",
    bodyType: "json",
    bodyFields: {
      files: {
        type: "array",
        required: true,
        description: "Array of { path, content } source files to scan",
      },
    },
  },
  output: {
    type: "object",
    required: ["tool", "version", "verdict", "summary", "elapsed_ms", "findings", "suppressed"],
    properties: {
      tool: { type: "string" },
      version: { type: "string" },
      verdict: { type: "string", enum: ["PASS", "REVIEW", "BLOCK"] },
      summary: {
        type: "object",
        properties: {
          files_scanned: { type: "integer" },
          blockers: { type: "integer" },
          reviews: { type: "integer" },
          suppressed: { type: "integer" },
          total_findings: { type: "integer" },
        },
      },
      elapsed_ms: { type: "number" },
      findings: { type: "array" },
      suppressed: { type: "array" },
    },
  },
};

function isValidEvmAddress(addr) {
  return typeof addr === "string" && /^0x[0-9a-fA-F]{40}$/.test(addr);
}

function resolvePayTo(env) {
  const configured = env && typeof env.PAY_TO_ADDRESS === "string" ? env.PAY_TO_ADDRESS.trim() : "";
  if (isValidEvmAddress(configured) && configured.toLowerCase() !== DEFAULT_PLACEHOLDER_PAY_TO.toLowerCase()) {
    return { payTo: configured, configured: true };
  }
  return { payTo: DEFAULT_PLACEHOLDER_PAY_TO, configured: false };
}

function resolveFacilitator(env) {
  const rawUrl = env && typeof env.FACILITATOR_URL === "string" ? env.FACILITATOR_URL.trim().replace(/\/+$/, "") : "";
  const validUrl = /^https:\/\/[a-zA-Z0-9.-]+(?::\d+)?(?:\/.*)?$/.test(rawUrl) ? rawUrl : "";
  const apiKey = env && typeof env.X402_API_KEY === "string" ? env.X402_API_KEY.trim() : "";
  return {
    facilitatorUrl: validUrl,
    enabled: Boolean(validUrl),
    apiKey,
    apiKeyConfigured: Boolean(apiKey),
  };
}

// The Base offer is advertised only when both CDP API credentials are present and well formed,
// so the endpoint never offers a payment route it cannot verify and settle.
function resolveCdp(env) {
  const apiKeyId = env && typeof env.CDP_API_KEY_ID === "string" ? env.CDP_API_KEY_ID.trim() : "";
  const apiKeySecret = env && typeof env.CDP_API_KEY_SECRET === "string" ? env.CDP_API_KEY_SECRET.trim() : "";
  const keyType = apiKeySecret ? detectCdpKeyType(apiKeySecret) : null;
  return {
    apiKeyId,
    apiKeySecret,
    configured: Boolean(apiKeyId && keyType),
  };
}

function baseOfferEnabled(env) {
  return resolvePayTo(env).configured && resolveCdp(env).configured;
}

function toBase64Utf8(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function fromBase64Utf8(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

function buildAcceptsOffers(payTo, includeBase = false) {
  const offers = X402_CELO_TOKENS.map((t) => ({
    scheme: "exact",
    network: CELO_MAINNET_CAIP2,
    amount: ATOMIC_PRICE_SIX_DEC,
    asset: t.asset,
    payTo,
    maxTimeoutSeconds: MAX_TIMEOUT_SECONDS,
    extra: t.extra,
  }));
  if (includeBase) {
    offers.push({
      scheme: "exact",
      network: BASE_MAINNET_CAIP2,
      amount: ATOMIC_PRICE_SIX_DEC,
      asset: BASE_MAINNET_USDC,
      payTo,
      maxTimeoutSeconds: MAX_TIMEOUT_SECONDS,
      extra: { ...BASE_USDC_EXTRA },
    });
  }
  return offers;
}

// Bazaar discovery metadata (x402 v2 extensions.bazaar). The CDP Facilitator indexes a route
// after it settles a payment for an endpoint that advertises this metadata.
const SCAN_DISCOVERY_EXTENSION = Object.freeze({
  bazaar: {
    info: {
      input: {
        type: "http",
        method: "POST",
        bodyType: "json",
        body: {
          files: [{ path: "src/pay.ts", content: "const amount = parseEther(usdcInput);" }],
        },
      },
      output: {
        type: "json",
        example: {
          tool: "celo-minipay-gate",
          version: VERSION,
          verdict: "BLOCK",
          summary: { files_scanned: 1, blockers: 1, reviews: 0, suppressed: 0, total_findings: 1 },
        },
      },
    },
    schema: {
      $schema: "https://json-schema.org/draft/2020-12/schema",
      type: "object",
      properties: {
        input: {
          type: "object",
          properties: {
            type: { type: "string", const: "http" },
            method: { type: "string", enum: ["POST"] },
            bodyType: { type: "string", enum: ["json"] },
            body: {
              type: "object",
              required: ["files"],
              properties: {
                files: {
                  type: "array",
                  description: "Array of { path, content } source files to scan",
                  items: {
                    type: "object",
                    required: ["path", "content"],
                    properties: { path: { type: "string" }, content: { type: "string" } },
                  },
                },
                exceptions: { type: "array", description: "Optional expiring exception entries" },
              },
            },
          },
          required: ["type", "method", "bodyType", "body"],
          additionalProperties: false,
        },
        output: {
          type: "object",
          properties: { type: { type: "string" }, example: { type: "object" } },
          required: ["type"],
        },
      },
      required: ["input"],
    },
  },
});

export function buildPaymentRequiredPayload(requestUrl, env, errorMessage = "Payment required") {
  const { payTo, configured } = resolvePayTo(env);
  const includeBase = configured && resolveCdp(env).configured;
  const accepts = buildAcceptsOffers(payTo, includeBase);

  const payload = {
    x402Version: 2,
    error: errorMessage,
    resource: {
      url: requestUrl,
      description: "Deterministic pre-deploy scan for Celo fee-currency, CIP-64 gas, stablecoin decimal, and MiniPay bugs",
      mimeType: "application/json",
    },
    accepts,
    outputSchema: SCAN_OUTPUT_SCHEMA,
    payoutConfigured: configured,
  };
  if (includeBase) payload.extensions = SCAN_DISCOVERY_EXTENSION;
  return payload;
}

const ACCEPTED_ASSET_MAP = new Map(X402_CELO_TOKENS.map((t) => [t.asset.toLowerCase(), t]));

function validatePaymentHeader(rawHeader, env = {}) {
  if (typeof rawHeader !== "string" || !rawHeader.trim()) {
    return { ok: false, reason: "invalid_payment_header: empty header" };
  }
  const trimmed = rawHeader.trim();
  if (trimmed.length > MAX_PAYMENT_HEADER_BYTES) {
    return { ok: false, reason: "invalid_payment_header: header exceeds 8192 bytes" };
  }
  let decoded;
  try {
    decoded = fromBase64Utf8(trimmed);
  } catch {
    return { ok: false, reason: "invalid_payment_header: malformed base64" };
  }
  let parsed;
  try {
    parsed = JSON.parse(decoded);
  } catch {
    return { ok: false, reason: "invalid_payment_header: malformed JSON" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, reason: "invalid_payment_header: payload must be a JSON object" };
  }
  if (parsed.x402Version !== 2) {
    return { ok: false, reason: "invalid_payment_header: x402Version must be 2" };
  }
  const acceptedNetwork = parsed.accepted && parsed.accepted.network;
  const isBasePayment = acceptedNetwork === BASE_MAINNET_CAIP2;
  if (!parsed.accepted || (acceptedNetwork !== CELO_MAINNET_CAIP2 && !isBasePayment) || parsed.accepted.scheme !== "exact") {
    return { ok: false, reason: "invalid_payment_header: unsupported network or scheme" };
  }
  if (isBasePayment && !baseOfferEnabled(env)) {
    return { ok: false, reason: "invalid_payment_header: Base payment route not enabled" };
  }
  const asset = typeof parsed.accepted.asset === "string" ? parsed.accepted.asset.toLowerCase() : "";
  let matchedToken;
  if (isBasePayment) {
    if (asset !== BASE_MAINNET_USDC.toLowerCase()) {
      return { ok: false, reason: "invalid_payment_header: unsupported payment asset" };
    }
    matchedToken = { asset: BASE_MAINNET_USDC, extra: BASE_USDC_EXTRA };
  } else {
    matchedToken = ACCEPTED_ASSET_MAP.get(asset);
    if (!matchedToken) {
      return { ok: false, reason: "invalid_payment_header: unsupported payment asset" };
    }
  }
  if (String(parsed.accepted.amount || "") !== ATOMIC_PRICE_SIX_DEC) {
    return { ok: false, reason: "invalid_payment_header: payment amount does not match offer" };
  }
  const { payTo } = resolvePayTo(env);
  if (typeof parsed.accepted.payTo !== "string" || parsed.accepted.payTo.toLowerCase() !== payTo.toLowerCase()) {
    return { ok: false, reason: "invalid_payment_header: payTo does not match offer" };
  }
  const sig = parsed.payload && typeof parsed.payload.signature === "string" ? parsed.payload.signature : "";
  if (!/^0x[0-9a-fA-F]{130}$/.test(sig)) {
    return { ok: false, reason: "invalid_payment_header: invalid EIP-712 signature format" };
  }
  const auth = parsed.payload && parsed.payload.authorization;
  if (!auth || typeof auth !== "object" || Array.isArray(auth)) {
    return { ok: false, reason: "invalid_payment_header: missing authorization object" };
  }
  {
    if (!isValidEvmAddress(auth.from) || !isValidEvmAddress(auth.to) || auth.to.toLowerCase() !== payTo.toLowerCase()) {
      return { ok: false, reason: "invalid_payment_header: invalid authorization from/to address" };
    }
    if (String(auth.value || "") !== ATOMIC_PRICE_SIX_DEC) {
      return { ok: false, reason: "invalid_payment_header: authorization value does not match offer" };
    }
    if (typeof auth.nonce !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(auth.nonce)) {
      return { ok: false, reason: "invalid_payment_header: invalid authorization nonce" };
    }
    const nowSec = Math.floor(Date.now() / 1000);
    const validAfter = Number(auth.validAfter);
    const validBefore = Number(auth.validBefore);
    if (!Number.isFinite(validAfter) || !Number.isFinite(validBefore) || validBefore <= nowSec || validAfter > nowSec + 300 || validAfter >= validBefore) {
      return { ok: false, reason: "invalid_payment_header: authorization validity window expired or invalid" };
    }
  }
  const matchedOffer = {
    scheme: "exact",
    network: isBasePayment ? BASE_MAINNET_CAIP2 : CELO_MAINNET_CAIP2,
    amount: ATOMIC_PRICE_SIX_DEC,
    asset: matchedToken.asset,
    payTo,
    maxTimeoutSeconds: MAX_TIMEOUT_SECONDS,
    extra: matchedToken.extra,
  };
  return { ok: true, paymentPayload: parsed, matchedOffer };
}

function parseScanRequestBody(rawBody) {
  let body;
  try {
    body = JSON.parse(rawBody);
  } catch {
    return { ok: false, message: "Request body must be valid JSON" };
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, message: "Request body must be a JSON object" };
  }
  if (!Array.isArray(body.files)) {
    return { ok: false, message: "Field 'files' must be an array of { path, content } objects" };
  }
  if (body.files.length > MAX_FILES_PER_SCAN) {
    return { ok: false, message: `Too many files (max ${MAX_FILES_PER_SCAN})` };
  }
  for (let i = 0; i < body.files.length; i++) {
    const f = body.files[i];
    if (!f || typeof f !== "object" || typeof f.path !== "string" || typeof f.content !== "string") {
      return { ok: false, message: `files[${i}] must be an object with string 'path' and 'content'` };
    }
  }
  if (body.exceptions !== undefined && !Array.isArray(body.exceptions)) {
    return { ok: false, message: "Field 'exceptions' must be an array when provided" };
  }
  return { ok: true, files: body.files, exceptions: body.exceptions || [] };
}

async function callFacilitator(fetchImpl, url, bodyObj, apiKey, timeoutMs, extraHeaders = null) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const headers = {
      "Content-Type": "application/json",
      "Accept": "application/json",
    };
    if (apiKey) {
      headers["X-API-Key"] = apiKey;
    }
    if (extraHeaders) Object.assign(headers, extraHeaders);
    const res = await fetchImpl(url, {
      method: "POST",
      headers,
      body: JSON.stringify(bodyObj),
      signal: controller.signal,
    });
    let json = null;
    try {
      json = await res.json();
    } catch {
      json = null;
    }
    return { ok: res.ok, status: res.status, json };
  } catch (err) {
    const isTimeout = err && err.name === "AbortError";
    return { ok: false, status: 0, json: null, error: isTimeout ? "timeout" : "network_error" };
  } finally {
    clearTimeout(timer);
  }
}

// Calls the CDP Facilitator with a fresh Bearer JWT bound to this method, host, and path.
// Any signing failure fails closed without contacting the facilitator.
async function callCdpFacilitator(fetchImpl, env, action, bodyObj, timeoutMs) {
  const { apiKeyId, apiKeySecret } = resolveCdp(env);
  const reqPath = CDP_FACILITATOR_BASE_PATH + "/" + action;
  let jwt;
  try {
    jwt = await generateCdpJwt({
      apiKeyId,
      apiKeySecret,
      method: "POST",
      host: new URL(CDP_FACILITATOR_ORIGIN).host,
      path: reqPath,
    });
  } catch {
    return { ok: false, status: 0, json: null, error: "cdp_auth_unavailable" };
  }
  return callFacilitator(fetchImpl, CDP_FACILITATOR_ORIGIN + reqPath, bodyObj, "", timeoutMs, {
    Authorization: "Bearer " + jwt,
  });
}

// paymentSettledFalse: set true only on paths that provably never reached /settle
// (failed payment header validation or failed facilitator /verify). Never set it on
// /settle timeout, no answer, or any payment_settlement_failed path.
function paymentRequiredResponse(canonicalResourceUrl, env, errorReason, paymentSettledFalse = false) {
  const payload = buildPaymentRequiredPayload(canonicalResourceUrl, env, errorReason);
  if (paymentSettledFalse) payload.paymentSettled = false;
  const headerValue = toBase64Utf8(JSON.stringify(payload));
  if (headerValue.length > MAX_PAYMENT_HEADER_BYTES) {
    return jsonResponse({ error: "payment_header_limit_exceeded" }, 500, SCAN_CORS_HEADERS);
  }
  return jsonResponse(payload, 402, {
    "PAYMENT-REQUIRED": headerValue,
    ...SCAN_CORS_HEADERS,
  });
}

function jsonResponse(data, status = 200, extraHeaders = {}, method = "GET") {
  const body = method === "HEAD" ? null : JSON.stringify(data, null, 2);
  return new Response(body, {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

function buildOpenApiSpec(origin) {
  return {
    openapi: "3.1.0",
    info: {
      title: "celo-minipay-gate API",
      version: VERSION,
      description: "Deterministic pre-deploy scanner for Celo fee-currency, CIP-64 gas, stablecoin decimal, and MiniPay bugs with verify402-compliant x402 payments on Celo mainnet (eip155:42220).",
      license: { name: "MIT", url: "https://opensource.org/licenses/MIT" },
    },
    servers: [{ url: origin }],
    paths: {
      "/health": {
        get: {
          summary: "Service health and x402 metadata",
          responses: { "200": { description: "Healthy service metadata" } },
        },
        head: {
          summary: "Service health headers without body",
          responses: { "200": { description: "Healthy service headers" } },
        },
      },
      "/preview": {
        get: {
          summary: "Free deterministic sample scan output",
          responses: { "200": { description: "Sample scan report" } },
        },
        head: {
          summary: "Sample scan headers without body",
          responses: { "200": { description: "Sample scan headers" } },
        },
      },
      "/openapi.json": {
        get: {
          summary: "OpenAPI 3.1 specification document",
          responses: { "200": { description: "OpenAPI 3.1 JSON" } },
        },
        head: {
          summary: "OpenAPI 3.1 headers without body",
          responses: { "200": { description: "OpenAPI 3.1 headers" } },
        },
      },
      "/scan": {
        options: {
          summary: "CORS preflight for cross-origin x402 clients",
          responses: { "204": { description: "CORS preflight allowed" } },
        },
        post: {
          summary: "Paid x402 deterministic scan of submitted source files (Celo mainnet x402 facilitator verification and settlement)",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["files"],
                  properties: {
                    files: {
                      type: "array",
                      items: {
                        type: "object",
                        required: ["path", "content"],
                        properties: {
                          path: { type: "string" },
                          content: { type: "string" },
                        },
                      },
                    },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Deterministic scan report with PAYMENT-RESPONSE settlement receipt header",
              headers: {
                "PAYMENT-RESPONSE": {
                  description: "Base64-encoded JSON settlement receipt from the Celo x402 facilitator",
                  schema: { type: "string" },
                },
              },
            },
            "400": { description: "Malformed JSON or invalid files array (never settled)" },
            "402": {
              description: "x402 v2 Payment Required with PAYMENT-REQUIRED header and full outputSchema",
              headers: {
                "PAYMENT-REQUIRED": {
                  description: "Base64-encoded JSON x402 v2 payment-required payload (< 8192 bytes)",
                  schema: { type: "string" },
                },
              },
            },
            "405": { description: "Method not allowed (use POST or OPTIONS)" },
            "413": { description: "Payload exceeds 256 KiB limit" },
          },
        },
      },
    },
  };
}

const RESULT_CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, X-Scan-Receipt",
  "Access-Control-Max-Age": "86400",
};

const RESULT_PATH_RE = /^\/result\/([^/]*)$/;
const MAX_RESULT_BODY_BYTES = 512 * 1024;

// Best-effort per-isolate limit for the free receipt lookup. It is not a global limit.
const RESULT_RATE_LIMIT = 60;
const RESULT_RATE_WINDOW_MS = 60 * 1000;
const resultRateBuckets = new Map();

function resultRateLimited(request, nowMs = Date.now()) {
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  const bucket = resultRateBuckets.get(ip);
  if (!bucket || nowMs - bucket.start >= RESULT_RATE_WINDOW_MS) {
    if (resultRateBuckets.size > 10000) resultRateBuckets.clear();
    resultRateBuckets.set(ip, { start: nowMs, count: 1 });
    return false;
  }
  bucket.count++;
  return bucket.count > RESULT_RATE_LIMIT;
}

function reuseRefused(reason, status = 404) {
  return jsonResponse(
    {
      reuse: false,
      reason,
      next: "Run a fresh paid POST /scan. A refused reuse is never a pass.",
    },
    status,
    RESULT_CORS_HEADERS
  );
}

async function handleResultLookup(request, env, options, url, method) {
  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: { ...SECURITY_HEADERS, ...RESULT_CORS_HEADERS } });
  }
  if (method !== "GET" && method !== "POST") {
    return jsonResponse({ error: "method_not_allowed", allow: "GET, POST, OPTIONS" }, 405, {
      Allow: "GET, POST, OPTIONS",
      ...RESULT_CORS_HEADERS,
    });
  }
  const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
  if (resultRateLimited(request, nowMs)) {
    return jsonResponse({ reuse: false, reason: "rate_limited" }, 429, { "Retry-After": "60", ...RESULT_CORS_HEADERS });
  }

  let hash;
  let receipt;
  let finalMode = url.searchParams.get("final") === "1";
  if (method === "GET") {
    const m = RESULT_PATH_RE.exec(url.pathname);
    hash = m ? m[1] : "";
    receipt = request.headers.get("x-scan-receipt") || "";
  } else {
    if (url.pathname !== "/result") return jsonResponse({ error: "not_found", path: url.pathname }, 404);
    let raw = "";
    try {
      raw = await request.text();
    } catch {
      return reuseRefused("unreadable_body", 400);
    }
    if (new TextEncoder().encode(raw).length > MAX_RESULT_BODY_BYTES) return reuseRefused("body_too_large", 413);
    let body;
    try {
      body = JSON.parse(raw);
    } catch {
      return reuseRefused("malformed_json", 400);
    }
    if (!body || typeof body !== "object" || Array.isArray(body)) return reuseRefused("malformed_json", 400);
    hash = typeof body.hash === "string" ? body.hash : "";
    receipt = typeof body.receipt === "string" ? body.receipt : "";
    if (body.final === true) finalMode = true;
  }

  // Final (pre-deploy) mode never accepts a reused result.
  if (finalMode) return reuseRefused("final_mode_requires_fresh_scan", 409);
  if (!isScanHash(hash)) return reuseRefused("invalid_hash", 400);
  if (!receipt) return reuseRefused("missing_receipt", 404);

  const checked = await verifyScanReceipt(receipt, { hash, secret: env && env.SCAN_RECEIPT_SECRET, nowMs });
  if (!checked.ok) {
    return reuseRefused(checked.reason, checked.reason === "receipts_disabled" ? 503 : 404);
  }
  const p = checked.payload;
  return jsonResponse(
    {
      reuse: true,
      hash: p.hash,
      ruleset: p.ruleset,
      issued_at: new Date(p.issued_at * 1000).toISOString(),
      expires_at: new Date(p.expires_at * 1000).toISOString(),
      report: p.report,
    },
    200,
    RESULT_CORS_HEADERS
  );
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderLandingHtml(origin, payoutConfigured, facilitatorEnabled = false) {
  const safeOrigin = escapeHtml(origin);
  const rulesItems = Object.values(RULES)
    .map(
      (r) =>
        `<li class="rule-item"><div class="rule-head"><code class="rule-id">${escapeHtml(r.id)}</code><span class="badge badge-${escapeHtml(r.severity)}">${escapeHtml(r.severity.toUpperCase())}</span></div><p class="rule-title">${escapeHtml(r.title)}</p></li>`
    )
    .join("");
  const payoutStatusText = payoutConfigured
    ? facilitatorEnabled
      ? "Configured (live Celo mainnet payout and x402 facilitator)"
      : "Configured"
    : "Preview placeholder until mainnet payout wallet is confirmed";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>celo-minipay-gate</title>
  <style>
    :root {
      --bg: #0b1630;
      --surface: #122146;
      --surface-alt: #0f1c3b;
      --border: #263a6b;
      --text: #f3f6fc;
      --muted: #b7c4e0;
      --accent: #f4c430;
      --accent-dark: #0b1630;
      --blocker: #f87171;
      --review: #fbbf24;
      --radius: 10px;
      --maxw: 960px;
    }
    *, *::before, *::after { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      line-height: 1.6;
      overflow-x: clip;
    }
    a { color: var(--accent); text-underline-offset: 3px; }
    a:focus-visible, button:focus-visible, summary:focus-visible {
      outline: 3px solid var(--accent);
      outline-offset: 2px;
    }
    .wrap {
      max-width: var(--maxw);
      margin: 0 auto;
      padding: 32px 20px 56px;
    }
    header {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 28px 24px;
      margin-bottom: 24px;
    }
    .eyebrow {
      font-size: 0.8rem;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: var(--accent);
      margin: 0 0 8px;
      font-weight: 700;
    }
    h1 {
      margin: 0 0 12px;
      font-size: clamp(1.65rem, 3.5vw, 2.3rem);
      line-height: 1.2;
    }
    .lead {
      margin: 0 0 18px;
      color: var(--muted);
      font-size: 1.05rem;
      max-width: 68ch;
    }
    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
    }
    .btn {
      display: inline-block;
      padding: 10px 16px;
      border-radius: 8px;
      font-weight: 600;
      text-decoration: none;
      border: 1px solid var(--border);
      background: var(--surface-alt);
      color: var(--text);
    }
    .btn-primary {
      background: var(--accent);
      color: var(--accent-dark);
      border-color: var(--accent);
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 22px 24px;
      margin-bottom: 20px;
    }
    h2 {
      margin: 0 0 12px;
      font-size: 1.2rem;
    }
    pre {
      margin: 0;
      padding: 14px;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow-x: auto;
      font-size: 0.88rem;
      line-height: 1.5;
      color: var(--text);
      white-space: pre-wrap;
      word-break: break-word;
    }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.9em;
    }
    .rule-list {
      list-style: none;
      margin: 0;
      padding: 0;
      display: grid;
      gap: 10px;
    }
    .rule-item {
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px 14px;
    }
    .rule-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 6px;
    }
    .rule-id {
      font-weight: 600;
      color: var(--text);
      overflow-wrap: anywhere;
    }
    .rule-title {
      margin: 0;
      color: var(--muted);
      font-size: 0.92rem;
    }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
    }
    .badge-blocker { background: #3f151b; color: var(--blocker); border: 1px solid #7f1d1d; }
    .badge-review { background: #3a2a0d; color: var(--review); border: 1px solid #78350f; }
    .meta {
      color: var(--muted);
      font-size: 0.88rem;
      margin-top: 8px;
    }
    footer {
      color: var(--muted);
      font-size: 0.85rem;
      text-align: center;
      margin-top: 28px;
    }
    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after {
        animation-duration: 0.01ms !important;
        transition-duration: 0.01ms !important;
      }
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <p class="eyebrow">Celo Mainnet (eip155:42220) · MIT Open Source</p>
      <h1>celo-minipay-gate</h1>
      <p class="lead">When you or your AI coding bot ship a Celo or MiniPay payment app, one wrong token address, decimal mismatch, or missing gas buffer can make customer transactions fail on-chain. Run celo-minipay-gate from your terminal, import it in Node, or call this x402 API before every deploy to catch all ${Object.keys(RULES).length} Celo and MiniPay payment traps in milliseconds.</p>
      <div class="actions">
        <a class="btn btn-primary" href="/preview">View Live Sample Scan</a>
        <a class="btn" href="/openapi.json">OpenAPI 3.1 Spec</a>
        <a class="btn" href="/health">Health JSON</a>
        <a class="btn" href="https://github.com/MikeysMolecules/celo-minipay-gate">GitHub Repo</a>
      </div>
    </header>

    <section class="card">
      <h2>Give This to Your AI Coding Bot</h2>
      <pre>Clone https://github.com/MikeysMolecules/celo-minipay-gate and run \`node ./bin/celo-minipay-gate.js &lt;repo-path&gt; --format md\` before every Celo or MiniPay deploy, then fix every blocker finding before shipping.</pre>
    </section>

    <section class="card">
      <h2>Deterministic Rules</h2>
      <ul class="rule-list">${rulesItems}</ul>
    </section>

    <section class="card">
      <h2>x402 Paid Endpoint (verify402 Compliant)</h2>
      <pre>POST ${safeOrigin}/scan
Content-Type: application/json

{"files":[{"path":"src/pay.ts","content":"..."}]}</pre>
      <p class="meta">Returns HTTP 402 Payment Required with a compact PAYMENT-REQUIRED header (under 8 KB), full outputSchema, maxTimeoutSeconds set to 120, and Celo mainnet (eip155:42220) offers for USDC, USDT, and USAT (10000 atomic units). Payout status: ${payoutStatusText}.</p>
    </section>

    <footer>
      MIT License · Copyright (c) 2026 Intergalactic Services Unlimited · Maintainer: Michael York
    </footer>
  </div>
</body>
</html>`;
}

export async function handleRequest(request, env = {}, options = {}) {
  const url = new URL(request.url);
  const method = request.method.toUpperCase();
  const path = url.pathname;
  const fetchImpl = options.fetchImpl || globalThis.fetch;

  if (path === "/" && (method === "GET" || method === "HEAD")) {
    const { configured } = resolvePayTo(env);
    const { enabled: facilitatorEnabled } = resolveFacilitator(env);
    const html = renderLandingHtml(url.origin, configured, configured && facilitatorEnabled);
    return new Response(method === "HEAD" ? null : html, {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "public, max-age=60",
        ...SECURITY_HEADERS,
      },
    });
  }

  if (path === "/health" && (method === "GET" || method === "HEAD")) {
    const { configured } = resolvePayTo(env);
    const { facilitatorUrl, enabled: facilitatorEnabled, apiKeyConfigured } = resolveFacilitator(env);
    const liveSettlementEnabled = configured && facilitatorEnabled;
    return jsonResponse(
      {
        ok: true,
        service: "celo-minipay-gate",
        version: VERSION,
        mode: liveSettlementEnabled
          ? "live_x402_facilitator"
          : configured
            ? "payment_required"
            : "preview_payment_gate",
        network: CELO_MAINNET_CAIP2,
        rules: Object.keys(RULES).length,
        verify402_compliant: true,
        payout_configured: configured,
        facilitator_settlement_enabled: liveSettlementEnabled,
        facilitator_url: facilitatorEnabled ? facilitatorUrl : null,
        facilitator_api_key_configured: apiKeyConfigured,
        addresses: {
          usdc_token: CELO_MAINNET_ADDRESSES.USDC_TOKEN,
          usdc_adapter: CELO_MAINNET_ADDRESSES.USDC_ADAPTER,
          usdt_token: CELO_MAINNET_ADDRESSES.USDT_TOKEN,
          usdt_adapter: CELO_MAINNET_ADDRESSES.USDT_ADAPTER,
        },
      },
      200,
      {},
      method
    );
  }

  if (path === "/preview" && (method === "GET" || method === "HEAD")) {
    const sampleReport = scanFiles(SAMPLE_PREVIEW_FILES);
    return jsonResponse(
      {
        mode: "preview",
        note: "Deterministic sample scan on an illustrative Celo/MiniPay payment snippet.",
        report: sampleReport,
      },
      200,
      {},
      method
    );
  }

  if (path === "/openapi.json" && (method === "GET" || method === "HEAD")) {
    return jsonResponse(buildOpenApiSpec(url.origin), 200, {}, method);
  }

  if (path === "/result" || path.startsWith("/result/")) {
    return handleResultLookup(request, env, options, url, method);
  }

  if (path === "/scan") {
    if (method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          ...SECURITY_HEADERS,
          ...SCAN_CORS_HEADERS,
        },
      });
    }

    if (method !== "POST") {
      return jsonResponse(
        { error: "method_not_allowed", allow: "POST, OPTIONS" },
        405,
        { Allow: "POST, OPTIONS", ...SCAN_CORS_HEADERS },
        method
      );
    }

    const contentLength = Number(request.headers.get("content-length") || "0");
    if (Number.isFinite(contentLength) && contentLength > MAX_REQUEST_BYTES) {
      return jsonResponse(
        { error: "payload_too_large", max_bytes: MAX_REQUEST_BYTES, paymentSettled: false },
        413,
        SCAN_CORS_HEADERS
      );
    }

    // Use canonical resource URL without caller-controlled query string so PAYMENT-REQUIRED stays < 8192 bytes
    const canonicalResourceUrl = `${url.origin}/scan`;

    // Check optional x402 payment header strictly (fail-closed)
    const paymentHeader =
      request.headers.get("payment-signature") ||
      request.headers.get("x-payment") ||
      "";
    if (!paymentHeader) {
      return paymentRequiredResponse(canonicalResourceUrl, env, "Payment required");
    }

    const check = validatePaymentHeader(paymentHeader, env);
    if (!check.ok) {
      return paymentRequiredResponse(canonicalResourceUrl, env, check.reason, true);
    }

    // Validate request body BEFORE settling so malformed requests return 400 without charging caller
    let rawBody = "";
    try {
      rawBody = await request.text();
    } catch {
      return jsonResponse(
        { error: "invalid_request_body", message: "Unable to read request body", paymentSettled: false },
        400,
        SCAN_CORS_HEADERS
      );
    }
    if (new TextEncoder().encode(rawBody).length > MAX_REQUEST_BYTES) {
      return jsonResponse(
        { error: "payload_too_large", max_bytes: MAX_REQUEST_BYTES, paymentSettled: false },
        413,
        SCAN_CORS_HEADERS
      );
    }
    const parsedBody = parseScanRequestBody(rawBody);
    if (!parsedBody.ok) {
      return jsonResponse(
        { error: "invalid_request_body", message: parsedBody.message, paymentSettled: false },
        400,
        SCAN_CORS_HEADERS
      );
    }

    const { configured } = resolvePayTo(env);
    const { facilitatorUrl, enabled: facilitatorEnabled, apiKey } = resolveFacilitator(env);
    const payingOnBase = check.matchedOffer.network === BASE_MAINNET_CAIP2;
    if (!configured || (!payingOnBase && !facilitatorEnabled) || typeof fetchImpl !== "function") {
      return paymentRequiredResponse(
        canonicalResourceUrl,
        env,
        "payment_verification_required: facilitator verification not enabled on preview"
      );
    }

    const isBasePayment = check.matchedOffer.network === BASE_MAINNET_CAIP2;

    const facilitatorPayload = {
      x402Version: 2,
      paymentPayload: check.paymentPayload,
      paymentRequirements: check.matchedOffer,
    };

    // 1. Verify payment signature cryptographically with the facilitator for the paid network
    const verifyResult = isBasePayment
      ? await callCdpFacilitator(fetchImpl, env, "verify", facilitatorPayload, FACILITATOR_VERIFY_TIMEOUT_MS)
      : await callFacilitator(
          fetchImpl,
          `${facilitatorUrl}/verify`,
      facilitatorPayload,
      apiKey,
      FACILITATOR_VERIFY_TIMEOUT_MS
    );
    if (!verifyResult.ok || !verifyResult.json || verifyResult.json.isValid !== true) {
      const reason =
        (verifyResult.json && (verifyResult.json.invalidReason || verifyResult.json.error)) ||
        verifyResult.error ||
        `http_${verifyResult.status}`;
      return paymentRequiredResponse(
        canonicalResourceUrl,
        env,
        `payment_verification_failed: ${String(reason).slice(0, 120)}`,
        true
      );
    }

    // 2. Run deterministic scan before settling
    const report = scanFiles(parsedBody.files, { exceptions: parsedBody.exceptions });

    // 3. Settle verified payment on-chain via the facilitator for the paid network
    const settleResult = isBasePayment
      ? await callCdpFacilitator(fetchImpl, env, "settle", facilitatorPayload, FACILITATOR_SETTLE_TIMEOUT_MS)
      : await callFacilitator(
          fetchImpl,
          `${facilitatorUrl}/settle`,
      facilitatorPayload,
      apiKey,
      FACILITATOR_SETTLE_TIMEOUT_MS
    );
    if (!settleResult.ok || !settleResult.json || settleResult.json.success !== true) {
      const reason =
        (settleResult.json && (settleResult.json.errorReason || settleResult.json.error || settleResult.json.message)) ||
        settleResult.error ||
        `http_${settleResult.status}`;
      return paymentRequiredResponse(
        canonicalResourceUrl,
        env,
        `payment_settlement_failed: ${String(reason).slice(0, 120)}`
      );
    }

    const paymentResponseHeader = toBase64Utf8(JSON.stringify(settleResult.json));

    // Issue a signed receipt so the same unchanged input can be rechecked later without paying again.
    // A receipt failure never fails the paid scan; the caller simply gets no receipt.
    let body = report;
    const extraHeaders = {};
    try {
      const scanHash = await computeScanHash(parsedBody.files, { exceptions: parsedBody.exceptions });
      body = { ...report, scan_hash: scanHash, ruleset: rulesetId() };
      const secret = env && env.SCAN_RECEIPT_SECRET;
      if (receiptSecretConfigured(secret)) {
        const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
        const token = await issueScanReceipt({ hash: scanHash, report, secret, nowMs });
        body.scan_receipt = {
          token,
          expires_at: new Date((Math.floor(nowMs / 1000) + SCAN_RECEIPT_TTL_SECONDS) * 1000).toISOString(),
          ttl_seconds: SCAN_RECEIPT_TTL_SECONDS,
        };
        extraHeaders["X-Scan-Receipt"] = token;
      }
    } catch {
      body = report;
    }

    return jsonResponse(body, 200, {
      "PAYMENT-RESPONSE": paymentResponseHeader,
      "X-PAYMENT-RESPONSE": paymentResponseHeader,
      ...extraHeaders,
      ...SCAN_CORS_HEADERS,
    });
  }

  return jsonResponse({ error: "not_found", path }, 404);
}

export default {
  async fetch(request, env) {
    try {
      return await handleRequest(request, env);
    } catch {
      return jsonResponse({ error: "internal_error" }, 500);
    }
  },
};
