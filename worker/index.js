import {
  CELO_MAINNET_ADDRESSES,
  CELO_MAINNET_CAIP2,
  RULES,
  VERSION,
  X402_CELO_TOKENS,
} from "../src/constants.js";
import { scanFiles } from "../src/core-scanner.js";

const DEFAULT_PLACEHOLDER_PAY_TO = "0x000000000000000000000000000000000000dEaD";
const MAX_REQUEST_BYTES = 256 * 1024;
const MAX_PAYMENT_HEADER_BYTES = 8192;
const MAX_TIMEOUT_SECONDS = 120;
const ATOMIC_PRICE_SIX_DEC = "10000"; // 0.01 USDC / USDT / USAT (6 decimals)

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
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

export function buildPaymentRequiredPayload(requestUrl, env, errorMessage = "Payment required") {
  const { payTo, configured } = resolvePayTo(env);
  const accepts = X402_CELO_TOKENS.map((t) => ({
    scheme: "exact",
    network: CELO_MAINNET_CAIP2,
    amount: ATOMIC_PRICE_SIX_DEC,
    asset: t.asset,
    payTo,
    maxTimeoutSeconds: MAX_TIMEOUT_SECONDS,
    extra: t.extra,
  }));

  return {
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
}

function validatePaymentHeader(rawHeader) {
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
  if (!parsed.accepted || parsed.accepted.network !== CELO_MAINNET_CAIP2 || parsed.accepted.scheme !== "exact") {
    return { ok: false, reason: "invalid_payment_header: unsupported network or scheme" };
  }
  const sig = parsed.payload && typeof parsed.payload.signature === "string" ? parsed.payload.signature : "";
  if (!/^0x[0-9a-fA-F]{130}$/.test(sig)) {
    return { ok: false, reason: "invalid_payment_header: invalid EIP-712 signature format" };
  }
  // Structural check passed, but cryptographic settlement requires live facilitator verification
  return { ok: false, reason: "payment_verification_required: facilitator verification not enabled on preview" };
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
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
      },
      "/preview": {
        get: {
          summary: "Free deterministic sample scan output",
          responses: { "200": { description: "Sample scan report" } },
        },
      },
      "/scan": {
        post: {
          summary: "Paid x402 deterministic scan of submitted source files",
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
            "402": { description: "x402 v2 Payment Required with PAYMENT-REQUIRED header and full outputSchema" },
            "413": { description: "Payload exceeds 256 KiB limit" },
          },
        },
      },
    },
  };
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderLandingHtml(origin, payoutConfigured) {
  const safeOrigin = escapeHtml(origin);
  const rulesItems = Object.values(RULES)
    .map(
      (r) =>
        `<li class="rule-item"><div class="rule-head"><code class="rule-id">${escapeHtml(r.id)}</code><span class="badge badge-${escapeHtml(r.severity)}">${escapeHtml(r.severity.toUpperCase())}</span></div><p class="rule-title">${escapeHtml(r.title)}</p></li>`
    )
    .join("");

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
      <p class="lead">When you or your AI coding bot ship a Celo or MiniPay payment app, one wrong token address, decimal mismatch, or missing gas buffer can make customer transactions fail on-chain. Run celo-minipay-gate from your terminal, import it in Node, or call this x402 API before every deploy to catch all five payment traps in milliseconds.</p>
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
      <p class="meta">Returns HTTP 402 Payment Required with a compact PAYMENT-REQUIRED header (under 8 KB), full outputSchema, maxTimeoutSeconds set to 120, and Celo mainnet (eip155:42220) offers for USDC, USDT, and USAT (10000 atomic units). Payout status: ${payoutConfigured ? "Configured" : "Preview placeholder until mainnet payout wallet is confirmed"}.</p>
    </section>

    <footer>
      MIT License · Copyright (c) 2026 Intergalactic Services Unlimited · Maintainer: Michael York
    </footer>
  </div>
</body>
</html>`;
}

export async function handleRequest(request, env = {}) {
  const url = new URL(request.url);
  const method = request.method.toUpperCase();
  const path = url.pathname;

  if (path === "/" && (method === "GET" || method === "HEAD")) {
    const { configured } = resolvePayTo(env);
    const html = renderLandingHtml(url.origin, configured);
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
    return jsonResponse({
      ok: true,
      service: "celo-minipay-gate",
      version: VERSION,
      network: CELO_MAINNET_CAIP2,
      rules: Object.keys(RULES).length,
      verify402_compliant: true,
      payout_configured: configured,
      addresses: {
        usdc_token: CELO_MAINNET_ADDRESSES.USDC_TOKEN,
        usdc_adapter: CELO_MAINNET_ADDRESSES.USDC_ADAPTER,
        usdt_token: CELO_MAINNET_ADDRESSES.USDT_TOKEN,
        usdt_adapter: CELO_MAINNET_ADDRESSES.USDT_ADAPTER,
      },
    });
  }

  if (path === "/preview" && (method === "GET" || method === "HEAD")) {
    const sampleReport = scanFiles(SAMPLE_PREVIEW_FILES);
    return jsonResponse({
      mode: "preview",
      note: "Deterministic sample scan on an illustrative Celo/MiniPay payment snippet.",
      report: sampleReport,
    });
  }

  if (path === "/openapi.json" && (method === "GET" || method === "HEAD")) {
    return jsonResponse(buildOpenApiSpec(url.origin));
  }

  if (path === "/scan") {
    if (method !== "POST") {
      return jsonResponse(
        { error: "method_not_allowed", allow: "POST" },
        405,
        { Allow: "POST" }
      );
    }

    const contentLength = Number(request.headers.get("content-length") || "0");
    if (Number.isFinite(contentLength) && contentLength > MAX_REQUEST_BYTES) {
      return jsonResponse(
        { error: "payload_too_large", max_bytes: MAX_REQUEST_BYTES },
        413
      );
    }

    // Check optional x402 payment header strictly (fail-closed)
    const paymentHeader =
      request.headers.get("payment-signature") ||
      request.headers.get("x-payment") ||
      "";
    let errorReason = "Payment required";
    if (paymentHeader) {
      const check = validatePaymentHeader(paymentHeader);
      errorReason = check.reason;
    }

    const payload = buildPaymentRequiredPayload(url.toString(), env, errorReason);
    const headerValue = toBase64Utf8(JSON.stringify(payload));
    return jsonResponse(payload, 402, {
      "PAYMENT-REQUIRED": headerValue,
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
