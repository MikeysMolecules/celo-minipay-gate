import test from "node:test";
import assert from "node:assert/strict";
import { handleRequest } from "../worker/index.js";
import { generateCdpJwt, detectCdpKeyType } from "../src/cdp-auth.js";

const ORIGIN = "https://celo-minipay-gate.intergalacticunlimited.com";
const PAY_TO = "0x0d75872c1C3C72A26f3F1eDD403D47b13A37aC0E";
const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const SCAN_BODY = JSON.stringify({ files: [{ path: "a.ts", content: "const x = 1;" }] });

function b64(bytes) {
  return Buffer.from(bytes).toString("base64");
}
function b64urlToBytes(s) {
  return Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

// Test-only CDP style credentials generated in memory. Not real credentials.
async function makeEd25519Secret() {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
  const seed = pkcs8.subarray(pkcs8.length - 32);
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const secret = b64(Buffer.concat([Buffer.from(seed), Buffer.from(rawPub)]));
  return { secret, publicKey: kp.publicKey };
}

async function makeEcSecret(format) {
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const pkcs8 = Buffer.from(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
  let pem;
  if (format === "pkcs8") {
    pem = "-----" + "BEGIN PRIVATE KEY-----\n" + pkcs8.toString("base64").match(/.{1,64}/g).join("\n") + "\n-----END PRIVATE KEY-----\n";
  } else {
    // Extract the SEC1 ECPrivateKey from the PKCS8 wrapper (last OCTET STRING holding a SEC1 sequence).
    const jwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
    const d = b64urlToBytes(jwk.d);
    const x = b64urlToBytes(jwk.x);
    const y = b64urlToBytes(jwk.y);
    const pub = Buffer.concat([Buffer.from([0x04]), x, y]);
    const sec1 = Buffer.concat([
      // SEC1 ECPrivateKey: version, private key, [0] curve OID prime256v1, [1] public key.
      Buffer.from([0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20]),
      d,
      Buffer.from([0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
      Buffer.from([0xa1, 0x44, 0x03, 0x42, 0x00]),
      pub,
    ]);
    pem = "-----" + "BEGIN EC PRIVATE KEY-----\n" + sec1.toString("base64").match(/.{1,64}/g).join("\n") + "\n-----END EC PRIVATE KEY-----\n";
  }
  return { secret: pem, publicKey: kp.publicKey };
}

async function verifyJwt(jwt, publicKey, alg) {
  const [h, p, s] = jwt.split(".");
  const data = new TextEncoder().encode(h + "." + p);
  const sig = b64urlToBytes(s);
  if (alg === "EdDSA") return crypto.subtle.verify({ name: "Ed25519" }, publicKey, sig, data);
  return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, publicKey, sig, data);
}

function decodePart(part) {
  return JSON.parse(b64urlToBytes(part).toString("utf8"));
}

const LIVE_ENV = {
  PAY_TO_ADDRESS: PAY_TO,
  FACILITATOR_URL: "https://api.x402.celo.org",
  X402_API_KEY: "test-celo-key",
};

function scanRequest(headers = {}) {
  return new Request(ORIGIN + "/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: SCAN_BODY,
  });
}

function paymentHeader({ network, asset, payTo = PAY_TO, amount = "10000" }) {
  const nowSec = Math.floor(Date.now() / 1000);
  return btoa(JSON.stringify({
    x402Version: 2,
    accepted: { scheme: "exact", network, asset, amount, payTo },
    payload: {
      signature: "0x" + "11".repeat(64) + "1b",
      authorization: {
        from: "0x1111111111111111111111111111111111111111",
        to: payTo,
        value: amount,
        validAfter: "0",
        validBefore: String(nowSec + 600),
        nonce: "0x" + "22".repeat(32),
      },
    },
  }));
}

test("CDP JWT: Ed25519 secret signs a verifiable token with CDP claims", async () => {
  const { secret, publicKey } = await makeEd25519Secret();
  assert.equal(detectCdpKeyType(secret), "EdDSA");
  const jwt = await generateCdpJwt({
    apiKeyId: "test-key-id",
    apiKeySecret: secret,
    method: "POST",
    host: "api.cdp.coinbase.com",
    path: "/platform/v2/x402/verify",
    nowSec: 1800000000,
  });
  const [h, p] = jwt.split(".");
  const header = decodePart(h);
  const claims = decodePart(p);
  assert.equal(header.alg, "EdDSA");
  assert.equal(header.kid, "test-key-id");
  assert.equal(header.typ, "JWT");
  assert.match(header.nonce, /^[0-9a-f]{32}$/);
  assert.equal(claims.sub, "test-key-id");
  assert.equal(claims.iss, "cdp");
  assert.deepEqual(claims.uris, ["POST api.cdp.coinbase.com/platform/v2/x402/verify"]);
  assert.equal(claims.exp - claims.nbf, 120);
  assert.equal(await verifyJwt(jwt, publicKey, "EdDSA"), true);
});

test("CDP JWT: PEM EC secrets (PKCS8 and SEC1) sign verifiable ES256 tokens", async () => {
  for (const format of ["pkcs8", "sec1"]) {
    const { secret, publicKey } = await makeEcSecret(format);
    assert.equal(detectCdpKeyType(secret), "ES256", format);
    const escaped = secret.replace(/\n/g, "\\n");
    for (const variant of [secret, escaped]) {
      const jwt = await generateCdpJwt({
        apiKeyId: "ec-key-id",
        apiKeySecret: variant,
        method: "POST",
        host: "api.cdp.coinbase.com",
        path: "/platform/v2/x402/settle",
      });
      assert.equal(decodePart(jwt.split(".")[0]).alg, "ES256", format);
      assert.equal(await verifyJwt(jwt, publicKey, "ES256"), true, format);
    }
  }
});

test("CDP JWT: invalid secret is rejected", async () => {
  assert.equal(detectCdpKeyType("not-a-key"), null);
  await assert.rejects(() =>
    generateCdpJwt({ apiKeyId: "id", apiKeySecret: "not-a-key", method: "POST", host: "h", path: "/p" })
  );
});

test("Without CDP credentials the 402 keeps the three Celo offers and no discovery extension", async () => {
  const res = await handleRequest(scanRequest(), LIVE_ENV);
  assert.equal(res.status, 402);
  const body = await res.json();
  assert.equal(body.accepts.length, 3);
  assert.ok(body.accepts.every((o) => o.network === "eip155:42220"));
  assert.equal(body.extensions, undefined);
});

test("With CDP credentials the 402 lists Celo offers plus a Base mainnet USDC offer at 0.01", async () => {
  const { secret } = await makeEd25519Secret();
  const env = { ...LIVE_ENV, CDP_API_KEY_ID: "test-key-id", CDP_API_KEY_SECRET: secret };
  const res = await handleRequest(scanRequest(), env);
  assert.equal(res.status, 402);
  const header = res.headers.get("PAYMENT-REQUIRED");
  assert.ok(header.length < 8192, "PAYMENT-REQUIRED stays under 8192 bytes, got " + header.length);
  const body = await res.json();
  assert.deepEqual(JSON.parse(Buffer.from(header, "base64").toString("utf8")), body);
  assert.equal(body.accepts.length, 4);
  const celo = body.accepts.filter((o) => o.network === "eip155:42220");
  const base = body.accepts.filter((o) => o.network === "eip155:8453");
  assert.equal(celo.length, 3);
  assert.equal(base.length, 1);
  assert.equal(base[0].scheme, "exact");
  assert.equal(base[0].asset, BASE_USDC);
  assert.equal(base[0].amount, "10000");
  assert.equal(base[0].payTo, PAY_TO);
  assert.equal(base[0].maxTimeoutSeconds, 120);
  assert.deepEqual(base[0].extra, { name: "USD Coin", version: "2" });

  const bazaar = body.extensions && body.extensions.bazaar;
  assert.ok(bazaar, "bazaar discovery extension present");
  assert.equal(bazaar.info.input.type, "http");
  assert.equal(bazaar.info.input.method, "POST");
  assert.equal(bazaar.info.input.bodyType, "json");
  assert.ok(Array.isArray(bazaar.info.input.body.files));
  assert.equal(bazaar.info.output.type, "json");
  assert.ok(bazaar.info.output.example.verdict);
  assert.deepEqual(bazaar.schema.properties.input.required, ["type", "method", "bodyType", "body"]);
  assert.ok(bazaar.schema.properties.input.properties.body.required.includes("files"));

  const serialized = JSON.stringify(body);
  assert.ok(!serialized.includes(secret), "CDP secret never appears in the 402");
  assert.ok(!serialized.includes("test-key-id"), "CDP key id never appears in the 402");
});

test("Base payment is verified and settled through the CDP Facilitator with a Bearer JWT", async () => {
  const { secret, publicKey } = await makeEd25519Secret();
  const env = { ...LIVE_ENV, CDP_API_KEY_ID: "test-key-id", CDP_API_KEY_SECRET: secret };
  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url: String(url), headers: init.headers, body: JSON.parse(init.body) });
    if (String(url).endsWith("/verify")) {
      return new Response(JSON.stringify({ isValid: true, payer: "0x1111111111111111111111111111111111111111" }), { status: 200 });
    }
    if (String(url).endsWith("/settle")) {
      return new Response(JSON.stringify({ success: true, transaction: "0x" + "ab".repeat(32), network: "eip155:8453" }), { status: 200 });
    }
    return new Response("unexpected", { status: 500 });
  };
  const res = await handleRequest(
    scanRequest({ "PAYMENT-SIGNATURE": paymentHeader({ network: "eip155:8453", asset: BASE_USDC }) }),
    env,
    { fetchImpl: mockFetch }
  );
  assert.equal(res.status, 200);
  const report = await res.json();
  assert.ok(["PASS", "REVIEW", "BLOCK"].includes(report.verdict));
  assert.ok(res.headers.get("PAYMENT-RESPONSE"));
  assert.deepEqual(calls.map((c) => c.url), [
    "https://api.cdp.coinbase.com/platform/v2/x402/verify",
    "https://api.cdp.coinbase.com/platform/v2/x402/settle",
  ]);
  for (const c of calls) {
    const auth = c.headers.Authorization || "";
    assert.match(auth, /^Bearer [\w-]+\.[\w-]+\.[\w-]+$/);
    const jwt = auth.slice("Bearer ".length);
    assert.equal(await verifyJwt(jwt, publicKey, "EdDSA"), true);
    const claims = decodePart(jwt.split(".")[1]);
    assert.deepEqual(claims.uris, ["POST api.cdp.coinbase.com" + new URL(c.url).pathname]);
    assert.equal(c.headers["X-API-Key"], undefined, "Celo API key is not sent to CDP");
    assert.equal(c.body.paymentRequirements.network, "eip155:8453");
    assert.equal(c.body.paymentRequirements.asset, BASE_USDC);
    assert.equal(c.body.x402Version, 2);
  }
});

test("Celo payment still settles through the Celo facilitator when the Base offer is enabled", async () => {
  const { secret } = await makeEd25519Secret();
  const env = { ...LIVE_ENV, CDP_API_KEY_ID: "test-key-id", CDP_API_KEY_SECRET: secret };
  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url: String(url), headers: init.headers });
    if (String(url).endsWith("/verify")) return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    return new Response(JSON.stringify({ success: true, transaction: "0x" + "cd".repeat(32) }), { status: 200 });
  };
  const res = await handleRequest(
    scanRequest({ "PAYMENT-SIGNATURE": paymentHeader({ network: "eip155:42220", asset: "0xcebA9300f2b948710d2653dD7B07f33A8B32118C" }) }),
    env,
    { fetchImpl: mockFetch }
  );
  assert.equal(res.status, 200);
  assert.deepEqual(calls.map((c) => c.url), ["https://api.x402.celo.org/verify", "https://api.x402.celo.org/settle"]);
  assert.equal(calls[0].headers["X-API-Key"], "test-celo-key");
  assert.equal(calls[0].headers.Authorization, undefined);
});

test("Base payment fails closed when CDP rejects verification, and nothing is settled", async () => {
  const { secret } = await makeEd25519Secret();
  const env = { ...LIVE_ENV, CDP_API_KEY_ID: "test-key-id", CDP_API_KEY_SECRET: secret };
  const calls = [];
  const mockFetch = async (url) => {
    calls.push(String(url));
    return new Response(JSON.stringify({ isValid: false, invalidReason: "invalid_exact_evm_signature" }), { status: 200 });
  };
  const res = await handleRequest(
    scanRequest({ "PAYMENT-SIGNATURE": paymentHeader({ network: "eip155:8453", asset: BASE_USDC }) }),
    env,
    { fetchImpl: mockFetch }
  );
  assert.equal(res.status, 402);
  const body = await res.json();
  assert.match(body.error, /payment_verification_failed/);
  assert.equal(body.paymentSettled, false);
  assert.deepEqual(calls, ["https://api.cdp.coinbase.com/platform/v2/x402/verify"]);
});

test("Base payment is rejected without contacting any facilitator when CDP credentials are absent", async () => {
  let called = 0;
  const res = await handleRequest(
    scanRequest({ "PAYMENT-SIGNATURE": paymentHeader({ network: "eip155:8453", asset: BASE_USDC }) }),
    LIVE_ENV,
    { fetchImpl: async () => { called++; return new Response("{}", { status: 200 }); } }
  );
  assert.equal(res.status, 402);
  const body = await res.json();
  assert.match(body.error, /Base payment route not enabled/);
  assert.equal(called, 0);
});

test("Base payment with a non USDC asset or wrong amount is rejected", async () => {
  const { secret } = await makeEd25519Secret();
  const env = { ...LIVE_ENV, CDP_API_KEY_ID: "test-key-id", CDP_API_KEY_SECRET: secret };
  let called = 0;
  const fetchImpl = async () => { called++; return new Response("{}", { status: 200 }); };
  const wrongAsset = await handleRequest(
    scanRequest({ "PAYMENT-SIGNATURE": paymentHeader({ network: "eip155:8453", asset: "0xcebA9300f2b948710d2653dD7B07f33A8B32118C" }) }),
    env,
    { fetchImpl }
  );
  assert.equal(wrongAsset.status, 402);
  assert.match((await wrongAsset.json()).error, /unsupported payment asset/);
  const wrongAmount = await handleRequest(
    scanRequest({ "PAYMENT-SIGNATURE": paymentHeader({ network: "eip155:8453", asset: BASE_USDC, amount: "9999" }) }),
    env,
    { fetchImpl }
  );
  assert.equal(wrongAmount.status, 402);
  assert.match((await wrongAmount.json()).error, /amount does not match offer/);
  assert.equal(called, 0);
});

test("Malformed CDP secret keeps the Base offer hidden", async () => {
  const env = { ...LIVE_ENV, CDP_API_KEY_ID: "test-key-id", CDP_API_KEY_SECRET: "garbage" };
  const res = await handleRequest(scanRequest(), env);
  const body = await res.json();
  assert.equal(body.accepts.length, 3);
});
