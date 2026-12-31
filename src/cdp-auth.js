// Coinbase Developer Platform (CDP) API authentication for the CDP x402 Facilitator.
// Builds a short-lived Bearer JWT per request, as documented at
// https://docs.cdp.coinbase.com/get-started/authentication/jwt-authentication
// Supports both CDP secret key formats: base64 Ed25519 (EdDSA) and PEM EC (ES256).
// Secrets are read from Worker secrets and are never logged or returned.

const CDP_JWT_TTL_SECONDS = 120;

function base64ToBytes(b64) {
  const binary = atob(b64.replace(/\s+/g, ""));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function bytesToBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function utf8ToBase64Url(str) {
  return bytesToBase64Url(new TextEncoder().encode(str));
}

function randomNonceHex() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function normalizePem(secret) {
  return secret.replace(/\\n/g, "\n").trim();
}

function pemToDer(pem) {
  const body = pem
    .replace(/-----BEGIN [A-Z ]+-----/, "")
    .replace(/-----END [A-Z ]+-----/, "")
    .replace(/\s+/g, "");
  return base64ToBytes(body);
}

export function detectCdpKeyType(secret) {
  if (typeof secret !== "string" || !secret.trim()) return null;
  const pem = normalizePem(secret);
  if (pem.includes("-----BEGIN") && pem.includes("PRIVATE KEY")) return "ES256";
  try {
    const decoded = base64ToBytes(secret.trim());
    if (decoded.length === 64) return "EdDSA";
  } catch {
    return null;
  }
  return null;
}

async function importEd25519(secret) {
  const decoded = base64ToBytes(secret.trim());
  const seed = decoded.subarray(0, 32);
  const publicKey = decoded.subarray(32, 64);
  return crypto.subtle.importKey(
    "jwk",
    { kty: "OKP", crv: "Ed25519", d: bytesToBase64Url(seed), x: bytesToBase64Url(publicKey), ext: true },
    { name: "Ed25519" },
    false,
    ["sign"]
  );
}

async function importEcP256(secret) {
  const der = pemToDer(normalizePem(secret));
  return crypto.subtle.importKey("pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
}

// SEC1 "BEGIN EC PRIVATE KEY" is not PKCS8. Wrap it in a PKCS8 envelope for P-256.
function sec1ToPkcs8(sec1Der) {
  // PKCS8 = SEQ { INT 0, SEQ { OID ecPublicKey, OID prime256v1 }, OCTET STRING sec1 }
  const algId = Uint8Array.from([
    0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
    0x01, 0x07,
  ]);
  const version = Uint8Array.from([0x02, 0x01, 0x00]);
  const octetHeader = sec1Der.length < 128 ? [0x04, sec1Der.length] : [0x04, 0x81, sec1Der.length];
  const innerLen = version.length + algId.length + octetHeader.length + sec1Der.length;
  const seqHeader = innerLen < 128 ? [0x30, innerLen] : [0x30, 0x81, innerLen];
  const out = new Uint8Array(seqHeader.length + innerLen);
  let o = 0;
  out.set(seqHeader, o); o += seqHeader.length;
  out.set(version, o); o += version.length;
  out.set(algId, o); o += algId.length;
  out.set(Uint8Array.from(octetHeader), o); o += octetHeader.length;
  out.set(sec1Der, o);
  return out;
}

async function importEcFlexible(secret) {
  const pem = normalizePem(secret);
  try {
    return await importEcP256(pem);
  } catch (err) {
    if (pem.includes("BEGIN EC PRIVATE KEY")) {
      const pkcs8 = sec1ToPkcs8(pemToDer(pem));
      return crypto.subtle.importKey("pkcs8", pkcs8, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    }
    throw err;
  }
}

/**
 * Generate a CDP Bearer JWT for one REST request.
 * @param {{apiKeyId: string, apiKeySecret: string, method: string, host: string, path: string, nowSec?: number}} opts
 */
export async function generateCdpJwt(opts) {
  const { apiKeyId, apiKeySecret, method, host, path } = opts;
  const keyType = detectCdpKeyType(apiKeySecret);
  if (!apiKeyId || !keyType) throw new Error("cdp_credentials_invalid");
  const now = Number.isFinite(opts.nowSec) ? opts.nowSec : Math.floor(Date.now() / 1000);
  const header = { alg: keyType, kid: apiKeyId, typ: "JWT", nonce: randomNonceHex() };
  const claims = {
    sub: apiKeyId,
    iss: "cdp",
    aud: ["cdp_service"],
    nbf: now,
    iat: now,
    exp: now + CDP_JWT_TTL_SECONDS,
    uris: [`${method} ${host}${path}`],
  };
  const signingInput = `${utf8ToBase64Url(JSON.stringify(header))}.${utf8ToBase64Url(JSON.stringify(claims))}`;
  const data = new TextEncoder().encode(signingInput);
  let signature;
  if (keyType === "EdDSA") {
    const key = await importEd25519(apiKeySecret);
    signature = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, data));
  } else {
    const key = await importEcFlexible(apiKeySecret);
    signature = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, data));
  }
  return `${signingInput}.${bytesToBase64Url(signature)}`;
}
