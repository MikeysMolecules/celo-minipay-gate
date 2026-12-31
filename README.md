# celo-minipay-gate

When you or your AI coding bot ship a Celo or MiniPay payment app, one wrong token address, decimal mismatch, or missing gas buffer can make customer transactions fail on-chain. Run `celo-minipay-gate` from your terminal, import it in Node, or call the x402 API before every deploy to catch all five payment traps in milliseconds.

## Give This to Your AI Coding Bot

```text
Clone https://github.com/MikeysMolecules/celo-minipay-gate and run `node ./bin/celo-minipay-gate.js <path-to-repo> --format md` before every Celo or MiniPay deploy, then fix every blocker finding before shipping.
```

## What It Checks

| Rule ID | Severity | What It Catches |
| --- | --- | --- |
| `CELO_RAW_FEE_CURRENCY` | Blocker | Passing raw 6-decimal USDC, USDT, or USAT token addresses into `feeCurrency` or `--gasCurrency` instead of their `FeeCurrencyDirectory` adapter address. |
| `CELO_STABLECOIN_DECIMALS_MIX` | Blocker | Mixing 6-decimal (USDC, USDT, USAT) and 18-decimal (USDm/cUSD, EURm/cEUR, BRLm/cREAL) token math, such as `parseEther` or `1e18` on USDC amounts. |
| `CELO_CIP64_GAS_HEADROOM` | Review | Sending CIP-64 (`0x7b` / `feeCurrency`) transactions with raw `estimateGas` or hardcoded `21000` gas without adding at least `+50,000` gas headroom. |
| `CELO_PAY_ALL_GAS_RESERVE` | Blocker | "Pay all" or `balance >= amount` flows that do not subtract estimated gas when paying fees in the same stablecoin. |
| `MINIPAY_TWO_STEP_APPROVE` | Blocker | MiniPay flows that run sequential `approve()` plus a second contract call instead of EIP-2612 permit, Permit2, or a single-transaction pattern. |
| `MINIPAY_MISSING_VERIFICATION` | Review | Celo mainnet deployment configs missing Celoscan, Blockscout, or Sourcify contract verification settings. |

## CLI Usage

Requires Node.js 18 or later. Zero runtime dependencies.

```bash
node ./bin/celo-minipay-gate.js ./my-celo-app
node ./bin/celo-minipay-gate.js ./my-celo-app --format md
node ./bin/celo-minipay-gate.js ./my-celo-app --format json
node ./bin/celo-minipay-gate.js ./my-celo-app --exceptions ./.celo-gate-exceptions.json --now 2026-12-24
node ./bin/celo-minipay-gate.js ./my-celo-app --cache
node ./bin/celo-minipay-gate.js ./my-celo-app --final
```

### Exit Codes

- `0`: Clean or review-only (zero blockers).
- `1`: Invalid CLI flags, missing path, symlink escape, oversized file, or expired/malformed exception.
- `2`: One or more blocker findings detected.

### Expiring Exceptions

Temporary suppressions require both `approved_by` and an ISO date `until` (`YYYY-MM-DD`). Expired exceptions fail closed with exit code `1`.

```json
{
  "exceptions": [
    {
      "rule": "CELO_CIP64_GAS_HEADROOM",
      "path": "src/legacy-tx.ts",
      "approved_by": "team-lead",
      "until": "2027-01-31",
      "reason": "Migrating to viem CIP-64 helper in Q1"
    }
  ]
}
```

## Node ESM Library Usage

```js
import { scanSource, scanFiles, scanDirectory, formatReport } from "celo-minipay-gate";

const report = scanSource(sourceCode, "src/pay.ts");
console.log(formatReport(report, "md"));
```

## Paid x402 Cloudflare Worker API

Live endpoint: `https://celo-minipay-gate.intergalacticunlimited.com`

- `GET /`: Landing page and API reference.
- `GET /health`: Health check and Celo mainnet contract metadata.
- `GET /preview`: Free deterministic sample scan output.
- `GET /openapi.json`: OpenAPI 3.1 specification.
- `GET /result/<scan_hash>` and `POST /result`: Free reuse of an earlier paid result with a signed receipt (see Scan Result Reuse).
- `POST /scan`: Paid x402 v2 scan endpoint on Celo mainnet (`eip155:42220`). Returns HTTP `402 Payment Required` with a compact `PAYMENT-REQUIRED` header (well under 8 KB), full `outputSchema`, `maxTimeoutSeconds: 120`, and offers for USDC, USDT, and USAT.

### Base Mainnet USDC Offer

When the Worker secrets `CDP_API_KEY_ID` and `CDP_API_KEY_SECRET` are both set, `POST /scan` adds a fourth offer to the same `402` response: USDC on Base mainnet (`eip155:8453`), token `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, at the same price of 10000 atomic units (0.01 USDC), paid to the same `payTo` address. Base payments are verified and settled through the Coinbase CDP Facilitator (`https://api.cdp.coinbase.com/platform/v2/x402`), which authenticates each call with a short lived signed token made from those secrets. Celo payments keep using the Celo facilitator.

The Base offer is enabled only when both CDP secrets are set and the secret is a recognized CDP key format (base64 Ed25519 or PEM EC). Without them, the `402` response lists only the three Celo offers, and a payment that names the Base network is rejected before any facilitator is contacted.

When the Base offer is enabled, the `402` response also carries Bazaar discovery metadata in `extensions.bazaar`: the `POST` JSON input shape, an example output, and the input schema. After the CDP Facilitator settles a payment for this endpoint, it can index the endpoint for discovery by agents.

## Scan Result Reuse

When a coding agent scans the same unchanged source again, it can reuse the earlier result instead of scanning or paying again.

### How the match works

Each scan input gets a SHA-256 hash. The hash covers the scanned files (sorted by path, so file order does not matter), with paths normalized (backslashes become forward slashes, as the directory scanner does), the exact file contents, any exceptions, and the ruleset id (the tool version plus a ruleset number). If any file, exception, or rule changes, the hash changes and the old result is not reused.

### CLI and Node API (local cache)

```bash
node ./bin/celo-minipay-gate.js ./my-celo-app --cache
node ./bin/celo-minipay-gate.js ./my-celo-app --cache --cache-dir ./.celo-minipay-gate-cache
node ./bin/celo-minipay-gate.js ./my-celo-app --final
```

- `--cache` stores each result in the cache directory (default `.celo-minipay-gate-cache/` in the current folder) under its hash, and returns the stored result when the hash matches.
- Each cache entry is signed with a local key kept in the cache directory. A missing, expired, edited, or ruleset-mismatched entry is ignored and the scan runs again. A bad cache entry never counts as a pass.
- A cached result is valid for 24 hours.
- `--final` is the pre-deploy mode. It always runs a fresh scan and never reads the cache. Put it in your deploy step.
- Cache status is printed to stderr, so `--format json` output on stdout stays valid JSON.
- Exceptions are checked before the cache is read, so an expired exception still fails with exit code 1.

```js
import { scanDirectoryWithCache } from "celo-minipay-gate";

const { report, cache } = scanDirectoryWithCache("./my-celo-app", { cache: true });
console.log(report.verdict, cache.status); // cache.status is "hit" or "miss"

const fresh = scanDirectoryWithCache("./my-celo-app", { cache: true, final: true });
```

### Paid x402 API (signed receipt)

The Worker has no database. Instead, a paid `POST /scan` that settles successfully returns the report plus `scan_hash`, `ruleset`, and a signed `scan_receipt` (also in the `X-Scan-Receipt` response header). The receipt is signed with HMAC-SHA256 using the Worker secret `SCAN_RECEIPT_SECRET`. If that secret is not set, scans work as before and no receipt is issued.

To reuse it for free, send the receipt back with the hash of your current source:

- `GET /result/<scan_hash>` with the header `X-Scan-Receipt: <token>`
- `POST /result` with JSON `{ "hash": "<scan_hash>", "receipt": "<token>" }`

A valid receipt returns HTTP 200 with `reuse: true` and the earlier report. The receipt is valid for 24 hours after the paid scan. A missing, expired, edited, or ruleset-mismatched receipt, or a receipt for a different hash, returns `reuse: false` (HTTP 404, or 503 if receipts are not enabled). That means run a fresh paid `POST /scan`; it is never a pass.

For the final pre-deploy check, add `?final=1` (or `"final": true` in the POST body). Final mode always refuses reuse with HTTP 409, so the deploy check is always a fresh paid scan.

Only someone holding the receipt can read the stored result. Knowing the hash alone returns nothing, so the free lookup does not expose other users' results. The lookup allows 60 requests per minute per client IP on each Worker instance.

```js
import { checkReceiptReuse } from "celo-minipay-gate";

const reuse = await checkReceiptReuse({
  baseUrl: "https://celo-minipay-gate.intergalacticunlimited.com",
  files,            // the same [{ path, content }] you would send to POST /scan
  receipt: savedReceiptToken,
});
if (!reuse.reuse) {
  // run a fresh paid POST /scan
}
```

## Verified Celo Mainnet Reference Addresses

- USDC token (6 decimals): `0xcebA9300f2b948710d2653dD7B07f33A8B32118C`
- USDC FeeCurrencyDirectory adapter: `0x2F25deB3848C207fc8E0c34035B3Ba7fC157602B`
- USDT token (6 decimals): `0x48065fbBE25f71C9282ddf5e1cD6D6A887483D5e`
- USDT FeeCurrencyDirectory adapter: `0x0E2A3e05bc9A16F5292A6170456A710cb89C6f72`
- USAT token (6 decimals): `0xD2ab3C9A02DBBAB236BfEC45D1d755DF4267F771`
- USDm / cUSD token (18 decimals): `0x765DE816845861e75A25fCA122bb6898B8B1282a`

## Maintainer

Built and maintained by Michael York at Intergalactic Services Unlimited (`info@intergalacticunlimited.com`). Licensed under MIT.
