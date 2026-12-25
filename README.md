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
- `POST /scan`: Paid x402 v2 scan endpoint on Celo mainnet (`eip155:42220`). Returns HTTP `402 Payment Required` with a compact `PAYMENT-REQUIRED` header (well under 8 KB), full `outputSchema`, `maxTimeoutSeconds: 120`, and offers for USDC, USDT, and USAT.

## Verified Celo Mainnet Reference Addresses

- USDC token (6 decimals): `0xcebA9300f2b948710d2653dD7B07f33A8B32118C`
- USDC FeeCurrencyDirectory adapter: `0x2F25deB3848C207fc8E0c34035B3Ba7fC157602B`
- USDT token (6 decimals): `0x48065fbBE25f71C9282ddf5e1cD6D6A887483D5e`
- USDT FeeCurrencyDirectory adapter: `0x0E2A3e05bc9A16F5292A6170456A710cb89C6f72`
- USAT token (6 decimals): `0xD2ab3C9A02DBBAB236BfEC45D1d755DF4267F771`
- USDm / cUSD token (18 decimals): `0x765DE816845861e75A25fCA122bb6898B8B1282a`

## Maintainer

Built and maintained by Michael York at Intergalactic Services Unlimited (`info@intergalacticunlimited.com`). Licensed under MIT.
