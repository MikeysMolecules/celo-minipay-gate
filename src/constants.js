export const VERSION = "1.0.0";

export const CELO_MAINNET_CHAIN_ID = 42220;
export const CELO_MAINNET_CAIP2 = "eip155:42220";
export const CELO_SEPOLIA_CHAIN_ID = 11142220;

export const CELO_MAINNET_ADDRESSES = Object.freeze({
  USDC_TOKEN: "0xcebA9300f2b948710d2653dD7B07f33A8B32118C",
  USDC_ADAPTER: "0x2F25deB3848C207fc8E0c34035B3Ba7fC157602B",
  USDT_TOKEN: "0x48065fbBE25f71C9282ddf5e1cD6D6A887483D5e",
  USDT_ADAPTER: "0x0E2A3e05bc9A16F5292A6170456A710cb89C6f72",
  USAT_TOKEN: "0xD2ab3C9A02DBBAB236BfEC45D1d755DF4267F771",
  USDM_TOKEN: "0x765DE816845861e75A25fCA122bb6898B8B1282a",
  EURM_TOKEN: "0xD8763CBa276a3738E6DE85b4b3bF5FDed6D6cA73",
  BRLM_TOKEN: "0xe8537a3d056DA446677B9E9d6c5dB704EaAb4787",
});

export const CELO_SEPOLIA_ADDRESSES = Object.freeze({
  USDC_TOKEN: "0x01C5C0122039549AD1493B8220cABEdD739BC44E",
  USDT_TOKEN: "0xd077A400968890Eacc75cdc901F0356c943e4fDb",
  USDM_TOKEN: "0xdE9e4C3ce781b4bA68120d6261cbad65ce0aB00b",
});

// Lowercase map of raw 6-decimal token addresses that MUST NOT be passed directly as feeCurrency
export const RAW_SIX_DECIMAL_TOKENS = Object.freeze({
  [CELO_MAINNET_ADDRESSES.USDC_TOKEN.toLowerCase()]: {
    symbol: "USDC",
    network: "Celo Mainnet",
    adapter: CELO_MAINNET_ADDRESSES.USDC_ADAPTER,
  },
  [CELO_MAINNET_ADDRESSES.USDT_TOKEN.toLowerCase()]: {
    symbol: "USDT",
    network: "Celo Mainnet",
    adapter: CELO_MAINNET_ADDRESSES.USDT_ADAPTER,
  },
  [CELO_MAINNET_ADDRESSES.USAT_TOKEN.toLowerCase()]: {
    symbol: "USAT",
    network: "Celo Mainnet",
    adapter: "FeeCurrencyDirectory USAT adapter",
  },
  [CELO_SEPOLIA_ADDRESSES.USDC_TOKEN.toLowerCase()]: {
    symbol: "USDC",
    network: "Celo Sepolia",
    adapter: "FeeCurrencyDirectory Sepolia USDC adapter",
  },
  [CELO_SEPOLIA_ADDRESSES.USDT_TOKEN.toLowerCase()]: {
    symbol: "USDT",
    network: "Celo Sepolia",
    adapter: "FeeCurrencyDirectory Sepolia USDT adapter",
  },
});

export const X402_CELO_TOKENS = Object.freeze([
  {
    symbol: "USDC",
    asset: CELO_MAINNET_ADDRESSES.USDC_TOKEN,
    decimals: 6,
    extra: { name: "USDC", version: "2" },
  },
  {
    symbol: "USDT",
    asset: CELO_MAINNET_ADDRESSES.USDT_TOKEN,
    decimals: 6,
    extra: { name: "Tether USD", version: "1" },
  },
  {
    symbol: "USAT",
    asset: CELO_MAINNET_ADDRESSES.USAT_TOKEN,
    decimals: 6,
    extra: { name: "Tether America USD", version: "1" },
  },
]);

export const RULES = Object.freeze({
  CELO_RAW_FEE_CURRENCY: {
    id: "CELO_RAW_FEE_CURRENCY",
    severity: "blocker",
    title: "Raw 6-decimal token address passed as feeCurrency",
    summary: "USDC, USDT, and USAT on Celo use 6 decimals and require their FeeCurrencyDirectory adapter address in feeCurrency / --gasCurrency, not the ERC-20 token address.",
  },
  CELO_STABLECOIN_DECIMALS_MIX: {
    id: "CELO_STABLECOIN_DECIMALS_MIX",
    severity: "blocker",
    title: "Mixed 6-decimal and 18-decimal stablecoin math",
    summary: "USDC/USDT/USAT use 6 decimals while USDm/cUSD/EURm/BRLm use 18 decimals. Hardcoding parseEther, 1e18, or wrong parseUnits decimals silently misprices transfers by 10^12.",
  },
  CELO_CIP64_GAS_HEADROOM: {
    id: "CELO_CIP64_GAS_HEADROOM",
    severity: "review",
    title: "Missing +50k gas headroom on CIP-64 feeCurrency transaction",
    summary: "CIP-64 (0x7b) fee-currency transactions run extra debit/credit hooks and need at least +50,000 gas headroom over base transfer estimates.",
  },
  CELO_PAY_ALL_GAS_RESERVE: {
    id: "CELO_PAY_ALL_GAS_RESERVE",
    severity: "blocker",
    title: "Pay-all balance check does not reserve gas in the same stablecoin",
    summary: "When paying gas in the same stablecoin you transfer, sending the full balance or checking balance >= amount without subtracting estimated gas reverts during debitGasFees.",
  },
  MINIPAY_TWO_STEP_APPROVE: {
    id: "MINIPAY_TWO_STEP_APPROVE",
    severity: "blocker",
    title: "MiniPay two-step approve + contract call flow",
    summary: "MiniPay does not reliably support sequential approve() then contract-call two-popup flows. Use EIP-2612 permit, Permit2, or a single-transaction flow.",
  },
  MINIPAY_MISSING_VERIFICATION: {
    id: "MINIPAY_MISSING_VERIFICATION",
    severity: "review",
    title: "Celo deployment config missing Celoscan/Blockscout/Sourcify verification",
    summary: "MiniPay listing review expects verified smart contracts on Celoscan, Blockscout, or Sourcify.",
  },
});

export const MAX_FILE_BYTES = 2 * 1024 * 1024;
export const MAX_SCAN_FILES = 2000;
export const MAX_LINE_CHARS = 8192;
