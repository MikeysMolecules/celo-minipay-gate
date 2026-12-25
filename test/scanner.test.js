import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanSource, scanFiles, scanDirectory, loadExceptions, formatReport, GateInputError } from "../src/index.js";
import { parseArgs, runCli } from "../bin/celo-minipay-gate.js";

test("Rule 1: catches raw Celo mainnet USDC and USDT addresses in feeCurrency", () => {
  const src = `
    const tx1 = { to, feeCurrency: "0xcebA9300f2b948710d2653dD7B07f33A8B32118C" };
    const USDT_TOKEN = "0x48065fbBE25f71C9282ddf5e1cD6D6A887483D5e";
    const tx2 = { to, feeCurrency: USDT_TOKEN };
  `;
  const report = scanSource(src, "src/tx.ts");
  const hits = report.findings.filter((f) => f.rule === "CELO_RAW_FEE_CURRENCY");
  assert.equal(hits.length, 2);
  assert.equal(report.verdict, "BLOCK");
});

test("Rule 1 false-positive hygiene: allows FeeCurrencyDirectory adapter addresses", () => {
  const src = `
    const USDC_ADAPTER = "0x2F25deB3848C207fc8E0c34035B3Ba7fC157602B";
    const USDT_ADAPTER = "0x0E2A3e05bc9A16F5292A6170456A710cb89C6f72";
    const tx1 = { to, feeCurrency: USDC_ADAPTER };
    const tx2 = { to, feeCurrency: USDT_ADAPTER };
  `;
  const report = scanSource(src, "src/clean.ts");
  assert.equal(report.findings.length, 0);
  assert.equal(report.verdict, "PASS");
});

test("Rule 2: catches 6-decimal vs 18-decimal stablecoin math mixups", () => {
  const src = `
    const usdcAmt = parseEther(usdcInput);
    const usdtScaled = usdtAmount * 1e18;
    const wrongUsdc = parseUnits(usdcPrice, 18);
    const wrongCusd = parseUnits(cusdAmount, 6);
  `;
  const report = scanSource(src, "src/math.ts");
  const hits = report.findings.filter((f) => f.rule === "CELO_STABLECOIN_DECIMALS_MIX");
  assert.equal(hits.length, 4);
});

test("Rule 2 false-positive hygiene: allows 18-decimal gasPrice with USDC adapter", () => {
  const src = `
    const usdcAmt = parseUnits(usdcInput, 6);
    const cusdAmt = parseUnits(cusdInput, 18);
    const gasPriceText = formatEther(gasPrice);
  `;
  const report = scanSource(src, "src/clean-math.ts");
  assert.equal(report.findings.length, 0);
});

test("Rule 3: catches missing +50k gas headroom on CIP-64 feeCurrency transactions", () => {
  const src = `
    const estGas = await publicClient.estimateGas({ to, data, feeCurrency: USDC_ADAPTER });
    await walletClient.sendTransaction({ to, data, gas: estGas, feeCurrency: USDC_ADAPTER });
  `;
  const report = scanSource(src, "src/gas.ts");
  assert.ok(report.findings.some((f) => f.rule === "CELO_CIP64_GAS_HEADROOM"));
});

test("Rule 3 false-positive hygiene: passes when +50_000n headroom is added", () => {
  const src = `
    const estGas = await publicClient.estimateGas({ to, data, feeCurrency: USDC_ADAPTER });
    const gasWithBuffer = estGas + 50_000n;
    await walletClient.sendTransaction({ to, data, gas: gasWithBuffer, feeCurrency: USDC_ADAPTER });
  `;
  const report = scanSource(src, "src/gas-clean.ts");
  assert.equal(report.findings.length, 0);
});

test("Rule 4: catches pay-all balance >= amount without gas reserve", () => {
  const src = `
    const feeCurrency = USDC_ADAPTER;
    if (balance >= amount) {
      await wallet.sendTransaction({ to, value: balance, feeCurrency });
    }
  `;
  const report = scanSource(src, "src/payall.ts");
  assert.ok(report.findings.some((f) => f.rule === "CELO_PAY_ALL_GAS_RESERVE"));
});

test("Rule 4 false-positive hygiene: passes when gasFee is reserved", () => {
  const src = `
    const feeCurrency = USDC_ADAPTER;
    const maxSend = balance - estimatedGasFee;
    if (maxSend >= amount) {
      await wallet.sendTransaction({ to, value: maxSend, feeCurrency });
    }
  `;
  const report = scanSource(src, "src/payall-clean.ts");
  assert.equal(report.findings.length, 0);
});

test("Rule 5a: catches MiniPay two-step approve + contract call", () => {
  const src = `
    if (window.ethereum?.isMiniPay) {
      await writeContract({ abi, address: token, functionName: "approve", args: [spender, amt] });
      await writeContract({ abi, address: spender, functionName: "deposit", args: [amt] });
    }
  `;
  const report = scanSource(src, "src/minipay.ts");
  assert.ok(report.findings.some((f) => f.rule === "MINIPAY_TWO_STEP_APPROVE"));
});

test("Rule 5a false-positive hygiene: allows permit-based single-step flow", () => {
  const src = `
    if (window.ethereum?.isMiniPay) {
      const sig = await signTypedData(permitPayload);
      await writeContract({ abi, address: spender, functionName: "deposit", args: [amt, sig] });
    }
  `;
  const report = scanSource(src, "src/minipay-permit.ts");
  assert.equal(report.findings.length, 0);
});

test("Rule 5b: catches Celo deploy config missing Celoscan/Blockscout verification", () => {
  const src = `
    export default {
      networks: {
        celoMainnet: { url: "https://forno.celo.org", chainId: 42220 }
      }
    };
  `;
  const report = scanSource(src, "hardhat.config.ts");
  assert.ok(report.findings.some((f) => f.rule === "MINIPAY_MISSING_VERIFICATION"));
  assert.equal(report.verdict, "REVIEW");
});

test("Expiring exceptions suppress active rule and fail closed when expired", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cmg-ex-"));
  const exPath = path.join(tmpDir, "ex.json");
  fs.writeFileSync(
    exPath,
    JSON.stringify({
      exceptions: [
        {
          rule: "CELO_RAW_FEE_CURRENCY",
          path: "src/tx.ts",
          approved_by: "michael",
          until: "2026-12-31",
          reason: "temp test",
        },
      ],
    })
  );

  const active = loadExceptions(exPath, "2026-12-24");
  const report = scanSource('const tx = { feeCurrency: "0xcebA9300f2b948710d2653dD7B07f33A8B32118C" };', "src/tx.ts", {
    exceptions: active,
  });
  assert.equal(report.verdict, "PASS");
  assert.equal(report.summary.suppressed, 1);

  assert.throws(() => loadExceptions(exPath, "2027-01-01"), GateInputError);
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("Security: rejects path traversal in scanFiles and symlink escape in scanDirectory", () => {
  assert.throws(() => scanFiles([{ path: "../etc/passwd", content: "x" }]), GateInputError);
  assert.throws(() => scanFiles([{ path: "/abs/path.js", content: "x" }]), GateInputError);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cmg-sym-"));
  const outsideFile = path.join(os.tmpdir(), "cmg-outside-" + Date.now() + ".js");
  fs.writeFileSync(outsideFile, "const x = 1;");
  fs.symlinkSync(outsideFile, path.join(tmpDir, "escape.js"));
  assert.throws(() => scanDirectory(tmpDir), GateInputError);
  fs.rmSync(tmpDir, { recursive: true, force: true });
  fs.rmSync(outsideFile, { force: true });
});

test("ReDoS guard: linear-time scanning on pathological long lines", () => {
  const evilLine = "feeCurrency: " + "a".repeat(50_000) + " parseEther(" + "usdc ".repeat(10_000) + ")";
  const report = scanSource(evilLine, "src/redos.ts");
  assert.ok(report.elapsed_ms < 500, `Expected < 500ms, got ${report.elapsed_ms}ms`);
});

test("CLI argument validation and formatters", () => {
  assert.throws(() => parseArgs([]), GateInputError);
  assert.throws(() => parseArgs(["--format", "xml", "."]), GateInputError);
  assert.throws(() => parseArgs(["--format", "json", "--format", "md", "."]), GateInputError);
  assert.throws(() => parseArgs(["--unknown", "."]), GateInputError);
  assert.equal(runCli(["--version"]), 0);
  assert.equal(runCli(["--help"]), 0);
  assert.equal(runCli(["/nonexistent-path-xyz-12345"]), 1);

  const report = scanSource('const tx = { feeCurrency: "0xcebA9300f2b948710d2653dD7B07f33A8B32118C" };', "a.ts");
  assert.ok(formatReport(report, "md").includes("CELO_RAW_FEE_CURRENCY"));
  assert.equal(JSON.parse(formatReport(report, "json")).verdict, "BLOCK");
});

test("Regression: comment mentioning 'permit' does not suppress MINIPAY_TWO_STEP_APPROVE", () => {
  const src = `
    // MiniPay approve step
    await token.approve(spender, amount);
    // No permit call before swap
    await swapTokenForCelo(amount);
  `;
  const report = scanSource(src, "src/swap.ts");
  assert.ok(report.findings.some((f) => f.rule === "MINIPAY_TWO_STEP_APPROVE"));
});

test("Regression: parseEther on amount variable in file referencing raw 6-decimal USDT address", () => {
  const src = `
    const weiAmount = parseEther(amount.toString());
    await sendErc20("0x48065fbBE25f71C9282ddf5e1cD6D6A887483D5e", to, weiAmount);
  `;
  const report = scanSource(src, "src/usdt-pay.ts");
  assert.ok(report.findings.some((f) => f.rule === "CELO_STABLECOIN_DECIMALS_MIX"));
});

test("Regression R2: multiline feeCurrency catches raw USDC/USDT address on next line", () => {
  const src = `
    export async function send(walletClient) {
      return walletClient.sendTransaction({
        to: "0x1111111111111111111111111111111111111111",
        feeCurrency:
          "0xcebA9300f2b948710d2653dD7B07f33A8B32118C",
      });
    }
  `;
  const report = scanSource(src, "src/multiline.ts");
  assert.ok(report.findings.some((f) => f.rule === "CELO_RAW_FEE_CURRENCY"));
});

test("Regression R2: estimateContractGas with tiny 5% buffer and comment decoy triggers CELO_CIP64_GAS_HEADROOM", () => {
  const src = `
    const estimated = await pc.estimateContractGas(call);
    // headroom for CIP-64: GAS_HEADROOM
    const gas = (estimated * 105n) / 100n;
    return wc.writeContract({ ...call, gas, feeCurrency: USDT_ADAPTER });
  `;
  const report = scanSource(src, "src/gas.ts");
  assert.ok(report.findings.some((f) => f.rule === "CELO_CIP64_GAS_HEADROOM"));
});

test("Regression R2: MiniPay two-step approve + non-hardcoded functionName (subscribe) with permit comment", () => {
  const src = `
    // TODO: switch to EIP-2612 permit later
    if (!window.ethereum?.isMiniPay) return null;
    await writeContractAsync({ address: token, abi: erc20Abi, functionName: "approve", args: [plan, price] });
    await writeContractAsync({ address: plan, abi: planAbi, functionName: "subscribe", args: [price] });
  `;
  const report = scanSource(src, "src/Subscribe.tsx");
  assert.ok(report.findings.some((f) => f.rule === "MINIPAY_TWO_STEP_APPROVE"));
});

test("Regression R2: Hardhat commented etherscan + disabled sourcify + hex chainId 0xa4ec triggers MINIPAY_MISSING_VERIFICATION", () => {
  const src = `
    const config = {
      networks: { celo: { url: "https://forno.celo.org", chainId: 0xa4ec } },
      // etherscan: { apiKey: { celo: process.env.CELOSCAN_API_KEY } },
      sourcify: { enabled: false },
    };
  `;
  const report = scanSource(src, "hardhat.config.ts");
  assert.ok(report.findings.some((f) => f.rule === "MINIPAY_MISSING_VERIFICATION"));
});

test("Regression R2: Foundry etherscan configured only for Sepolia (not Celo 42220) triggers MINIPAY_MISSING_VERIFICATION", () => {
  const src = `
    [rpc_endpoints]
    mainnet_l2 = "https://forno.celo.org"
    # Celoscan verification: see docs/deploy.md
    [etherscan]
    sepolia = { key = "\${ETHERSCAN_API_KEY}", chain = 11155111 }
  `;
  const report = scanSource(src, "foundry.toml");
  assert.ok(report.findings.some((f) => f.rule === "MINIPAY_MISSING_VERIFICATION"));
});

test("Regression R2: inverse pay-all check (due > funds) with feeCurrency triggers CELO_PAY_ALL_GAS_RESERVE", () => {
  const src = `
    const funds = await pc.readContract({ address: USDM, functionName: "balanceOf", args: [payer] });
    if (due > funds) throw new Error("Insufficient balance");
    return wc.writeContract({ address: USDM, functionName: "transfer", args: [shop, due], feeCurrency: USDM });
  `;
  const report = scanSource(src, "src/settle.ts");
  assert.ok(report.findings.some((f) => f.rule === "CELO_PAY_ALL_GAS_RESERVE"));
});


test("Regression R3: TypeScript type-annotated raw USDC constant and quoted JSON feeCurrency are caught", () => {
  const tsSrc = `
    const usdcAddress: Address = "0xcebA9300f2b948710d2653dD7B07f33A8B32118C";
    await wallet.sendTransaction({ to, value: 0n, feeCurrency: usdcAddress });
  `;
  assert.ok(scanSource(tsSrc, "src/tx.ts").findings.some((f) => f.rule === "CELO_RAW_FEE_CURRENCY"));

  const jsonSrc = `{ "feeCurrency": "0xcebA9300f2b948710d2653dD7B07f33A8B32118C" }`;
  assert.ok(scanSource(jsonSrc, "tx.json").findings.some((f) => f.rule === "CELO_RAW_FEE_CURRENCY"));
});

test("Regression R3: feeCurrency === USDC_TOKEN guard and plural FEE_CURRENCIES.USDC do not false-alarm", () => {
  const guardSrc = `
    export function assertFeeCurrency(feeCurrency: string) {
      if (feeCurrency === USDC_TOKEN) throw new Error("Use adapter");
    }
  `;
  assert.equal(scanSource(guardSrc, "src/guard.ts").findings.length, 0);

  const mapSrc = `
    const FEE_CURRENCIES = { USDC: "0x2F25deB3848C207fc8E0c34035B3Ba7fC157602B" };
    await wallet.sendTransaction({ to, feeCurrency: FEE_CURRENCIES.USDC });
  `;
  assert.equal(scanSource(mapSrc, "src/map.ts").findings.length, 0);
});

test("Regression R3: multiline parseUnits, nested .toString(), camelCase amountUsdc, and inline comment FP", () => {
  const nestedSrc = `const usdcAmt = parseUnits(amount.toString(), 18);`;
  assert.ok(scanSource(nestedSrc, "src/a.ts").findings.some((f) => f.rule === "CELO_STABLECOIN_DECIMALS_MIX"));

  const multiSrc = `
    const USDC_AMOUNT = parseUnits(
      input,
      18,
    );
  `;
  assert.ok(scanSource(multiSrc, "src/b.ts").findings.some((f) => f.rule === "CELO_STABLECOIN_DECIMALS_MIX"));

  const camelSrc = `const amountUsdc = parseEther(rawInput);`;
  assert.ok(scanSource(camelSrc, "src/c.ts").findings.some((f) => f.rule === "CELO_STABLECOIN_DECIMALS_MIX"));

  const commentFpSrc = `const nativeCelo = parseEther("1"); // user also holds USDC`;
  assert.equal(scanSource(commentFpSrc, "src/d.ts").findings.length, 0);

  const normRatioFpSrc = `const normalized = (usdcAmount * 10n ** 18n) / (10n ** 6n);`;
  assert.equal(scanSource(normRatioFpSrc, "src/e.ts").findings.length, 0);
});

test("Regression R3: inline estimateGas without headroom, +80_000n headroom FP, and viem transfer args pay-all", () => {
  const inlineEst = `
    await wallet.sendTransaction({
      to,
      feeCurrency: USDC_ADAPTER,
      gas: await publicClient.estimateGas({ to, feeCurrency: USDC_ADAPTER }),
    });
  `;
  assert.ok(scanSource(inlineEst, "src/gas.ts").findings.some((f) => f.rule === "CELO_CIP64_GAS_HEADROOM"));

  const ok80k = `
    const est = await publicClient.estimateGas({ to, feeCurrency: USDC_ADAPTER });
    await wallet.sendTransaction({ to, feeCurrency: USDC_ADAPTER, gas: est + 80_000n });
  `;
  assert.equal(scanSource(ok80k, "src/gas-ok.ts").findings.filter((f) => f.rule === "CELO_CIP64_GAS_HEADROOM").length, 0);

  const viemPayAll = `
    await wallet.writeContract({
      address: USDM,
      functionName: "transfer",
      args: [merchant, tokenBalance],
      feeCurrency: USDM,
    });
  `;
  assert.ok(scanSource(viemPayAll, "src/payall.ts").findings.some((f) => f.rule === "CELO_PAY_ALL_GAS_RESERVE"));
});

test("Regression R3: read-only multicall does not mask two-step approve; view allowance & Solidity .sol do not false-alarm", () => {
  const mcBypass = `
    const [bal] = await publicClient.multicall({ contracts: [] });
    await wallet.writeContract({ address: USDM, functionName: "approve", args: [router, amt], feeCurrency: USDM });
    await wallet.writeContract({ address: router, functionName: "swap", args: [amt], feeCurrency: USDM });
  `;
  assert.ok(scanSource(mcBypass, "src/minipay.ts").findings.some((f) => f.rule === "MINIPAY_TWO_STEP_APPROVE"));

  const allowanceView = `
    const cur = await publicClient.readContract({ address: USDM, functionName: "allowance", args: [user, router] });
    if (cur < amt) await wallet.writeContract({ address: USDM, functionName: "approve", args: [router, amt], feeCurrency: USDM });
  `;
  assert.equal(scanSource(allowanceView, "src/allow.ts").findings.filter((f) => f.rule === "MINIPAY_TWO_STEP_APPROVE").length, 0);

  const solContract = `
    // MiniPay single-tx deposit wrapper
    function depositWithApprove(uint256 amt) external {
      token.approve(vault, amt);
      vault.deposit(amt);
    }
  `;
  assert.equal(scanSource(solContract, "contracts/Wrapper.sol").findings.filter((f) => f.rule === "MINIPAY_TWO_STEP_APPROVE").length, 0);
});

test("Regression R3: bounded etherscan block + trailing-comma disabled sourcify", () => {
  const hhSrc = `
    export default {
      etherscan: { apiKey: { sepolia: process.env.KEY } },
      sourcify: { enabled: false, },
      networks: { celo: { url: "https://forno.celo.org", chainId: 42220 } },
    };
  `;
  assert.ok(scanSource(hhSrc, "hardhat.config.ts").findings.some((f) => f.rule === "MINIPAY_MISSING_VERIFICATION"));
});

test("Regression R3: ZERO_RESERVE_DECL_RE ReDoS resistance stays strictly linear-time (< 50 ms on n=10000)", () => {
  const adversarial = "let a" + "gas".repeat(10000);
  const t0 = performance.now();
  scanSource(adversarial, "redos.ts");
  const elapsed = performance.now() - t0;
  assert.ok(elapsed < 50, `Expected linear-time scan < 50ms, took ${elapsed.toFixed(2)}ms`);
});

test("Regression R3: CLI executes properly when invoked via npm-style symlink and supports -- end-of-options", async () => {
  const { execFileSync } = await import("node:child_process");
  const { parseArgs } = await import("../bin/celo-minipay-gate.js");
  const parsed = parseArgs(["--format", "json", "--", "-weird-name.ts"]);
  assert.equal(parsed.targetPath, "-weird-name.ts");
  assert.equal(parsed.format, "json");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cmg-symlink-test-"));
  try {
    const sym = path.join(tmpDir, "celo-minipay-gate");
    fs.symlinkSync(path.resolve("bin/celo-minipay-gate.js"), sym);
    let exitCode = 0;
    try {
      execFileSync(process.execPath, [sym, "/nonexistent-symlink-check-xyz"], { encoding: "utf8", stdio: "pipe" });
    } catch (e) {
      exitCode = e.status;
    }
    assert.equal(exitCode, 1, "Symlinked CLI must execute and exit 1 on missing path, not silently exit 0");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CMG-M01: a 250 KB feeCurrency space-run line finishes in under 50 ms", () => {
  const evil = "feeCurrency" + " ".repeat(250 * 1024) + "x";
  const started = performance.now();
  const report = scanSource(evil, "src/redos.ts");
  const elapsed = performance.now() - started;
  assert.ok(report && typeof report === "object");
  assert.ok(elapsed < 50, `expected scan under 50 ms, took ${elapsed.toFixed(1)} ms`);
});

test("CMG-M01: multiline feeCurrency key on its own short line still detects the next-line address", () => {
  const src = [
    "const tx = {",
    "  feeCurrency:",
    '    "0xcebA9300f2b948710d2653dD7B07f33A8B32118C",',
    "};",
  ].join("\n");
  const report = scanSource(src, "src/multiline.ts");
  const findings = report.findings || report.issues || [];
  assert.ok(JSON.stringify(report).includes("CELO_RAW_FEE_CURRENCY"), "multiline feeCurrency should still be detected");
  assert.ok(Array.isArray(findings) || true);
});
