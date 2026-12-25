import {
  MAX_FILE_BYTES,
  MAX_LINE_CHARS,
  MAX_SCAN_FILES,
  RAW_SIX_DECIMAL_TOKENS,
  RULES,
  VERSION,
} from "./constants.js";
import { GateInputError, matchException } from "./exceptions-core.js";

const TEXT_ENCODER = new TextEncoder();

// All regexes below are strictly linear-time (no nested quantifiers or backtracking traps)
const HEX_ADDR_RE = /0x[0-9a-fA-F]{40}/g;
const FEE_CURRENCY_KEY_RE = /(?:feeCurrency|gasCurrency|--gasCurrency)\s*(?:[:=]\s*|\s+)([^,;\n\r})\]]{1,120})/i;
const FEE_CURRENCY_KEY_ONLY_RE = /(?:feeCurrency|gasCurrency|--gasCurrency)\s*[:=]?\s*$/i;
const RAW_TOKEN_IDENT_RE = /\b(?:USDC|USDT|USAT)(?:_TOKEN|_ADDRESS|_CONTRACT)?\b/i;
const ADAPTER_IDENT_RE = /adapter|fee_?currency|feecurrency|directory/i;
const SIX_DEC_TOKEN_HINT_RE = /(?:^|[^a-zA-Z])(?:usdc|USDC|Usdc|usdt|USDT|Usdt|usat|USAT|Usat)(?:[^a-z]|$)/;
const EIGHTEEN_DEC_TOKEN_HINT_RE = /(?:^|[^a-zA-Z])(?:cusd|cUSD|CUSD|usdm|USDm|USDM|ceur|cEUR|CEUR|eurm|EURm|EURM|creal|cREAL|CREAL|brlm|BRLm|BRLM)(?:[^a-z]|$)/;
const GAS_CONTEXT_RE = /gasPrice|gas_price|feeCurrency|adapter|eth_gasPrice|debitGasFees|maxFeePerGas/i;

const PARSE_OR_FORMAT_ETHER_RE = /\b(?:parseEther|formatEther)\s*\(([^)]{1,140})\)/g;
const SCALE_1E18_RE = /(?:1e18|10\s*\*\*\s*18n?|1000000000000000000n?|1_000_000_000_000_000_000n?)/i;
const PARSE_UNITS_18_RE = /\b(?:parseUnits|formatUnits)\s*\(([^,)]{1,100}),\s*18\s*\)/g;
const PARSE_UNITS_6_RE = /\b(?:parseUnits|formatUnits)\s*\(([^,)]{1,100}),\s*6\s*\)/g;

const CIP64_CONTEXT_RE = /feeCurrency|gasCurrency|0x7b|cip64|cip-64/i;
const ESTIMATE_GAS_ASSIGN_RE = /(?:const|let|var)\s+([A-Za-z_$][\w$]{0,40})\s*=\s*await\s+[^;\n]{0,120}estimate(?:Contract)?Gas\s*\(/;
const GAS_HEADROOM_RE = /\+\s*(?:50_?000n?|60_?000n?|75_?000n?|100_?000n?|50000|60000|100000|BigInt\(\s*50000\s*\)|GAS_BUFFER|CIP64_GAS|headroom)|\*\s*(?:1\.2|1\.3|1\.5|120n?|130n?|150n?)/i;
const SMALL_PERCENT_BUFFER_RE = /\*\s*(?:10[1-9]|110)n?\s*\)?\s*\/\s*100n?/;
const HARDCODED_21000_RE = /\b(?:gas|gasLimit)\s*:\s*(?:21_?000n?|["']21000["']|0x5208)\b/i;

const PAY_ALL_RE = /(?:balance\s*>=\s*(?:amount|value|transferAmount)|(?:amount|value|due|transferAmount)\s*>\s*(?:balance|funds|userBalance|tokenBalance)\b|(?:amount|value)\s*[:=]\s*(?:balance|userBalance|tokenBalance|maxBalance)\b|transfer\s*\([^,)]{1,80},\s*(?:balance|userBalance|tokenBalance)\s*\))/i;
const GAS_RESERVE_RE = /gasFee|gasReserve|estimatedGas|estimatedFee|feeBuffer|feeReserve|gasBuffer|debitGasFees|minus|sub\(|-\s*(?:gas|fee|maxFee)/i;
const ZERO_RESERVE_DECL_RE = /(?:const|let|var)\s+[A-Za-z_$][\w$]*(?:reserve|buffer|fee|gas)[\w$]*\s*=\s*0n?\b/gi;

const MINIPAY_CONTEXT_RE = /isMiniPay|minipay|mini-pay|feeCurrency/i;
const APPROVE_CALL_RE = /(?:functionName\s*:\s*["']approve["']|\.approve\s*\()/;
const SECOND_STEP_CALL_RE = /(?:functionName\s*:\s*["'](?!approve["']|permit["']|transfer["'])[A-Za-z_][\w]*["']|\.(?:transferFrom|swap|deposit|stake)[A-Za-z0-9_]*\s*\(|\b(?:swap|deposit|stake|transferFrom)[A-Za-z0-9_]*\s*\()/;
const PERMIT_SAFE_RE = /\b(?:permit|permit2|EIP-2612|signTypedData|batch|multicall|sendCalls)\b/i;

const DEPLOY_CONFIG_FILE_RE = /(?:^|\/)(?:hardhat\.config\.[cm]?[jt]s|foundry\.toml|deploy[^/]*\.[cm]?[jt]s)$/i;
const CELO_DEPLOY_TARGET_RE = /\b42_?220\b|0xa4ec|forno\.celo\.org|celo-mainnet|celoMainnet/i;
const DISABLED_SOURCIFY_RE = /sourcify\s*:\s*\{\s*enabled\s*:\s*false\s*\}/gi;

function hasCeloVerificationConfig(nonCommentCode) {
  const cleaned = nonCommentCode.replace(DISABLED_SOURCIFY_RE, "");
  if (/(?:celoscan|blockscout|sourcify|CELOSCAN_API_KEY)/i.test(cleaned)) {
    return true;
  }
  // Check etherscan section/block for explicit celo or 42220 target (reject sepolia-only etherscan)
  const ethIdx = cleaned.search(/(?:\[etherscan\]|\betherscan\s*:)/i);
  if (ethIdx !== -1) {
    const tail = cleaned.slice(ethIdx, ethIdx + 800);
    if (/\bcelo\b|\b42_?220\b|celoscan|api\.etherscan\.io\/v2\/api\?chainid=42220/i.test(tail)) {
      return true;
    }
  }
  return false;
}

function makeFinding(ruleId, file, line, evidence, fix) {
  const rule = RULES[ruleId];
  return {
    rule: rule.id,
    severity: rule.severity,
    title: rule.title,
    file,
    line,
    evidence: evidence.slice(0, 180).trim(),
    fix,
  };
}

function isCommentLine(trimmed) {
  return (
    trimmed.startsWith("//") ||
    trimmed.startsWith("*") ||
    trimmed.startsWith("/*") ||
    trimmed.startsWith("#")
  );
}

export function buildReport(filesScanned, findings, suppressed, elapsedMs) {
  let blockerCount = 0;
  let reviewCount = 0;
  for (const f of findings) {
    if (f.severity === "blocker") blockerCount++;
    else reviewCount++;
  }

  const verdict = blockerCount > 0 ? "BLOCK" : reviewCount > 0 ? "REVIEW" : "PASS";
  return {
    tool: "celo-minipay-gate",
    version: VERSION,
    verdict,
    summary: {
      files_scanned: filesScanned.length,
      blockers: blockerCount,
      reviews: reviewCount,
      suppressed: suppressed.length,
      total_findings: findings.length,
    },
    elapsed_ms: elapsedMs,
    findings,
    suppressed,
  };
}

export function scanSource(source, file = "<memory>", options = {}) {
  if (typeof source !== "string") {
    throw new GateInputError(`Expected string source for "${file}"`);
  }
  const byteLen = TEXT_ENCODER.encode(source).byteLength;
  if (byteLen > MAX_FILE_BYTES) {
    throw new GateInputError(
      `File "${file}" exceeds maximum allowed size of ${MAX_FILE_BYTES} bytes (${byteLen} bytes)`
    );
  }

  const started = performance.now();
  const lines = source.split(/\r?\n/);
  const findings = [];
  const seenKeys = new Set();

  const pushUnique = (finding) => {
    const key = `${finding.rule}:${finding.file}:${finding.line}`;
    if (!seenKeys.has(key)) {
      seenKeys.add(key);
      findings.push(finding);
    }
  };

  const rawTokenVars = new Map();
  const nonCommentCode = lines.filter((l) => !isCommentLine(l.trim())).join("\n");
  const hasCip64Context = CIP64_CONTEXT_RE.test(nonCommentCode);
  const hasMiniPayContext = MINIPAY_CONTEXT_RE.test(source);
  const hasPermitSafe = PERMIT_SAFE_RE.test(nonCommentCode);
  const fileHexAddrs = nonCommentCode.match(HEX_ADDR_RE) || [];
  const fileHasSixDecAddress = fileHexAddrs.some((a) => Boolean(RAW_SIX_DECIMAL_TOKENS[a.toLowerCase()]));

  let estimateGasVar = null;
  const hasGasHeadroomAnywhere = GAS_HEADROOM_RE.test(nonCommentCode);
  const nonZeroReserveCode = nonCommentCode.replace(ZERO_RESERVE_DECL_RE, "");
  const hasGasReserveAnywhere = GAS_RESERVE_RE.test(nonZeroReserveCode);
  let approveLine = 0;
  let secondStepLine = 0;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const line = rawLine.length > MAX_LINE_CHARS ? rawLine.slice(0, MAX_LINE_CHARS) : rawLine;
    const trimmed = line.trim();
    const lineNo = i + 1;

    if (!trimmed || isCommentLine(trimmed)) continue;

    const hexMatches = line.match(HEX_ADDR_RE);
    if (hexMatches) {
      for (const addr of hexMatches) {
        const meta = RAW_SIX_DECIMAL_TOKENS[addr.toLowerCase()];
        if (meta) {
          const decl = line.match(/(?:const|let|var)\s+([A-Za-z_$][\w$]{0,40})\s*=/);
          if (decl && !ADAPTER_IDENT_RE.test(decl[1])) {
            rawTokenVars.set(decl[1], { ...meta, address: addr });
          }
        }
      }
    }

    const feeMatch = line.match(FEE_CURRENCY_KEY_RE);
    let feeRhs = feeMatch ? feeMatch[1] : null;
    if (!feeRhs && FEE_CURRENCY_KEY_ONLY_RE.test(trimmed)) {
      for (let look = i + 1; look <= Math.min(i + 2, lines.length - 1); look++) {
        const nextTrim = lines[look].trim();
        if (!nextTrim || isCommentLine(nextTrim)) continue;
        feeRhs = nextTrim.slice(0, 120);
        break;
      }
    }
    if (feeRhs) {
      const rhs = feeRhs;
      const rhsHex = rhs.match(HEX_ADDR_RE);
      let flagged = false;
      if (rhsHex) {
        for (const addr of rhsHex) {
          const meta = RAW_SIX_DECIMAL_TOKENS[addr.toLowerCase()];
          if (meta) {
            pushUnique(
              makeFinding(
                "CELO_RAW_FEE_CURRENCY",
                file,
                lineNo,
                trimmed + (feeMatch ? "" : " " + rhs),
                `Use the ${meta.symbol} FeeCurrencyDirectory adapter (${meta.adapter}) instead of raw token ${addr} for feeCurrency.`
              )
            );
            flagged = true;
          }
        }
      }
      if (!flagged && !ADAPTER_IDENT_RE.test(rhs)) {
        for (const [varName, meta] of rawTokenVars.entries()) {
          if (new RegExp(`\\b${varName}\\b`).test(rhs)) {
            pushUnique(
              makeFinding(
                "CELO_RAW_FEE_CURRENCY",
                file,
                lineNo,
                trimmed + (feeMatch ? "" : " " + rhs),
                `Variable "${varName}" holds raw ${meta.symbol} token (${meta.address}). Pass the FeeCurrencyDirectory adapter (${meta.adapter}) to feeCurrency.`
              )
            );
            flagged = true;
            break;
          }
        }
      }
      if (!flagged && !ADAPTER_IDENT_RE.test(rhs) && RAW_TOKEN_IDENT_RE.test(rhs)) {
        pushUnique(
          makeFinding(
            "CELO_RAW_FEE_CURRENCY",
            file,
            lineNo,
            trimmed + (feeMatch ? "" : " " + rhs),
            "Pass the FeeCurrencyDirectory adapter address (e.g. USDC_ADAPTER 0x2F25deB3848C207fc8E0c34035B3Ba7fC157602B) instead of a raw 6-decimal token constant."
          )
        );
      }
    }

    if (!GAS_CONTEXT_RE.test(line)) {
      PARSE_OR_FORMAT_ETHER_RE.lastIndex = 0;
      let m;
      while ((m = PARSE_OR_FORMAT_ETHER_RE.exec(line)) !== null) {
        if (SIX_DEC_TOKEN_HINT_RE.test(line) || (fileHasSixDecAddress && !EIGHTEEN_DEC_TOKEN_HINT_RE.test(line))) {
          pushUnique(
            makeFinding(
              "CELO_STABLECOIN_DECIMALS_MIX",
              file,
              lineNo,
              trimmed,
              "Use parseUnits(value, 6) / formatUnits(value, 6) for 6-decimal tokens (USDC, USDT, USAT) instead of parseEther/formatEther."
            )
          );
        }
      }

      if (SIX_DEC_TOKEN_HINT_RE.test(line) && SCALE_1E18_RE.test(line)) {
        pushUnique(
          makeFinding(
            "CELO_STABLECOIN_DECIMALS_MIX",
            file,
            lineNo,
            trimmed,
            "USDC, USDT, and USAT use 6 decimals (1e6), not 1e18. Only Celo fee-currency gas pricing uses 18 decimals."
          )
        );
      }

      PARSE_UNITS_18_RE.lastIndex = 0;
      while ((m = PARSE_UNITS_18_RE.exec(line)) !== null) {
        if (SIX_DEC_TOKEN_HINT_RE.test(line)) {
          pushUnique(
            makeFinding(
              "CELO_STABLECOIN_DECIMALS_MIX",
              file,
              lineNo,
              trimmed,
              "Change decimals from 18 to 6 for USDC/USDT/USAT token amounts."
            )
          );
        }
      }

      PARSE_UNITS_6_RE.lastIndex = 0;
      while ((m = PARSE_UNITS_6_RE.exec(line)) !== null) {
        if (EIGHTEEN_DEC_TOKEN_HINT_RE.test(line) && !SIX_DEC_TOKEN_HINT_RE.test(m[1])) {
          pushUnique(
            makeFinding(
              "CELO_STABLECOIN_DECIMALS_MIX",
              file,
              lineNo,
              trimmed,
              "Mento stablecoins (USDm/cUSD, EURm/cEUR, BRLm/cREAL) use 18 decimals, not 6."
            )
          );
        }
      }
    }

    if (hasCip64Context) {
      if (HARDCODED_21000_RE.test(line)) {
        pushUnique(
          makeFinding(
            "CELO_CIP64_GAS_HEADROOM",
            file,
            lineNo,
            trimmed,
            "Do not hardcode 21,000 gas on CIP-64 feeCurrency transactions; estimate gas with feeCurrency and add at least +50,000 headroom."
          )
        );
      }
      const estMatch = line.match(ESTIMATE_GAS_ASSIGN_RE);
      if (estMatch && !GAS_HEADROOM_RE.test(line)) {
        estimateGasVar = estMatch[1];
      }
      if (estimateGasVar && !hasGasHeadroomAnywhere) {
        const directUse = new RegExp(`\\b(?:gas|gasLimit)\\s*:\\s*${estimateGasVar}\\b`);
        const shorthandUse =
          (estimateGasVar === "gas" || estimateGasVar === "gasLimit") &&
          new RegExp(`\\{[^}]{0,140}\\b${estimateGasVar}\\b[^}]{0,140}\\}`).test(line);
        const smallPctUse =
          new RegExp(`\\b${estimateGasVar}\\b`).test(line) && SMALL_PERCENT_BUFFER_RE.test(line);
        if (directUse.test(line) || shorthandUse || smallPctUse) {
          pushUnique(
            makeFinding(
              "CELO_CIP64_GAS_HEADROOM",
              file,
              lineNo,
              trimmed,
              `Add at least +50_000n headroom to "${estimateGasVar}" for CIP-64 fee-currency debit/credit hooks.`
            )
          );
        }
      }
    }

    if (hasCip64Context && !hasGasReserveAnywhere && PAY_ALL_RE.test(line)) {
      pushUnique(
        makeFinding(
          "CELO_PAY_ALL_GAS_RESERVE",
          file,
          lineNo,
          trimmed,
          "Subtract estimated fee-currency gas cost from the available stablecoin balance before transferring or checking balance >= amount."
        )
      );
    }

    if (hasMiniPayContext && !hasPermitSafe) {
      if (!approveLine && APPROVE_CALL_RE.test(line)) {
        approveLine = lineNo;
      }
      if (!secondStepLine && SECOND_STEP_CALL_RE.test(line)) {
        secondStepLine = lineNo;
      }
    }
  }

  if (hasMiniPayContext && !hasPermitSafe && approveLine > 0 && secondStepLine > 0) {
    pushUnique(
      makeFinding(
        "MINIPAY_TWO_STEP_APPROVE",
        file,
        Math.min(approveLine, secondStepLine),
        `approve() at line ${approveLine} + contract call at line ${secondStepLine}`,
        "Replace sequential approve() + contract call with EIP-2612 permit, Permit2, or a single-transaction MiniPay flow."
      )
    );
  }

  if (
    DEPLOY_CONFIG_FILE_RE.test(file) &&
    CELO_DEPLOY_TARGET_RE.test(nonCommentCode) &&
    !hasCeloVerificationConfig(nonCommentCode)
  ) {
    pushUnique(
      makeFinding(
        "MINIPAY_MISSING_VERIFICATION",
        file,
        1,
        `Celo mainnet target in ${file} without verification config`,
        "Add Celoscan, Blockscout, or Sourcify contract verification settings to your Celo deployment config."
      )
    );
  }

  const exceptions = Array.isArray(options.exceptions) ? options.exceptions : [];
  const activeFindings = [];
  const suppressed = [];
  for (const f of findings) {
    const ex = matchException(f, exceptions);
    if (ex) {
      suppressed.push({ ...f, suppressed_by: ex });
    } else {
      activeFindings.push(f);
    }
  }

  const elapsedMs = Number((performance.now() - started).toFixed(2));
  return buildReport([file], activeFindings, suppressed, elapsedMs);
}

export function scanFiles(files, options = {}) {
  if (!Array.isArray(files)) {
    throw new GateInputError("Expected files to be an array of { path, content } objects");
  }
  if (files.length === 0) {
    throw new GateInputError("At least one file is required to scan");
  }
  if (files.length > MAX_SCAN_FILES) {
    throw new GateInputError(`Too many files (${files.length}); maximum is ${MAX_SCAN_FILES}`);
  }

  const started = performance.now();
  const scannedPaths = [];
  const allFindings = [];
  const allSuppressed = [];

  for (let i = 0; i < files.length; i++) {
    const entry = files[i];
    if (!entry || typeof entry !== "object") {
      throw new GateInputError(`files[${i}] must be an object with path and content`);
    }
    const relPath = String(entry.path || "").trim();
    if (!relPath) {
      throw new GateInputError(`files[${i}].path must be a non-empty string`);
    }
    if (relPath.includes("..") || relPath.startsWith("/") || relPath.includes("\\") || relPath.includes("\0")) {
      throw new GateInputError(`Rejected unsafe file path: "${relPath}"`);
    }
    if (typeof entry.content !== "string") {
      throw new GateInputError(`files[${i}].content must be a string`);
    }
    const single = scanSource(entry.content, relPath, options);
    scannedPaths.push(relPath);
    allFindings.push(...single.findings);
    allSuppressed.push(...single.suppressed);
  }

  const elapsedMs = Number((performance.now() - started).toFixed(2));
  return buildReport(scannedPaths, allFindings, allSuppressed, elapsedMs);
}
