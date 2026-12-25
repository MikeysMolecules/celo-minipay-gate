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
const IDENT_TOKEN_RE = /[A-Za-z_$][\w$]*/g;
const FEE_CURRENCY_KEY_RE = /(?:["']?(?:feeCurrency|gasCurrency)["']?\s*(?::|=(?!=))\s*|--gasCurrency\s+)([^,;\n\r})\]]{1,120})/i;
const FEE_CURRENCY_KEY_ONLY_RE = /(?:["']?(?:feeCurrency|gasCurrency)["']?|--gasCurrency)\s*(?::|=(?!=))?\s*$/i;
const RAW_TOKEN_IDENT_RE = /\b(?:USDC|USDT|USAT)(?:_?(?:TOKEN|ADDRESS|CONTRACT))?\b/i;
const ADAPTER_IDENT_RE = /adapter|fee_?currenc(?:y|ies)|feecurrenc(?:y|ies)|directory/i;
const SIX_DEC_TOKEN_HINT_RE = /(?:^|[^a-zA-Z])(?:usdc|USDC|usdt|USDT|usat|USAT)(?:[^a-z]|$)|(?:^|[a-z])(?:Usdc|Usdt|Usat)(?:[^a-z]|$)/;
const EIGHTEEN_DEC_TOKEN_HINT_RE = /(?:^|[^a-zA-Z])(?:cusd|cUSD|CUSD|usdm|USDm|USDM|ceur|cEUR|CEUR|eurm|EURm|EURM|creal|cREAL|CREAL|brlm|BRLm|BRLM)(?:[^a-z]|$)|(?:^|[a-z])(?:Cusd|Usdm|Ceur|Eurm|Creal|Brlm)(?:[^a-z]|$)/;
const NATIVE_CELO_HINT_RE = /\b(?:celo|nativeValue|nativeAmount|msg\.value)\b/i;
const GAS_PRICE_CONTEXT_RE = /gasPrice|gas_price|eth_gasPrice|debitGasFees|maxFeePerGas|maxPriorityFeePerGas/i;

const PARSE_OR_FORMAT_ETHER_RE = /\b(?:parseEther|formatEther)\s*\(([^)]{1,140})\)/g;
const SCALE_1E18_RE = /(?:1e18|10\s*\*\*\s*18n?|1000000000000000000n?|1_000_000_000_000_000_000n?)/i;
const SCALE_1E6_RE = /(?:1e6|10\s*\*\*\s*6n?|1000000n?|1_000_000n?)/i;
const PARSE_UNITS_18_RE = /\b(?:parseUnits|formatUnits)\s*\(([^,]{1,120}),\s*18\s*,?\s*\)/g;
const PARSE_UNITS_6_RE = /\b(?:parseUnits|formatUnits)\s*\(([^,]{1,120}),\s*6\s*,?\s*\)/g;

const CIP64_CONTEXT_RE = /feeCurrency|gasCurrency|0x7b|cip64|cip-64/i;
const ESTIMATE_GAS_ASSIGN_RE = /(?:const|let|var)\s+([A-Za-z_$][\w$]{0,40})(?:\s*:\s*[^=]{1,40})?\s*=\s*await\s+[^;\n]{0,120}estimate(?:Contract)?Gas\s*\(/;
const INLINE_ESTIMATE_GAS_RE = /\b(?:gas|gasLimit)\s*:\s*await\s+[^,}\n]{0,120}estimate(?:Contract)?Gas\s*\(/;
const SMALL_PERCENT_BUFFER_RE = /\*\s*(?:10[1-9]|110)n?\s*\)?\s*\/\s*100n?/;
const HARDCODED_21000_RE = /\b(?:gas|gasLimit)\s*:\s*(?:21_?000n?|["']21000["']|0x5208)\b/i;

const PAY_ALL_RE = /(?:balance\s*>=\s*(?:amount|value|transferAmount)|(?:amount|value|due|transferAmount)\s*>\s*(?:balance|funds|userBalance|tokenBalance)\b|(?:amount|value)\s*[:=]\s*(?:balance|userBalance|tokenBalance|maxBalance)\b|transfer\s*\([^,)]{1,80},\s*(?:balance|userBalance|tokenBalance)\s*\))/i;
const VIEM_TRANSFER_ARGS_RE = /args\s*:\s*\[[^,\]]{1,80},\s*(?:balance|userBalance|tokenBalance|usdcBalance|usdmBalance|maxBalance)\s*\]/i;
const GAS_RESERVE_RE = /gasFee|gasReserve|estimatedGas|estimatedFee|feeBuffer|feeReserve|gasBuffer|debitGasFees|minus|sub\(|-\s*(?:gas|fee|maxFee)/i;
// Strictly linear-time: bounded identifier capture, zero nested quantifiers (fixes ReDoS)
const ZERO_DECL_RE = /(?:const|let|var)\s+([A-Za-z_$][\w$]{0,64})\s*=\s*0n?\b/gi;
const RESERVE_KEYWORD_RE = /reserve|buffer|fee|gas/i;

const MINIPAY_CONTEXT_RE = /isMiniPay|minipay|mini-pay|feeCurrency/i;
const APPROVE_CALL_RE = /(?:functionName\s*:\s*["']approve["']|\.approve\s*\()/;
const READ_ONLY_CALL_RE = /\breadContract\b|\bcallStatic\b|functionName\s*:\s*["'](?:allowance|balanceOf|decimals|symbol|name|totalSupply|nonces|getFeeCurrencies)["']/;
const SECOND_STEP_CALL_RE = /(?:functionName\s*:\s*["'](?!approve["']|permit["']|transfer["']|allowance["']|balanceOf["']|decimals["']|symbol["']|name["']|totalSupply["']|nonces["']|getFeeCurrencies["'])[A-Za-z_][\w]*["']|\.(?:transferFrom|swap|deposit|stake|buy|purchase|mint|pay|redeem)[A-Za-z0-9_]*\s*\(|\b(?:swap|deposit|stake|transferFrom)[A-Za-z0-9_]*\s*\()/;
// Exclude bare read-only multicall; only count real single-tx permit / wallet_sendCalls / batch write flows
const PERMIT_SAFE_RE = /\b(?:permit|permit2|EIP-2612|signTypedData|sendCalls|wallet_sendCalls|executeBatch|batchCall)\b/i;

const DEPLOY_CONFIG_FILE_RE = /(?:^|\/)(?:hardhat\.config\.[cm]?[jt]s|foundry\.toml|deploy[^/]*\.[cm]?[jt]s)$/i;
const CELO_DEPLOY_TARGET_RE = /\b42_?220\b|0xa4ec|forno\.celo\.org|celo-mainnet|celoMainnet/i;
const DISABLED_SOURCIFY_RE = /sourcify\s*:\s*\{\s*enabled\s*:\s*false\s*,?\s*\}/gi;

function stripInlineComment(line) {
  let quote = null;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (quote) {
      if (ch === "\\") {
        escaped = true;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      quote = ch;
    } else if (ch === "/" && line[i + 1] === "/") {
      return line.slice(0, i);
    }
  }
  return line;
}

function stripZeroReserveDecls(code) {
  return code.replace(ZERO_DECL_RE, (full, ident) => (RESERVE_KEYWORD_RE.test(ident) ? "" : full));
}

function hasSufficientGasHeadroom(code) {
  if (/GAS_BUFFER|CIP64_GAS|headroom/i.test(code)) return true;
  // Numeric additive headroom: + 50_000n, + 80_000n, + BigInt(60000), etc. (>= 50,000)
  const addRe = /\+\s*(?:BigInt\s*\(\s*)?(\d[\d_]{3,8})n?\s*\)?/g;
  let m;
  while ((m = addRe.exec(code)) !== null) {
    const val = Number(m[1].replace(/_/g, ""));
    if (Number.isFinite(val) && val >= 50000) return true;
  }
  // Multiplicative headroom: * 1.2+, * 120n / 100n (>= 20%)
  const mulFloatRe = /\*\s*(1\.[2-9]\d*|[2-9](?:\.\d+)?)\b/g;
  if (mulFloatRe.test(code)) return true;
  const mulPctRe = /\*\s*(1[2-9]\d|[2-9]\d\d)n?\s*\)?\s*\/\s*100n?/g;
  if (mulPctRe.test(code)) return true;
  return false;
}

function extractBalancedSection(text, startIdx) {
  // For TOML [etherscan], slice until next [section]
  if (text[startIdx] === "[") {
    const nextSec = text.slice(startIdx + 1).search(/\n\s*\[/);
    return nextSec === -1 ? text.slice(startIdx, startIdx + 800) : text.slice(startIdx, startIdx + 1 + nextSec);
  }
  const openBrace = text.indexOf("{", startIdx);
  if (openBrace === -1 || openBrace - startIdx > 40) {
    return text.slice(startIdx, startIdx + 200);
  }
  let depth = 0;
  const maxEnd = Math.min(text.length, openBrace + 4000);
  for (let i = openBrace; i < maxEnd; i++) {
    const ch = text[i];
    if (ch === "{") depth++;
    else if (ch === "}") {
      depth--;
      if (depth === 0) return text.slice(startIdx, i + 1);
    }
  }
  return text.slice(startIdx, maxEnd);
}

function hasCeloVerificationConfig(nonCommentCode) {
  const cleaned = nonCommentCode.replace(DISABLED_SOURCIFY_RE, "");
  if (/(?:celoscan|blockscout|sourcify|CELOSCAN_API_KEY)/i.test(cleaned)) {
    return true;
  }
  // Check etherscan section/block bounded by balanced braces or TOML section
  const ethIdx = cleaned.search(/(?:\[etherscan\]|\betherscan\s*:)/i);
  if (ethIdx !== -1) {
    const block = extractBalancedSection(cleaned, ethIdx);
    if (/\bcelo\b|\b42_?220\b|celoscan|api\.etherscan\.io\/v2\/api\?chainid=42220/i.test(block)) {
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
  const isSolidity = /\.sol$/i.test(file);
  const nonCommentLines = lines.map((l) => {
    const bounded = l.length > MAX_LINE_CHARS ? l.slice(0, MAX_LINE_CHARS) : l;
    const t = bounded.trim();
    if (!t || isCommentLine(t)) return "";
    return stripInlineComment(bounded);
  });
  const nonCommentCode = nonCommentLines.filter(Boolean).join("\n");
  const hasCip64Context = CIP64_CONTEXT_RE.test(nonCommentCode);
  const hasMiniPayContext = MINIPAY_CONTEXT_RE.test(source);
  const hasPermitSafe = PERMIT_SAFE_RE.test(nonCommentCode);
  const fileHexAddrs = nonCommentCode.match(HEX_ADDR_RE) || [];
  const fileHasSixDecAddress = fileHexAddrs.some((a) => Boolean(RAW_SIX_DECIMAL_TOKENS[a.toLowerCase()]));

  let estimateGasVar = null;
  const hasGasHeadroomAnywhere = hasSufficientGasHeadroom(nonCommentCode);
  const nonZeroReserveCode = stripZeroReserveDecls(nonCommentCode);
  const hasGasReserveAnywhere = GAS_RESERVE_RE.test(nonZeroReserveCode);
  let approveLine = 0;
  let secondStepLine = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = nonCommentLines[i];
    const trimmed = line.trim();
    const lineNo = i + 1;

    if (!trimmed) continue;

    const hexMatches = line.match(HEX_ADDR_RE);
    if (hexMatches && hexMatches.length === 1 && !line.includes("{")) {
      const addr = hexMatches[0];
      const meta = RAW_SIX_DECIMAL_TOKENS[addr.toLowerCase()];
      if (meta) {
        const decl = line.match(/(?:const|let|var)\s+([A-Za-z_$][\w$]{0,40})(?:\s*:\s*[^=]{1,60})?\s*=/);
        if (decl && !ADAPTER_IDENT_RE.test(decl[1])) {
          rawTokenVars.set(decl[1], { ...meta, address: addr });
        }
      }
    }

    const feeMatch = line.match(FEE_CURRENCY_KEY_RE);
    let feeRhs = feeMatch ? feeMatch[1] : null;
    if (!feeRhs && trimmed.length <= 200 && FEE_CURRENCY_KEY_ONLY_RE.test(trimmed)) {
      for (let look = i + 1; look <= Math.min(i + 2, lines.length - 1); look++) {
        const nextTrim = nonCommentLines[look].trim();
        if (!nextTrim) continue;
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
      if (!flagged && !ADAPTER_IDENT_RE.test(rhs) && rawTokenVars.size > 0) {
        // O(1) Map lookup per identifier token in rhs (eliminates O(V*F) RegExp compilation)
        const rhsIdents = rhs.match(IDENT_TOKEN_RE) || [];
        for (const ident of rhsIdents) {
          const meta = rawTokenVars.get(ident);
          if (meta) {
            pushUnique(
              makeFinding(
                "CELO_RAW_FEE_CURRENCY",
                file,
                lineNo,
                trimmed + (feeMatch ? "" : " " + rhs),
                `Variable "${ident}" holds raw ${meta.symbol} token (${meta.address}). Pass the FeeCurrencyDirectory adapter (${meta.adapter}) to feeCurrency.`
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

    if (!GAS_PRICE_CONTEXT_RE.test(line)) {
      PARSE_OR_FORMAT_ETHER_RE.lastIndex = 0;
      let m;
      while ((m = PARSE_OR_FORMAT_ETHER_RE.exec(line)) !== null) {
        const hasSixHint = SIX_DEC_TOKEN_HINT_RE.test(line);
        const prevCtx = nonCommentLines.slice(Math.max(0, i - 2), i + 1).join(" ");
        const isNativeTxValue = /\bvalue\s*:\s*parseEther\s*\(/.test(line) && /sendTransaction/.test(prevCtx);
        const hasEighteenHint =
          EIGHTEEN_DEC_TOKEN_HINT_RE.test(line) ||
          NATIVE_CELO_HINT_RE.test(prevCtx) ||
          isNativeTxValue;
        if (hasSixHint || (fileHasSixDecAddress && !hasEighteenHint)) {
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

      if (SIX_DEC_TOKEN_HINT_RE.test(line) && SCALE_1E18_RE.test(line) && !SCALE_1E6_RE.test(line)) {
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

      // Support multiline parseUnits(amount, 18) across up to 3 lines
      let unitsWindow = line;
      if (/\b(?:parseUnits|formatUnits)\s*\(/.test(line) && !/\b(?:parseUnits|formatUnits)\s*\([^)]*\)/.test(line)) {
        const parts = [line];
        for (let look = i + 1; look <= Math.min(i + 3, lines.length - 1); look++) {
          const nt = nonCommentLines[look].trim();
          if (nt) parts.push(nt);
          if (nt.includes(")")) break;
        }
        unitsWindow = parts.join(" ").slice(0, 260);
      }

      PARSE_UNITS_18_RE.lastIndex = 0;
      while ((m = PARSE_UNITS_18_RE.exec(unitsWindow)) !== null) {
        const localStart = Math.max(0, m.index - 40);
        const localCtx = unitsWindow.slice(localStart, m.index + m[0].length);
        const sixMatch = SIX_DEC_TOKEN_HINT_RE.test(m[1]) || (SIX_DEC_TOKEN_HINT_RE.test(localCtx) && !EIGHTEEN_DEC_TOKEN_HINT_RE.test(localCtx));
        if (sixMatch) {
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
      while ((m = PARSE_UNITS_6_RE.exec(unitsWindow)) !== null) {
        const localStart = Math.max(0, m.index - 40);
        const localCtx = unitsWindow.slice(localStart, m.index + m[0].length);
        const eighteenMatch =
          EIGHTEEN_DEC_TOKEN_HINT_RE.test(m[1]) ||
          (EIGHTEEN_DEC_TOKEN_HINT_RE.test(localCtx) && !SIX_DEC_TOKEN_HINT_RE.test(localCtx));
        if (eighteenMatch && !SIX_DEC_TOKEN_HINT_RE.test(m[1])) {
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
      if (INLINE_ESTIMATE_GAS_RE.test(line) && !hasSufficientGasHeadroom(line)) {
        pushUnique(
          makeFinding(
            "CELO_CIP64_GAS_HEADROOM",
            file,
            lineNo,
            trimmed,
            "Add at least +50_000n headroom to inline estimateGas() results for CIP-64 fee-currency debit/credit hooks."
          )
        );
      }
      const estMatch = line.match(ESTIMATE_GAS_ASSIGN_RE);
      if (estMatch && !hasSufficientGasHeadroom(line)) {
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

    if (hasCip64Context && !hasGasReserveAnywhere) {
      let payAllHit = PAY_ALL_RE.test(line);
      if (!payAllHit && VIEM_TRANSFER_ARGS_RE.test(line)) {
        const prevCtx = nonCommentLines.slice(Math.max(0, i - 3), i + 1).join(" ");
        if (/functionName\s*:\s*["']transfer["']/.test(prevCtx)) {
          payAllHit = true;
        }
      }
      if (payAllHit) {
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
    }

    if (!isSolidity && hasMiniPayContext && !hasPermitSafe) {
      if (!approveLine && APPROVE_CALL_RE.test(line)) {
        approveLine = lineNo;
      }
      if (!secondStepLine && !READ_ONLY_CALL_RE.test(line) && SECOND_STEP_CALL_RE.test(line)) {
        secondStepLine = lineNo;
      }
    }
  }

  if (!isSolidity && hasMiniPayContext && !hasPermitSafe && approveLine > 0 && secondStepLine > 0) {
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
