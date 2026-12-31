#!/usr/bin/env node
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { VERSION } from "../src/constants.js";
import { GateInputError, loadExceptions, parseIsoDate, todayIsoUtc } from "../src/exceptions.js";
import { formatReport } from "../src/formatters.js";
import { scanDirectory } from "../src/scanner.js";
import { DEFAULT_CACHE_DIR, scanDirectoryWithCache } from "../src/scan-cache.js";

const VALID_FORMATS = new Set(["text", "md", "json"]);

function printHelp() {
  console.log(`celo-minipay-gate v${VERSION}

Usage:
  celo-minipay-gate <path> [--format text|md|json] [--exceptions <file>] [--now YYYY-MM-DD]
                         [--cache [--cache-dir <dir>]] [--final]
  celo-minipay-gate --version
  celo-minipay-gate --help

Exit codes:
  0  PASS or REVIEW (0 blocker findings)
  1  Invalid CLI arguments, unreadable file, symlink escape, or expired/malformed exception
  2  BLOCK (1 or more blocker findings)
`);
}

export function parseArgs(argv) {
  const seenFlags = new Set();
  const positional = [];
  let format = "text";
  let exceptionsPath = null;
  let now = null;
  let showHelp = false;
  let showVersion = false;
  let endOfOptions = false;
  let cache = false;
  let finalMode = false;
  let cacheDir = null;

  const markFlag = (flag) => {
    if (seenFlags.has(flag)) {
      throw new GateInputError(`Duplicate flag: ${flag}`);
    }
    seenFlags.add(flag);
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (endOfOptions) {
      positional.push(arg);
      continue;
    }
    if (arg === "--") {
      endOfOptions = true;
      continue;
    }
    if (arg === "--help" || arg === "-h") {
      markFlag("--help");
      showHelp = true;
    } else if (arg === "--version" || arg === "-v") {
      markFlag("--version");
      showVersion = true;
    } else if (arg === "--format") {
      markFlag("--format");
      if (i + 1 >= argv.length || argv[i + 1].startsWith("-")) {
        throw new GateInputError("--format requires a value (text, md, or json)");
      }
      format = argv[++i];
      if (!VALID_FORMATS.has(format)) {
        throw new GateInputError(`Invalid --format "${format}". Expected text, md, or json.`);
      }
    } else if (arg === "--exceptions") {
      markFlag("--exceptions");
      if (i + 1 >= argv.length || argv[i + 1].startsWith("-")) {
        throw new GateInputError("--exceptions requires a file path");
      }
      exceptionsPath = argv[++i];
    } else if (arg === "--now") {
      markFlag("--now");
      if (i + 1 >= argv.length || argv[i + 1].startsWith("-")) {
        throw new GateInputError("--now requires a YYYY-MM-DD date");
      }
      now = parseIsoDate(argv[++i], "--now");
    } else if (arg === "--cache") {
      markFlag("--cache");
      cache = true;
    } else if (arg === "--final") {
      markFlag("--final");
      finalMode = true;
    } else if (arg === "--cache-dir") {
      markFlag("--cache-dir");
      if (i + 1 >= argv.length || argv[i + 1].startsWith("-")) {
        throw new GateInputError("--cache-dir requires a directory path");
      }
      cacheDir = argv[++i];
    } else if (arg.startsWith("-")) {
      throw new GateInputError(`Unknown flag: ${arg}`);
    } else {
      positional.push(arg);
    }
  }

  if (showHelp || showVersion) {
    return { showHelp, showVersion };
  }

  if (positional.length === 0) {
    throw new GateInputError("Missing required <path> argument. Run with --help for usage.");
  }
  if (positional.length > 1) {
    throw new GateInputError(`Expected a single <path> argument, received ${positional.length}`);
  }

  return {
    showHelp: false,
    showVersion: false,
    targetPath: positional[0],
    format,
    exceptionsPath,
    now: now || todayIsoUtc(),
    cache,
    final: finalMode,
    cacheDir: cacheDir || DEFAULT_CACHE_DIR,
  };
}

export function runCli(argv) {
  try {
    const opts = parseArgs(argv);
    if (opts.showHelp) {
      printHelp();
      return 0;
    }
    if (opts.showVersion) {
      console.log(VERSION);
      return 0;
    }

    const exceptions = opts.exceptionsPath
      ? loadExceptions(opts.exceptionsPath, opts.now)
      : [];
    if (opts.cacheDir !== DEFAULT_CACHE_DIR && !opts.cache) {
      throw new GateInputError("--cache-dir requires --cache");
    }
    let report;
    if (opts.cache || opts.final) {
      const outcome = scanDirectoryWithCache(opts.targetPath, {
        exceptions,
        cache: opts.cache,
        final: opts.final,
        cacheDir: opts.cacheDir,
      });
      report = outcome.report;
      const c = outcome.cache;
      console.error(
        "cache: " + c.status + (c.reason ? " (" + c.reason + ")" : "") + (c.hash ? " sha256=" + c.hash : "")
      );
    } else {
      report = scanDirectory(opts.targetPath, { exceptions });
    }
    console.log(formatReport(report, opts.format));
    return report.summary.blockers > 0 ? 2 : 0;
  } catch (err) {
    if (err instanceof GateInputError) {
      console.error(`ERROR: ${err.message}`);
      return 1;
    }
    console.error(`INTERNAL ERROR: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }
}

function isInvokedDirectly() {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(fileURLToPath(import.meta.url)) === fs.realpathSync(process.argv[1]);
  } catch {
    return false;
  }
}

if (isInvokedDirectly()) {
  process.exit(runCli(process.argv.slice(2)));
}
