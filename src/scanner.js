import fs from "node:fs";
import path from "node:path";
import { MAX_FILE_BYTES, MAX_SCAN_FILES } from "./constants.js";
import { GateInputError } from "./exceptions-core.js";
import { buildReport, scanFiles, scanSource } from "./core-scanner.js";

export { scanFiles, scanSource };

const SCANNABLE_EXTS = new Set([
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".mts",
  ".cts",
  ".jsx",
  ".tsx",
  ".sol",
  ".json",
  ".toml",
  ".sh",
]);

const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  ".next",
  "out",
  "coverage",
  "target",
  ".turbo",
  ".cache",
  "_work",
  "proof",
]);

function safeFsCall(fn, context) {
  try {
    return fn();
  } catch (err) {
    throw new GateInputError(`${context}: ${err instanceof Error ? err.message : String(err)}`);
  }
}

// Returns the exact { path, content } inputs that scanDirectory would scan, after the
// same path, symlink, size, and count checks. Used to hash a directory for result reuse.
export function collectScanInputs(targetPath) {
  if (typeof targetPath !== "string" || !targetPath.trim()) {
    throw new GateInputError("Target path must be a non-empty string");
  }
  if (targetPath.includes("\0")) {
    throw new GateInputError("Target path contains null byte");
  }

  const resolvedRoot = safeFsCall(
    () => fs.realpathSync(targetPath),
    `Target path "${targetPath}" does not exist or is unreadable`
  );

  const stat = safeFsCall(() => fs.statSync(resolvedRoot), `Cannot stat "${targetPath}"`);
  const files = [];

  if (stat.isFile()) {
    if (stat.size > MAX_FILE_BYTES) {
      throw new GateInputError(`File "${targetPath}" exceeds ${MAX_FILE_BYTES} byte limit (${stat.size} bytes)`);
    }
    const content = safeFsCall(() => fs.readFileSync(resolvedRoot, "utf8"), `Cannot read file "${targetPath}"`);
    files.push({ path: path.basename(resolvedRoot), content });
    return files;
  }

  if (!stat.isDirectory()) {
    throw new GateInputError(`Target path "${targetPath}" must be a file or directory`);
  }

  const queue = [resolvedRoot];
  while (queue.length > 0) {
    const current = queue.pop();
    const entries = safeFsCall(
      () => fs.readdirSync(current, { withFileTypes: true }),
      `Cannot read directory "${current}"`
    );
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      const fullPath = path.join(current, entry.name);
      if (entry.isSymbolicLink()) {
        let linkTarget;
        try {
          linkTarget = fs.realpathSync(fullPath);
        } catch {
          throw new GateInputError(`Broken or unreadable symlink inside target: "${fullPath}"`);
        }
        if (linkTarget !== resolvedRoot && !linkTarget.startsWith(resolvedRoot + path.sep)) {
          throw new GateInputError(`Symlink escape rejected: "${fullPath}" -> "${linkTarget}"`);
        }
        continue;
      }

      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) {
          queue.push(fullPath);
        }
        continue;
      }

      if (!entry.isFile()) continue;
      const ext = path.extname(entry.name).toLowerCase();
      if (!SCANNABLE_EXTS.has(ext)) continue;

      if (files.length >= MAX_SCAN_FILES) {
        throw new GateInputError(`Directory exceeds maximum scan file count (${MAX_SCAN_FILES})`);
      }

      const fstat = safeFsCall(() => fs.statSync(fullPath), `Cannot stat file "${fullPath}"`);
      if (fstat.size > MAX_FILE_BYTES) {
        throw new GateInputError(`File "${fullPath}" exceeds ${MAX_FILE_BYTES} byte limit (${fstat.size} bytes)`);
      }

      const rel = path.relative(resolvedRoot, fullPath).split(path.sep).join("/");
      const content = safeFsCall(() => fs.readFileSync(fullPath, "utf8"), `Cannot read file "${fullPath}"`);
      files.push({ path: rel, content });
    }
  }

  return files;
}

export function scanDirectory(targetPath, options = {}) {
  const started = performance.now();
  const inputs = collectScanInputs(targetPath);
  if (inputs.length === 1 && !safeFsCall(() => fs.statSync(fs.realpathSync(targetPath)).isDirectory(), `Cannot stat "${targetPath}"`)) {
    return scanSource(inputs[0].content, inputs[0].path, options);
  }
  const allFindings = [];
  const allSuppressed = [];
  const scannedPaths = [];
  for (const f of inputs) {
    const single = scanSource(f.content, f.path, options);
    scannedPaths.push(f.path);
    allFindings.push(...single.findings);
    allSuppressed.push(...single.suppressed);
  }
  const elapsedMs = Number((performance.now() - started).toFixed(2));
  return buildReport(scannedPaths, allFindings, allSuppressed, elapsedMs);
}
