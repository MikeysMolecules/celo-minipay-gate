import fs from "node:fs";
import { GateInputError, matchException, parseIsoDate, todayIsoUtc } from "./exceptions-core.js";

export { GateInputError, matchException, parseIsoDate, todayIsoUtc };

export function loadExceptions(filePath, nowIso = todayIsoUtc()) {
  const checkedNow = parseIsoDate(nowIso, "--now");
  let raw;
  try {
    raw = fs.readFileSync(filePath, "utf8");
  } catch (err) {
    throw new GateInputError(`Unable to read exceptions file "${filePath}": ${err.message}`);
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new GateInputError(`Malformed JSON in exceptions file "${filePath}": ${err.message}`);
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new GateInputError(`Exceptions file "${filePath}" must be a JSON object with an "exceptions" array`);
  }

  const list = parsed.exceptions;
  if (!Array.isArray(list)) {
    throw new GateInputError(`Exceptions file "${filePath}" must contain an "exceptions" array`);
  }

  const active = [];
  for (let i = 0; i < list.length; i++) {
    const item = list[i];
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new GateInputError(`Exception entry #${i + 1} must be an object`);
    }
    const { rule, path: fileMatch, approved_by: approvedBy, until, reason } = item;
    if (typeof rule !== "string" || !rule.trim()) {
      throw new GateInputError(`Exception entry #${i + 1} is missing non-empty "rule"`);
    }
    if (fileMatch !== undefined && (typeof fileMatch !== "string" || !fileMatch.trim())) {
      throw new GateInputError(`Exception entry #${i + 1} has invalid "path"`);
    }
    if (typeof approvedBy !== "string" || !approvedBy.trim()) {
      throw new GateInputError(`Exception entry #${i + 1} is missing required "approved_by"`);
    }
    const untilIso = parseIsoDate(until, `exceptions[${i}].until`);
    if (untilIso < checkedNow) {
      throw new GateInputError(
        `Expired exception for rule "${rule}" (until=${untilIso}, approved_by=${approvedBy}, now=${checkedNow})`
      );
    }
    active.push({
      rule: rule.trim(),
      path: fileMatch ? fileMatch.trim() : "*",
      approved_by: approvedBy.trim(),
      until: untilIso,
      reason: typeof reason === "string" ? reason.trim() : "",
    });
  }

  return active;
}
