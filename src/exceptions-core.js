export class GateInputError extends Error {
  constructor(message) {
    super(message);
    this.name = "GateInputError";
  }
}

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

export function parseIsoDate(value, label = "date") {
  if (typeof value !== "string" || !ISO_DATE_RE.test(value)) {
    throw new GateInputError(`Invalid ${label}: expected YYYY-MM-DD, got ${JSON.stringify(value)}`);
  }
  const [y, m, d] = value.split("-").map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  if (
    dt.getUTCFullYear() !== y ||
    dt.getUTCMonth() !== m - 1 ||
    dt.getUTCDate() !== d
  ) {
    throw new GateInputError(`Invalid calendar ${label}: ${value}`);
  }
  return value;
}

export function todayIsoUtc() {
  return new Date().toISOString().slice(0, 10);
}

export function matchException(finding, exceptions) {
  for (const ex of exceptions) {
    if (ex.rule !== finding.rule && ex.rule !== "*") continue;
    if (ex.path === "*" || ex.path === finding.file || finding.file.endsWith("/" + ex.path)) {
      return ex;
    }
  }
  return null;
}
