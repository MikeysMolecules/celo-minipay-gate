// Client helper for the paid x402 API: reuse a signed receipt for unchanged source.
// Fail-closed: any network error, non-200 response, hash mismatch, or final mode
// returns { reuse: false }, which means the caller must run a fresh paid POST /scan.

import { computeScanHash, isScanHash, rulesetId } from "./scan-hash.js";

export async function checkReceiptReuse({ baseUrl, files, exceptions = [], receipt, final = false, fetchImpl = globalThis.fetch }) {
  if (final === true) return { reuse: false, reason: "final_mode_requires_fresh_scan" };
  if (typeof receipt !== "string" || !receipt) return { reuse: false, reason: "missing_receipt" };
  const hash = await computeScanHash(files, { exceptions });
  let res;
  try {
    res = await fetchImpl(String(baseUrl).replace(/\/+$/, "") + "/result", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hash, receipt }),
    });
  } catch {
    return { reuse: false, reason: "network_error", hash };
  }
  if (!res || res.status !== 200) {
    let reason = "http_" + (res ? res.status : 0);
    try {
      const j = await res.json();
      if (j && typeof j.reason === "string") reason = j.reason;
    } catch {
      // keep status reason
    }
    return { reuse: false, reason, hash };
  }
  let data;
  try {
    data = await res.json();
  } catch {
    return { reuse: false, reason: "malformed_response", hash };
  }
  if (
    !data ||
    data.reuse !== true ||
    !isScanHash(data.hash) ||
    data.hash !== hash ||
    data.ruleset !== rulesetId() ||
    !data.report ||
    !["PASS", "REVIEW", "BLOCK"].includes(data.report.verdict)
  ) {
    return { reuse: false, reason: "unverifiable_response", hash };
  }
  return { reuse: true, hash, report: data.report, expires_at: data.expires_at };
}
