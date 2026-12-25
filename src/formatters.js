export function formatReport(report, format = "text") {
  if (format === "json") {
    return JSON.stringify(report, null, 2);
  }

  if (format === "md") {
    const lines = [
      `# celo-minipay-gate (${report.verdict})`,
      "",
      `- **Files scanned:** ${report.summary.files_scanned}`,
      `- **Blockers:** ${report.summary.blockers}`,
      `- **Reviews:** ${report.summary.reviews}`,
      `- **Suppressed:** ${report.summary.suppressed}`,
      `- **Elapsed:** ${report.elapsed_ms} ms`,
      "",
    ];
    if (report.findings.length === 0) {
      lines.push("No active Celo/MiniPay upgrade or fee-currency issues found.");
    } else {
      lines.push("| Severity | Rule | File:Line | Fix |");
      lines.push("| --- | --- | --- | --- |");
      for (const f of report.findings) {
        const safeFix = f.fix.replace(/\|/g, "\\|");
        lines.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | \`${f.file}:${f.line}\` | ${safeFix} |`);
      }
    }
    return lines.join("\n");
  }

  // Default: text
  const out = [
    `celo-minipay-gate v${report.version} — ${report.verdict} (${report.summary.files_scanned} files, ${report.summary.blockers} blockers, ${report.summary.reviews} reviews, ${report.summary.suppressed} suppressed, ${report.elapsed_ms} ms)`,
  ];
  for (const f of report.findings) {
    out.push(`[${f.severity.toUpperCase()}] ${f.rule} at ${f.file}:${f.line}`);
    out.push(`  Evidence: ${f.evidence}`);
    out.push(`  Fix:      ${f.fix}`);
  }
  return out.join("\n");
}
