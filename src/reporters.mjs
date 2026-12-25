/**
 * Terminal (ANSI), JSON, and SARIF 2.1.0 reporters for dockerfile-xray.
 */

import { getAllRules } from "./scanner.mjs";

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  brightRed: "\x1b[91m",
  yellow: "\x1b[33m",
  blue: "\x1b[34m",
  cyan: "\x1b[36m",
  green: "\x1b[32m",
  magenta: "\x1b[35m"
};

function paint(text, code, useColor) {
  return useColor ? `${code}${text}${ANSI.reset}` : text;
}

function severityColor(sev) {
  if (sev === "critical") return ANSI.brightRed;
  if (sev === "high") return ANSI.red;
  if (sev === "medium") return ANSI.yellow;
  if (sev === "low") return ANSI.cyan;
  return ANSI.dim;
}

export function formatTerminal(result, options = {}) {
  const useColor = options.color !== false;
  const lines = [];
  const { summary } = result;
  const scoreColor = summary.score >= 85 ? ANSI.green : summary.score >= 60 ? ANSI.yellow : ANSI.brightRed;

  lines.push("");
  lines.push(paint("dockerfile-xray", ANSI.bold + ANSI.cyan, useColor) + paint(" — container security & layer auditor", ANSI.dim, useColor));
  lines.push(paint("─".repeat(72), ANSI.dim, useColor));
  lines.push(
    `Target: ${paint(result.target, ANSI.bold, useColor)}  |  Files: ${result.filesScanned}  |  ` +
    `Score: ${paint(`${summary.score}/100 (${summary.grade})`, ANSI.bold + scoreColor, useColor)}  |  ` +
    `Est. Bloat Savings: ${paint(`~${summary.estimatedSavingsMb} MB`, ANSI.bold + ANSI.magenta, useColor)}`
  );
  lines.push(
    `Findings: ${paint(`${summary.counts.critical} critical`, ANSI.brightRed, useColor)}, ` +
    `${paint(`${summary.counts.high} high`, ANSI.red, useColor)}, ` +
    `${paint(`${summary.counts.medium} medium`, ANSI.yellow, useColor)}, ` +
    `${paint(`${summary.counts.low} low`, ANSI.cyan, useColor)}`
  );
  lines.push("");

  for (const fileRes of result.files) {
    const badge = fileRes.kind === "dockerfile"
      ? `${fileRes.stages} stage${fileRes.stages === 1 ? "" : "s"}, ~${fileRes.layers.finalImageEstimatedMb} MB est.`
      : `${fileRes.services.length} service${fileRes.services.length === 1 ? "" : "s"}`;
    lines.push(paint(`▶ ${fileRes.file}`, ANSI.bold, useColor) + paint(`  (${badge} | score ${fileRes.score.score}/100)`, ANSI.dim, useColor));

    if (fileRes.layers && fileRes.layers.hasCacheBust) {
      const bustStages = fileRes.layers.stages.filter((s) => s.cacheBustLine !== null);
      for (const st of bustStages) {
        lines.push("  " + paint(`⚡ CACHE BUST in ${st.name} at line ${st.cacheBustLine}: source copied before dependency install`, ANSI.yellow, useColor));
      }
    }

    if (fileRes.findings.length === 0) {
      lines.push("  " + paint("✓ No issues found.", ANSI.green, useColor));
    } else {
      for (const f of fileRes.findings) {
        const sevLabel = paint(f.severity.toUpperCase().padEnd(8), ANSI.bold + severityColor(f.severity), useColor);
        const idLabel = paint(f.ruleId.padEnd(6), ANSI.bold, useColor);
        const cisLabel = paint(`[${f.cis}]`, ANSI.dim, useColor);
        const loc = paint(`L${f.line}`.padEnd(5), ANSI.dim, useColor);
        lines.push(`  ${loc} ${sevLabel} ${idLabel} ${cisLabel} ${f.message}`);
        lines.push(`        ${paint("Fix: " + f.remediation, ANSI.dim, useColor)}`);
      }
    }

    if (options.fixPreview && fileRes.fix && fileRes.fix.changed) {
      lines.push("");
      lines.push(paint(`  Hardened Diff Preview (${fileRes.fix.changes.length} safe fixes):`, ANSI.bold + ANSI.green, useColor));
      for (const dLine of fileRes.fix.diff.trimEnd().split("\n")) {
        const c = dLine.startsWith("+") && !dLine.startsWith("+++")
          ? ANSI.green
          : dLine.startsWith("-") && !dLine.startsWith("---")
            ? ANSI.red
            : dLine.startsWith("@@")
              ? ANSI.cyan
              : ANSI.dim;
        lines.push("  " + paint(dLine, c, useColor));
      }
    }
    lines.push("");
  }

  return lines.join("\n");
}

export function formatJson(result) {
  return JSON.stringify(result, null, 2) + "\n";
}

function sarifLevel(severity) {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

function sarifSecuritySeverity(severity) {
  if (severity === "critical") return "9.5";
  if (severity === "high") return "7.5";
  if (severity === "medium") return "5.0";
  if (severity === "low") return "2.5";
  return "1.0";
}

export function formatSarif(result) {
  const allRules = getAllRules();
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "dockerfile-xray",
            version: "1.0.0",
            informationUri: "https://atharbuilds.com",
            rules: allRules.map((r) => ({
              id: r.id,
              name: r.title.replace(/[^A-Za-z0-9]+/g, ""),
              shortDescription: { text: r.title },
              fullDescription: { text: r.description },
              help: { text: `${r.remediation} (${r.cis})` },
              defaultConfiguration: { level: sarifLevel(r.severity) },
              properties: {
                tags: ["docker", r.category, r.cis],
                "security-severity": sarifSecuritySeverity(r.severity)
              }
            }))
          }
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          level: sarifLevel(f.severity),
          message: { text: `${f.message} Remediation: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file.replace(/\\/g, "/") },
                region: {
                  startLine: Math.max(1, f.line || 1),
                  endLine: Math.max(1, f.endLine || f.line || 1)
                }
              }
            }
          ],
          properties: {
            severity: f.severity,
            cis: f.cis,
            category: f.category
          }
        }))
      }
    ]
  };
  return JSON.stringify(sarif, null, 2) + "\n";
}
