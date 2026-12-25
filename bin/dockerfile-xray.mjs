#!/usr/bin/env node
/**
 * dockerfile-xray CLI
 * Zero-dependency Dockerfile & docker-compose security, cache & layer auditor.
 */

import fs from "node:fs";
import path from "node:path";
import { scanPath, getAllRules, shouldFailOn } from "../src/scanner.mjs";
import { parseDockerfile } from "../src/parser.mjs";
import { hardenDockerfile } from "../src/fixer.mjs";
import { formatTerminal, formatJson, formatSarif } from "../src/reporters.mjs";
import { formatHtmlReport } from "../src/report-html.mjs";

const VERSION = "1.0.0";

const HELP = `dockerfile-xray v${VERSION} — Zero-dependency Dockerfile & Compose security/layer auditor

Usage:
  dockerfile-xray scan <path> [--json] [--fix-preview] [--fail-on <sev>] [--no-color]
  dockerfile-xray diff <Dockerfile> [--no-color]
  dockerfile-xray report <path> --out <file.html>
  dockerfile-xray sarif <path> --out <file.sarif>
  dockerfile-xray rules [--json]

Options:
  --json                 Output structured JSON
  --fix-preview          Include hardened unified diff preview in scan output
  --fail-on <severity>   Exit code 1 if any finding >= severity (critical|high|medium|low)
  --out <file>           Output file path for report / sarif commands
  --no-color             Disable ANSI color codes
  -h, --help             Show this help message
  -v, --version          Show version
`;

function parseArgs(argv) {
  const positional = [];
  const flags = {
    json: false,
    fixPreview: false,
    failOn: null,
    out: null,
    noColor: false,
    help: false,
    version: false
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--json") flags.json = true;
    else if (arg === "--fix-preview") flags.fixPreview = true;
    else if (arg === "--no-color") flags.noColor = true;
    else if (arg === "-h" || arg === "--help") flags.help = true;
    else if (arg === "-v" || arg === "--version") flags.version = true;
    else if (arg === "--fail-on" && i + 1 < argv.length) flags.failOn = argv[++i];
    else if (arg.startsWith("--fail-on=")) flags.failOn = arg.slice("--fail-on=".length);
    else if (arg === "--out" && i + 1 < argv.length) flags.out = argv[++i];
    else if (arg.startsWith("--out=")) flags.out = arg.slice("--out=".length);
    else if (!arg.startsWith("-")) positional.push(arg);
  }
  return { positional, flags };
}

function main() {
  const { positional, flags } = parseArgs(process.argv.slice(2));
  const useColor = !flags.noColor && process.stdout.isTTY !== false;

  if (flags.version) {
    process.stdout.write(`dockerfile-xray ${VERSION}\n`);
    return;
  }

  if (flags.help || positional.length === 0) {
    process.stdout.write(HELP);
    return;
  }

  const cmd = positional[0];
  const target = positional[1];

  if (cmd === "rules") {
    const rules = getAllRules();
    if (flags.json) {
      process.stdout.write(JSON.stringify(rules, null, 2) + "\n");
      return;
    }
    process.stdout.write(`dockerfile-xray rule catalog (${rules.length} rules):\n\n`);
    for (const r of rules) {
      process.stdout.write(`  ${r.id.padEnd(6)} ${r.severity.toUpperCase().padEnd(8)} [${r.cis.padEnd(10)}] ${r.title}\n`);
    }
    return;
  }

  if (!target) {
    process.stderr.write(`Error: missing <path> argument for "${cmd}".\n`);
    process.exitCode = 2;
    return;
  }

  if (!fs.existsSync(target)) {
    process.stderr.write(`Error: path not found: ${target}\n`);
    process.exitCode = 2;
    return;
  }

  if (cmd === "diff") {
    const content = fs.readFileSync(target, "utf8");
    const ast = parseDockerfile(content, path.basename(target));
    const res = hardenDockerfile(content, ast);
    if (!res.changed) {
      process.stdout.write(`No mechanical hardening changes needed for ${target}.\n`);
      return;
    }
    process.stdout.write(res.diff);
    return;
  }

  if (cmd === "scan") {
    const result = scanPath(target);
    if (flags.json) {
      process.stdout.write(formatJson(result));
    } else {
      process.stdout.write(formatTerminal(result, { color: useColor, fixPreview: flags.fixPreview }));
    }
    if (flags.failOn && shouldFailOn(result.findings, flags.failOn)) {
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === "sarif") {
    const result = scanPath(target);
    const sarifStr = formatSarif(result);
    if (flags.out) {
      fs.writeFileSync(flags.out, sarifStr, "utf8");
      process.stdout.write(`SARIF 2.1.0 report written to ${flags.out} (${result.findings.length} findings).\n`);
    } else {
      process.stdout.write(sarifStr);
    }
    if (flags.failOn && shouldFailOn(result.findings, flags.failOn)) {
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === "report") {
    const result = scanPath(target);
    const html = formatHtmlReport(result);
    const outPath = flags.out || "dockerfile-xray-report.html";
    fs.writeFileSync(outPath, html, "utf8");
    process.stdout.write(`Interactive HTML report written to ${outPath} (score ${result.summary.score}/100, ${result.findings.length} findings).\n`);
    if (flags.failOn && shouldFailOn(result.findings, flags.failOn)) {
      process.exitCode = 1;
    }
    return;
  }

  process.stderr.write(`Unknown command: ${cmd}\nRun 'dockerfile-xray --help' for usage.\n`);
  process.exitCode = 2;
}

main();
