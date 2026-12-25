/**
 * Unified scanner for single files and project directories.
 * Discovers Dockerfiles and docker-compose.yml files, checks .dockerignore,
 * runs rule engines, models layers, computes scores, and generates hardened diffs.
 */

import fs from "node:fs";
import path from "node:path";
import { parseDockerfile } from "./parser.mjs";
import { evaluateDockerfile, DOCKERFILE_RULES, SEVERITY_ORDER } from "./rules.mjs";
import { auditCompose, COMPOSE_RULES } from "./compose.mjs";
import { analyzeLayers, computeScore } from "./layers.mjs";
import { hardenDockerfile, RECOMMENDED_DOCKERIGNORE } from "./fixer.mjs";

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".next", "coverage", "vendor", ".venv", "__pycache__"]);

export function isDockerfileName(name) {
  const lower = name.toLowerCase();
  return lower === "dockerfile" || lower.startsWith("dockerfile.") || lower.endsWith(".dockerfile");
}

export function isComposeName(name) {
  const lower = name.toLowerCase();
  return /^(docker-)?compose(\.[a-z0-9_-]+)?\.ya?ml$/.test(lower);
}

/**
 * Recursively discover Dockerfiles and Compose files under a path.
 * @param {string} targetPath
 * @returns {{ path: string, kind: "dockerfile" | "compose" }[]}
 */
export function discoverFiles(targetPath) {
  const resolved = path.resolve(targetPath);
  const stat = fs.statSync(resolved);
  if (stat.isFile()) {
    const base = path.basename(resolved);
    if (isComposeName(base)) return [{ path: resolved, kind: "compose" }];
    return [{ path: resolved, kind: "dockerfile" }];
  }

  const found = [];
  function walk(dir) {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(path.join(dir, entry.name));
      } else if (entry.isFile()) {
        const full = path.join(dir, entry.name);
        if (isDockerfileName(entry.name)) found.push({ path: full, kind: "dockerfile" });
        else if (isComposeName(entry.name)) found.push({ path: full, kind: "compose" });
      }
    }
  }
  walk(resolved);
  return found;
}

/**
 * Scan a Dockerfile, Compose file, or repository directory.
 * @param {string} targetPath
 * @param {{ checkDockerignore?: boolean }} [options]
 */
export function scanPath(targetPath, options = {}) {
  const resolvedRoot = path.resolve(targetPath);
  const rootStat = fs.statSync(resolvedRoot);
  const isDir = rootStat.isDirectory();
  const baseDir = isDir ? resolvedRoot : path.dirname(resolvedRoot);
  const files = discoverFiles(resolvedRoot);

  const fileResults = [];
  const allFindings = [];
  let totalSavingsMb = 0;

  for (const item of files) {
    const relPath = isDir ? path.relative(resolvedRoot, item.path) : path.basename(item.path);
    const content = fs.readFileSync(item.path, "utf8");

    if (item.kind === "dockerfile") {
      const ast = parseDockerfile(content, relPath);
      let dockerignoreInfo = null;
      if (options.checkDockerignore !== false && isDir) {
        const diPath = path.join(path.dirname(item.path), ".dockerignore");
        const rootDiPath = path.join(baseDir, ".dockerignore");
        const checkPath = fs.existsSync(diPath) ? diPath : (fs.existsSync(rootDiPath) ? rootDiPath : null);
        dockerignoreInfo = checkPath
          ? { exists: true, content: fs.readFileSync(checkPath, "utf8") }
          : { exists: false };
      }

      const findings = evaluateDockerfile(ast, { dockerignore: dockerignoreInfo });
      const layers = analyzeLayers(ast, findings);
      const fix = hardenDockerfile(content, ast);
      const score = computeScore(findings);

      totalSavingsMb += layers.estimatedSavingsMb;
      allFindings.push(...findings);

      fileResults.push({
        file: relPath,
        absolutePath: item.path,
        kind: "dockerfile",
        stages: ast.stages.length,
        findings,
        layers,
        fix,
        score,
        suggestedDockerignore: dockerignoreInfo && !dockerignoreInfo.exists ? RECOMMENDED_DOCKERIGNORE : null
      });
    } else {
      const res = auditCompose(content, relPath);
      const score = computeScore(res.findings);
      allFindings.push(...res.findings);

      fileResults.push({
        file: relPath,
        absolutePath: item.path,
        kind: "compose",
        services: res.services,
        findings: res.findings,
        layers: null,
        fix: null,
        score,
        suggestedDockerignore: null
      });
    }
  }

  // Sort findings by severity desc, then file, then line
  allFindings.sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0);
    if (sevDiff !== 0) return sevDiff;
    if (a.file !== b.file) return a.file.localeCompare(b.file);
    return (a.line || 0) - (b.line || 0);
  });

  const overall = computeScore(allFindings);

  return {
    target: targetPath,
    scannedAt: new Date().toISOString(),
    filesScanned: fileResults.length,
    files: fileResults,
    findings: allFindings,
    summary: {
      ...overall,
      totalFindings: allFindings.length,
      estimatedSavingsMb: totalSavingsMb
    }
  };
}

export function getAllRules() {
  return [...DOCKERFILE_RULES, ...COMPOSE_RULES];
}

export function shouldFailOn(findings, threshold) {
  if (!threshold) return false;
  const minRank = SEVERITY_ORDER[threshold.toLowerCase()];
  if (minRank === undefined) return false;
  return findings.some((f) => (SEVERITY_ORDER[f.severity] ?? 0) >= minRank);
}
