/**
 * Multi-stage layer stack model, image size & bloat savings estimator,
 * cache-bust detector, and 0-100 Security & Efficiency scorer.
 */

const BASE_SIZE_MB = [
  { re: /^scratch$/i, mb: 0 },
  { re: /distroless/i, mb: 22 },
  { re: /alpine/i, mb: 8 },
  { re: /node:.*alpine/i, mb: 135 },
  { re: /node:.*slim/i, mb: 210 },
  { re: /^node(:|$)/i, mb: 1090 },
  { re: /python:.*alpine/i, mb: 52 },
  { re: /python:.*slim/i, mb: 150 },
  { re: /^python(:|$)/i, mb: 1010 },
  { re: /golang:.*alpine/i, mb: 255 },
  { re: /^golang(:|$)/i, mb: 860 },
  { re: /rust:.*slim/i, mb: 680 },
  { re: /^rust(:|$)/i, mb: 1420 },
  { re: /nginx:.*alpine/i, mb: 43 },
  { re: /^nginx(:|$)/i, mb: 188 },
  { re: /debian:.*slim/i, mb: 75 },
  { re: /^debian(:|$)/i, mb: 117 },
  { re: /^ubuntu(:|$)/i, mb: 78 },
  { re: /openjdk|eclipse-temurin/i, mb: 440 }
];

function estimateBaseMb(imageRefRaw) {
  const clean = imageRefRaw.replace(/^docker\.io\/(library\/)?/i, "");
  for (const entry of BASE_SIZE_MB) {
    if (entry.re.test(clean)) return entry.mb;
  }
  return 180;
}

function estimateInstructionDeltaMb(node) {
  const ins = node.instruction;
  if (ins === "RUN") {
    const cmd = node.parsed?.command || "";
    let mb = 4;
    if (/\bapt-get\b.*\binstall\b/.test(cmd)) {
      mb += /--no-install-recommends/.test(cmd) ? 28 : 85;
      if (!/rm\s+-rf?\s+\/var\/lib\/apt\/lists/.test(cmd)) mb += 35;
    }
    if (/\bapk\b.*\badd\b/.test(cmd)) {
      mb += /--no-cache/.test(cmd) ? 10 : 18;
    }
    if (/\b(npm\s+(ci|install)|yarn\s+install|pnpm\s+install)\b/.test(cmd)) {
      mb += 95;
    }
    if (/\bpip3?\s+install\b/.test(cmd)) {
      mb += /--no-cache-dir/.test(cmd) ? 45 : 75;
    }
    if (/\bgo\s+(build|mod\s+download)\b/.test(cmd)) {
      mb += 60;
    }
    if (/\b(gcc|build-essential|make)\b/.test(cmd)) {
      mb += 140;
    }
    return mb;
  }
  if (ins === "COPY" || ins === "ADD") {
    const sources = node.parsed?.sources || [];
    if (sources.some((s) => s === "." || s === "./")) return 18;
    if (node.parsed?.from) return 14;
    return 2;
  }
  return 0;
}

export function analyzeLayers(ast, findings) {
  const findingByLine = new Map();
  for (const f of findings) {
    if (!findingByLine.has(f.line)) findingByLine.set(f.line, []);
    findingByLine.get(f.line).push(f.ruleId);
  }

  const stages = [];
  const finalIdx = ast.stages.length - 1;

  for (const stage of ast.stages) {
    const isFinal = stage.index === finalIdx;
    const baseMb = estimateBaseMb(stage.baseImage);
    const layers = [
      {
        line: stage.fromLine,
        instruction: "FROM",
        summary: stage.baseImage,
        estimatedMb: baseMb,
        cacheBust: false,
        rules: findingByLine.get(stage.fromLine) || []
      }
    ];

    let totalMb = baseMb;
    let cacheBustLine = null;

    for (const node of stage.instructions.slice(1)) {
      const rules = findingByLine.get(node.startLine) || [];
      const deltaMb = estimateInstructionDeltaMb(node);
      const isCacheBust = rules.includes("DX012");
      if (isCacheBust && cacheBustLine === null) cacheBustLine = node.startLine;

      totalMb += deltaMb;
      layers.push({
        line: node.startLine,
        instruction: node.instruction,
        summary: node.args.replace(/\s+/g, " ").slice(0, 72),
        estimatedMb: deltaMb,
        cacheBust: isCacheBust,
        rules
      });
    }

    stages.push({
      index: stage.index,
      name: stage.name || `stage-${stage.index}`,
      isFinal,
      baseImage: stage.baseImage,
      baseMb,
      estimatedTotalMb: totalMb,
      layerCount: layers.length,
      cacheBustLine,
      layers
    });
  }

  let estimatedSavingsMb = 0;
  const savingsBreakdown = [];
  for (const f of findings) {
    if (f.ruleId === "DX019") {
      estimatedSavingsMb += 650;
      savingsBreakdown.push({ ruleId: "DX019", line: f.line, mb: 650, reason: "Switch heavy base image to -slim/-alpine/distroless" });
    } else if (f.ruleId === "DX013") {
      estimatedSavingsMb += 45;
      savingsBreakdown.push({ ruleId: "DX013", line: f.line, mb: 45, reason: "Add --no-install-recommends to apt-get install" });
    } else if (f.ruleId === "DX014") {
      estimatedSavingsMb += 35;
      savingsBreakdown.push({ ruleId: "DX014", line: f.line, mb: 35, reason: "Clean /var/lib/apt/lists/* in same RUN layer" });
    } else if (f.ruleId === "DX017") {
      estimatedSavingsMb += 30;
      savingsBreakdown.push({ ruleId: "DX017", line: f.line, mb: 30, reason: "Add --no-cache-dir to pip install" });
    } else if (f.ruleId === "DX016") {
      estimatedSavingsMb += 8;
      savingsBreakdown.push({ ruleId: "DX016", line: f.line, mb: 8, reason: "Add --no-cache to apk add" });
    } else if (f.ruleId === "DX011") {
      estimatedSavingsMb += 140;
      savingsBreakdown.push({ ruleId: "DX011", line: f.line, mb: 140, reason: "Move compilers/build tools to a builder stage" });
    }
  }

  const finalStage = stages[stages.length - 1] || null;
  return {
    stages,
    finalImageEstimatedMb: finalStage ? finalStage.estimatedTotalMb : 0,
    estimatedSavingsMb,
    savingsBreakdown,
    hasCacheBust: stages.some((s) => s.cacheBustLine !== null)
  };
}

export function computeScore(findings) {
  let penalty = 0;
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
    if (f.severity === "critical") penalty += 22;
    else if (f.severity === "high") penalty += 12;
    else if (f.severity === "medium") penalty += 6;
    else if (f.severity === "low") penalty += 2;
  }
  const score = Math.max(0, Math.min(100, 100 - penalty));
  let grade = "A+";
  if (score < 40) grade = "F";
  else if (score < 55) grade = "D";
  else if (score < 70) grade = "C";
  else if (score < 85) grade = "B";
  else if (score < 95) grade = "A";
  return { score, grade, counts };
}
