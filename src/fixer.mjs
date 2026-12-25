/**
 * Deterministic Dockerfile auto-hardener & unified diff generator.
 */

export const RECOMMENDED_DOCKERIGNORE = `.git
.gitignore
.env
.env.*
node_modules
npm-debug.log*
dist
build
coverage
.DS_Store
*.pem
*.key
.vscode
.idea
`;

export function hardenDockerfile(content, ast) {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  const changes = [];
  const finalStage = ast.stages[ast.stages.length - 1];
  const outLines = [...lines];

  for (const node of ast.instructions) {
    if (node.instruction === "RUN" && node.heredocs.length === 0) {
      const startIdx = node.startLine - 1;
      const endIdx = node.endLine - 1;
      let block = outLines.slice(startIdx, endIdx + 1).join("\n");
      const originalBlock = block;

      if (/\bapt-get\b[^;&\n]*\binstall\b/.test(block) && !/--no-install-recommends\b/.test(block)) {
        block = block.replace(/(\bapt-get\b[^;&\n]*?\binstall\b)(\s+-y)?/, (m, p1, yFlag) => {
          return `${p1}${yFlag || " -y"} --no-install-recommends`;
        });
        changes.push({ line: node.startLine, ruleId: "DX013", description: "Added --no-install-recommends to apt-get install" });
      }

      if (/\bapt-get\b[^;&\n]*\binstall\b/.test(block) && !/rm\s+-rf?\s+\/var\/lib\/apt\/lists\/\*/.test(block)) {
        block = block.trimEnd() + " && rm -rf /var/lib/apt/lists/*";
        changes.push({ line: node.startLine, ruleId: "DX014", description: "Appended && rm -rf /var/lib/apt/lists/*" });
      }

      if (/\bapk\b[^;&\n]*\badd\b/.test(block) && !/--no-cache\b/.test(block)) {
        block = block.replace(/(\bapk\b[^;&\n]*?\badd\b)/, "$1 --no-cache");
        changes.push({ line: node.startLine, ruleId: "DX016", description: "Added --no-cache to apk add" });
      }

      if (/\bpip3?\s+install\b/.test(block) && !/--no-cache-dir\b/.test(block)) {
        block = block.replace(/(\bpip3?\s+install\b)/, "$1 --no-cache-dir");
        changes.push({ line: node.startLine, ruleId: "DX017", description: "Added --no-cache-dir to pip install" });
      }

      if (block !== originalBlock) {
        const replacement = block.split("\n");
        for (let i = 0; i < replacement.length; i++) {
          outLines[startIdx + i] = replacement[i];
        }
      }
    }

    if (node.instruction === "ADD") {
      const sources = node.parsed.sources || [];
      const hasUrl = sources.some((s) => /^https?:\/\//i.test(s));
      const hasTar = sources.some((s) => /\.(tar|tar\.gz|tgz|tar\.bz2|tar\.xz)$/i.test(s));
      if (!hasUrl && !hasTar) {
        const idx = node.startLine - 1;
        outLines[idx] = outLines[idx].replace(/^(\s*)ADD\b/i, "$1COPY");
        changes.push({ line: node.startLine, ruleId: "DX008", description: "Replaced local ADD with COPY" });
      }
    }
  }

  if (finalStage) {
    const baseLower = finalStage.baseImage.toLowerCase();
    const isScratch = baseLower === "scratch";
    const isDistroless = baseLower.includes("distroless");
    const isAlpine = baseLower.includes("alpine");

    if (!isScratch && !isDistroless) {
      const userVal = finalStage.user ? finalStage.user.split(":")[0].trim() : null;
      const needsUser = !userVal || userVal === "root" || userVal === "0";
      const needsHealthcheck = !finalStage.hasHealthcheck;

      if (needsUser || needsHealthcheck) {
        const finalRuntimeNode = [...finalStage.instructions]
          .reverse()
          .find((n) => n.instruction === "CMD" || n.instruction === "ENTRYPOINT");
        const insertIdx = finalRuntimeNode ? finalRuntimeNode.startLine - 1 : outLines.length;

        const additions = [];
        if (needsUser) {
          if (isAlpine) {
            additions.push("RUN addgroup -S appgroup && adduser -S appuser -G appgroup");
          } else {
            additions.push("RUN groupadd --system appgroup && useradd --system --gid appgroup appuser");
          }
          additions.push("USER appuser");
          changes.push({ line: insertIdx + 1, ruleId: "DX003", description: "Added non-root appuser and USER directive" });
        }

        if (needsHealthcheck) {
          const port = finalStage.exposedPorts.find((p) => Number.isFinite(p.port) && p.port > 0)?.port || 8080;
          additions.push(`HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD wget -qO- http://127.0.0.1:${port}/health || exit 1`);
          changes.push({ line: insertIdx + 1, ruleId: "DX009", description: `Added HEALTHCHECK probing port ${port}` });
        }

        outLines.splice(insertIdx, 0, "", "# Hardened by dockerfile-xray", ...additions, "");
      }
    }
  }

  const hardened = outLines.join("\n").replace(/\n{3,}/g, "\n\n");
  const diff = createUnifiedDiff(content.replace(/\r\n/g, "\n"), hardened, ast.filePath);

  return {
    original: content.replace(/\r\n/g, "\n"),
    hardened,
    changes,
    diff,
    changed: changes.length > 0
  };
}

export function createUnifiedDiff(oldText, newText, fileName = "Dockerfile") {
  const a = oldText.split("\n");
  const b = newText.split("\n");
  const n = a.length;
  const m = b.length;

  const dp = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      if (a[i] === b[j]) dp[i][j] = dp[i + 1][j + 1] + 1;
      else dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
    }
  }

  const ops = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      ops.push({ type: " ", line: a[i], oldLine: i + 1, newLine: j + 1 });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      ops.push({ type: "-", line: a[i], oldLine: i + 1, newLine: null });
      i++;
    } else {
      ops.push({ type: "+", line: b[j], oldLine: null, newLine: j + 1 });
      j++;
    }
  }
  while (i < n) ops.push({ type: "-", line: a[i], oldLine: i + 1, newLine: null }), i++;
  while (j < m) ops.push({ type: "+", line: b[j], oldLine: null, newLine: j + 1 }), j++;

  const hasChanges = ops.some((o) => o.type !== " ");
  if (!hasChanges) return "";

  const CONTEXT = 3;
  const hunks = [];
  let idx = 0;
  while (idx < ops.length) {
    if (ops[idx].type === " ") {
      idx++;
      continue;
    }
    const start = Math.max(0, idx - CONTEXT);
    let end = idx;
    while (end < ops.length) {
      if (ops[end].type !== " ") {
        end++;
        continue;
      }
      let nextChange = end;
      while (nextChange < ops.length && ops[nextChange].type === " " && nextChange - end < CONTEXT * 2) {
        nextChange++;
      }
      if (nextChange < ops.length && ops[nextChange].type !== " ") {
        end = nextChange;
      } else {
        end = Math.min(ops.length, end + CONTEXT);
        break;
      }
    }
    hunks.push(ops.slice(start, end));
    idx = end;
  }

  const out = [`--- a/${fileName}`, `+++ b/${fileName}`];
  for (const hunk of hunks) {
    const oldStart = hunk.find((o) => o.oldLine !== null)?.oldLine || 1;
    const newStart = hunk.find((o) => o.newLine !== null)?.newLine || 1;
    const oldCount = hunk.filter((o) => o.type !== "+").length;
    const newCount = hunk.filter((o) => o.type !== "-").length;
    out.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);
    for (const o of hunk) {
      out.push(`${o.type}${o.line}`);
    }
  }
  return out.join("\n") + "\n";
}
