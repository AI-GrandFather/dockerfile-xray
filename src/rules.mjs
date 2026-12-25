/**
 * Deep Dockerfile security, supply-chain, cache-invalidation, and layer-bloat rule engine.
 * 28 rules (DX001-DX028) mapped to CIS Docker Benchmark v1.6.
 */

export const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export const DOCKERFILE_RULES = [
  {
    id: "DX001",
    severity: "high",
    category: "supply-chain",
    cis: "CIS 4.7",
    title: "Unpinned base image (:latest or missing tag)",
    description: "Using :latest or omitting a tag causes non-deterministic builds and unexpected breaking changes.",
    remediation: "Pin the base image to an explicit version tag (e.g. node:20.18-slim) or immutable @sha256 digest."
  },
  {
    id: "DX002",
    severity: "low",
    category: "supply-chain",
    cis: "CIS 4.7",
    title: "Base image not pinned to immutable @sha256 digest",
    description: "Mutable tags can be overwritten upstream in a supply-chain compromise.",
    remediation: "Pin production base images with @sha256:<digest>."
  },
  {
    id: "DX003",
    severity: "critical",
    category: "security",
    cis: "CIS 4.1",
    title: "Final stage runs as root user",
    description: "No non-root USER instruction is active in the final stage, so container processes run as UID 0.",
    remediation: "Create a dedicated non-root user and switch to it with USER before CMD/ENTRYPOINT."
  },
  {
    id: "DX004",
    severity: "critical",
    category: "security",
    cis: "CIS 4.10",
    title: "Secret, token, or password baked into ENV or ARG",
    description: "Secrets set in ENV or ARG persist in image history and metadata layers visible via docker history.",
    remediation: "Pass secrets at build time via RUN --mount=type=secret and at runtime via environment/secret managers."
  },
  {
    id: "DX005",
    severity: "critical",
    category: "supply-chain",
    cis: "CIS 4.9",
    title: "Remote script piped directly to shell (curl/wget | sh)",
    description: "Executing unverified remote scripts via pipe risks MITM or upstream compromise.",
    remediation: "Download the artifact, verify its SHA-256 checksum, then execute it."
  },
  {
    id: "DX006",
    severity: "high",
    category: "security",
    cis: "CIS 4.8",
    title: "World-writable permissions (chmod 777 / a+rwx)",
    description: "Granting world-writable permissions allows any user inside the container to tamper with executables or data.",
    remediation: "Use least-privilege permissions (e.g. 0755 for directories/executables, 0644 for files) and proper chown."
  },
  {
    id: "DX007",
    severity: "high",
    category: "security",
    cis: "CIS 4.8",
    title: "sudo used in RUN instruction",
    description: "sudo has unpredictable TTY/signal behavior in containers and encourages SUID privilege escalation.",
    remediation: "Run privileged setup steps before switching to a non-root USER instead of invoking sudo."
  },
  {
    id: "DX008",
    severity: "high",
    category: "supply-chain",
    cis: "CIS 4.9",
    title: "ADD used with remote URL or instead of COPY",
    description: "ADD silently fetches remote URLs without checksum verification and auto-extracts archives unexpectedly.",
    remediation: "Use COPY for local files, or curl/wget with SHA-256 verification for remote downloads."
  },
  {
    id: "DX009",
    severity: "medium",
    category: "reliability",
    cis: "CIS 4.6",
    title: "Missing HEALTHCHECK instruction in final stage",
    description: "Without HEALTHCHECK, orchestrators cannot detect hung or deadlocked application processes.",
    remediation: "Add a HEALTHCHECK instruction probing your app's readiness endpoint or process."
  },
  {
    id: "DX010",
    severity: "high",
    category: "security",
    cis: "CIS 4.3",
    title: "SSH server installed or port 22 exposed",
    description: "Running sshd inside containers expands attack surface and breaks immutable container practices.",
    remediation: "Remove openssh-server and port 22; use docker exec or kubectl exec for diagnostics."
  },
  {
    id: "DX011",
    severity: "medium",
    category: "security",
    cis: "CIS 4.3",
    title: "Build toolchain or compilers installed in final stage",
    description: "Leaving gcc, make, build-essential, or curl/wget in the final runtime image increases bloat and attack surface.",
    remediation: "Use a multi-stage build: compile in a builder stage and COPY only runtime artifacts to a slim/distroless final stage."
  },
  {
    id: "DX012",
    severity: "high",
    category: "cache",
    cis: "Perf/Cache",
    title: "Cache-busting COPY . . before dependency install",
    description: "Copying the entire source tree before npm ci / pip install / go mod download invalidates the dependency layer on every code edit.",
    remediation: "COPY only manifest/lockfiles first (e.g. package*.json, requirements.txt, go.mod), install dependencies, then COPY . ."
  },
  {
    id: "DX013",
    severity: "medium",
    category: "bloat",
    cis: "Perf/Bloat",
    title: "apt-get install without --no-install-recommends",
    description: "Omitting --no-install-recommends pulls dozens of unnecessary recommended packages, adding 30-100+ MB.",
    remediation: "Pass --no-install-recommends to apt-get install."
  },
  {
    id: "DX014",
    severity: "medium",
    category: "bloat",
    cis: "Perf/Bloat",
    title: "apt-get install without cleaning /var/lib/apt/lists/*",
    description: "Leaving apt package index lists in the layer permanently bloats the image by ~25-45 MB.",
    remediation: "Chain && rm -rf /var/lib/apt/lists/* in the same RUN instruction."
  },
  {
    id: "DX015",
    severity: "medium",
    category: "cache",
    cis: "Perf/Cache",
    title: "apt-get update in a separate RUN from apt-get install",
    description: "Caching apt-get update in its own layer causes stale package lists and 404 failures on future builds.",
    remediation: "Combine apt-get update && apt-get install -y --no-install-recommends ... in one RUN."
  },
  {
    id: "DX016",
    severity: "medium",
    category: "bloat",
    cis: "Perf/Bloat",
    title: "apk add without --no-cache",
    description: "Without --no-cache, Alpine stores the APK index in /var/cache/apk, bloating the layer.",
    remediation: "Use apk add --no-cache <packages>."
  },
  {
    id: "DX017",
    severity: "medium",
    category: "bloat",
    cis: "Perf/Bloat",
    title: "pip install without --no-cache-dir",
    description: "pip caches downloaded wheels in /root/.cache/pip inside the image layer.",
    remediation: "Pass --no-cache-dir to pip install or set ENV PIP_NO_CACHE_DIR=1."
  },
  {
    id: "DX018",
    severity: "low",
    category: "bloat",
    cis: "Perf/Bloat",
    title: "Consecutive RUN instructions can be merged",
    description: "Multiple adjacent RUN instructions create extra overlay layers and can trap deleted files in earlier layers.",
    remediation: "Chain related shell commands with && in a single RUN instruction."
  },
  {
    id: "DX019",
    severity: "medium",
    category: "bloat",
    cis: "Perf/Bloat",
    title: "Heavy full OS/runtime base image in final stage",
    description: "Full images like node:20, python:3.12, or golang:1.22 ship ~800-1100 MB of compilers and OS packages.",
    remediation: "Switch the final stage to a -slim, -alpine, or distroless base image (or use a multi-stage build)."
  },
  {
    id: "DX020",
    severity: "medium",
    category: "bloat",
    cis: "Perf/Bloat",
    title: "Missing or incomplete .dockerignore file",
    description: "Without .dockerignore (excluding .git and node_modules), Docker sends huge build contexts and risks leaking secrets.",
    remediation: "Add a .dockerignore file excluding .git, node_modules, .env, dist, and test artifacts."
  },
  {
    id: "DX021",
    severity: "low",
    category: "reliability",
    cis: "CIS 4.6",
    title: "CMD or ENTRYPOINT uses shell form instead of JSON exec form",
    description: "Shell form wraps the process in /bin/sh -c, which does not forward SIGTERM cleanly for graceful shutdown.",
    remediation: 'Use JSON exec form, e.g. CMD ["node", "server.js"].'
  },
  {
    id: "DX022",
    severity: "medium",
    category: "reliability",
    cis: "Best Practice",
    title: "WORKDIR uses a relative path",
    description: "Relative WORKDIR paths depend on inherited parent image WORKDIR and are hard to reason about.",
    remediation: "Always specify an absolute path for WORKDIR (e.g. WORKDIR /app)."
  },
  {
    id: "DX023",
    severity: "medium",
    category: "supply-chain",
    cis: "CIS 4.7",
    title: "Non-deterministic npm install used instead of npm ci",
    description: "npm install can mutate package-lock.json and pull newer transitive versions during builds.",
    remediation: "Use npm ci --omit=dev for deterministic, lockfile-enforced installs."
  },
  {
    id: "DX024",
    severity: "medium",
    category: "supply-chain",
    cis: "CIS 4.7",
    title: "apt-get upgrade or dist-upgrade used in Dockerfile",
    description: "Upgrading all OS packages makes builds non-reproducible and often fails on held packages.",
    remediation: "Pin a newer patched base image instead of running apt-get upgrade."
  },
  {
    id: "DX025",
    severity: "low",
    category: "reliability",
    cis: "Best Practice",
    title: "cd used inside RUN instead of WORKDIR",
    description: "Chaining cd in RUN is brittle and harder to read than explicit WORKDIR directives.",
    remediation: "Use WORKDIR /target/dir before RUN."
  },
  {
    id: "DX026",
    severity: "high",
    category: "security",
    cis: "CIS 4.10",
    title: "Sensitive host file copied into image (.env, keys, .git)",
    description: "Copying .env, SSH keys, PEM certificates, or .git directly into layers exposes credentials.",
    remediation: "Exclude sensitive files in .dockerignore and inject runtime secrets via environment or secret mounts."
  },
  {
    id: "DX027",
    severity: "medium",
    category: "security",
    cis: "CIS 4.1",
    title: "Privileged port (< 1024) exposed",
    description: "Binding ports below 1024 typically requires root or CAP_NET_BIND_SERVICE.",
    remediation: "Listen on an unprivileged port (>= 1024, e.g. 8080) and map ports at the reverse proxy/orchestrator."
  },
  {
    id: "DX028",
    severity: "low",
    category: "reliability",
    cis: "Best Practice",
    title: "Pipe used in RUN without pipefail",
    description: "Default /bin/sh ignores failures in upstream commands of a pipeline (cmd1 | cmd2).",
    remediation: 'Set SHELL ["/bin/bash", "-o", "pipefail", "-c"] or enable set -o pipefail before piped commands.'
  }
];

const RULE_MAP = Object.fromEntries(DOCKERFILE_RULES.map((r) => [r.id, r]));

export function shannonEntropy(str) {
  if (!str) return 0;
  const counts = new Map();
  for (const ch of str) counts.set(ch, (counts.get(ch) || 0) + 1);
  let h = 0;
  const len = str.length;
  for (const c of counts.values()) {
    const p = c / len;
    h -= p * Math.log2(p);
  }
  return h;
}

const SECRET_NAME_RE = /(secret|password|passwd|pwd|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?token|bearer|jwt|stripe|aws[_-]?secret|github[_-]?token|gh[_-]?token|db[_-]?pass|signing[_-]?key|client[_-]?secret)/i;
const SECRET_VALUE_PATTERNS = [
  { name: "AWS Access Key", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "GitHub Token", re: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
  { name: "Stripe Key", re: /\b(sk|rk)_(live|test)_[A-Za-z0-9]{16,}\b/ },
  { name: "Slack Token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { name: "Private Key PEM", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { name: "JWT", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ }
];
const SAFE_PLACEHOLDER_RE = /^(\$\{[^}]+\}|\$[A-Z0-9_]+|changeme|example|placeholder|your[_-].+|dummy|test|localhost|none|null|true|false|0|1)$/i;

export function detectSecret(key, value) {
  if (!value) return null;
  for (const pat of SECRET_VALUE_PATTERNS) {
    if (pat.re.test(value)) return pat.name;
  }
  if (SECRET_NAME_RE.test(key) && !SAFE_PLACEHOLDER_RE.test(value.trim())) {
    if (value.length >= 6) return `suspicious ${key} value`;
  }
  if (value.length >= 24 && !value.includes(" ") && !value.includes("/") && !value.startsWith("http") && shannonEntropy(value) >= 4.2) {
    if (/(key|token|secret|pass|auth|cred)/i.test(key)) {
      return `high-entropy credential (${shannonEntropy(value).toFixed(2)} bits/char)`;
    }
  }
  return null;
}

const HEAVY_BASE_RE = /^(docker\.io\/)?(library\/)?(node|python|golang|ruby|php|rust|openjdk|eclipse-temurin|ubuntu|debian|centos|fedora|buildpack-deps)$/i;
const LIGHT_TAG_RE = /(slim|alpine|distroless|minimal|micro|bookworm-slim|bullseye-slim|jammy-minimal|scratch)/i;
const BUILD_TOOL_RE = /\b(gcc|g\+\+|build-essential|make|cmake|autoconf|automake|libc6-dev|musl-dev|python3-dev)\b/;
const DEP_INSTALL_RE = /\b(npm\s+(ci|install)|yarn\s+install|pnpm\s+install|pip3?\s+install|poetry\s+install|go\s+mod\s+download|bundle\s+install|cargo\s+(build|fetch)|composer\s+install)\b/;
const COPY_ALL_RE = /^(\.|\.\/|\*|\.\/\*)$/;
const SENSITIVE_FILE_RE = /(^|\/)(\.env(\.[a-z0-9_-]+)?|id_rsa|id_ed25519|.*\.pem|.*\.key|\.aws|\.ssh|\.git|\.npmrc|\.netrc)$/i;

function isIgnored(ruleId, ignores) {
  if (!ignores || ignores.length === 0) return false;
  return ignores.includes("ALL") || ignores.includes("*") || ignores.includes(ruleId);
}

export function evaluateDockerfile(ast, options = {}) {
  const findings = [];
  const stageNames = new Set(ast.stages.map((s) => s.name).filter(Boolean));
  const finalStageIndex = ast.stages.length - 1;

  const emit = (ruleId, node, message) => {
    if (node && isIgnored(ruleId, node.ignores)) return;
    const meta = RULE_MAP[ruleId];
    findings.push({
      ruleId,
      severity: meta.severity,
      category: meta.category,
      cis: meta.cis,
      title: meta.title,
      message,
      remediation: meta.remediation,
      file: ast.filePath,
      line: node ? node.startLine : 1,
      endLine: node ? node.endLine : 1,
      stage: node && node.stageIndex >= 0 ? (node.stageName || `stage-${node.stageIndex}`) : "global",
      excerpt: node ? node.raw.split("\n")[0].slice(0, 120) : ""
    });
  };

  for (const node of ast.instructions) {
    if (node.stageIndex === -1 && node.instruction === "ARG") {
      for (const def of node.parsed.defs || []) {
        if (def.defaultValue !== undefined) {
          const hit = detectSecret(def.key, def.defaultValue);
          if (hit) emit("DX004", node, `Global ARG "${def.key}" contains hardcoded ${hit}.`);
        }
      }
    }
  }

  for (const stage of ast.stages) {
    const isFinal = stage.index === finalStageIndex;
    const fromNode = stage.instructions[0];
    const ref = stage.imageRef;
    const isScratch = ref.repository.toLowerCase() === "scratch";
    const isFromStage = stageNames.has(ref.raw);
    const isDistroless = /distroless/i.test(ref.repository);

    if (!isScratch && !isFromStage) {
      if (!ref.digest && (!ref.tag || ref.tag === "latest")) {
        emit("DX001", fromNode, `Base image "${ref.raw}" is unpinned (uses :latest or omits tag).`);
      } else if (!ref.digest && isFinal) {
        emit("DX002", fromNode, `Final stage base image "${ref.raw}" is not pinned to an immutable @sha256 digest.`);
      }
    }

    if (isFinal && !isScratch && !isFromStage && !isDistroless) {
      const repoBase = ref.repository.split("/").pop();
      if (HEAVY_BASE_RE.test(repoBase) && (!ref.tag || !LIGHT_TAG_RE.test(ref.tag))) {
        emit("DX019", fromNode, `Final stage uses heavy base image "${ref.raw}" instead of a -slim, -alpine, or distroless image.`);
      }
    }

    let seenCopyAll = null;
    let seenManifestCopy = false;
    let hasPipNoCacheEnv = stage.env.PIP_NO_CACHE_DIR === "1" || stage.env.PIP_NO_CACHE_DIR === "true";
    let prevRunWasAptUpdateOnly = false;
    let consecutiveRunCount = 0;
    let consecutiveRunFirstNode = null;
    let hasPipefailShell = stage.shell.some((s) => s.includes("pipefail"));

    for (const node of stage.instructions) {
      const ins = node.instruction;

      if (ins === "RUN") {
        if (consecutiveRunCount === 0) consecutiveRunFirstNode = node;
        consecutiveRunCount++;
      } else {
        if (consecutiveRunCount >= 3) {
          emit("DX018", consecutiveRunFirstNode, `${consecutiveRunCount} consecutive RUN instructions can be chained to reduce image layers.`);
        }
        consecutiveRunCount = 0;
        consecutiveRunFirstNode = null;
      }

      if (ins === "SHELL" && node.parsed.shell) {
        if (node.parsed.shell.some((s) => s.includes("pipefail"))) {
          hasPipefailShell = true;
        }
      }

      if (ins === "ENV") {
        for (const p of node.parsed.pairs || []) {
          if (p.key === "PIP_NO_CACHE_DIR" && (p.value === "1" || p.value === "true")) {
            hasPipNoCacheEnv = true;
          }
          const hit = detectSecret(p.key, p.value);
          if (hit) {
            emit("DX004", node, `ENV "${p.key}" contains hardcoded ${hit}.`);
          }
        }
      }

      if (ins === "ARG") {
        for (const def of node.parsed.defs || []) {
          if (def.defaultValue !== undefined) {
            const hit = detectSecret(def.key, def.defaultValue);
            if (hit) {
              emit("DX004", node, `ARG "${def.key}" contains hardcoded ${hit}.`);
            }
          }
        }
      }

      if (ins === "ADD") {
        const sources = node.parsed.sources || [];
        const hasUrl = sources.some((s) => /^https?:\/\//i.test(s));
        const hasTar = sources.some((s) => /\.(tar|tar\.gz|tgz|tar\.bz2|tar\.xz)$/i.test(s));
        if (hasUrl) {
          emit("DX008", node, `ADD fetches remote URL (${sources.join(", ")}) without checksum verification.`);
        } else if (!hasTar) {
          emit("DX008", node, `Use COPY instead of ADD for local files (${sources.join(", ")}).`);
        }
        for (const src of sources) {
          if (SENSITIVE_FILE_RE.test(src)) {
            emit("DX026", node, `Sensitive host path "${src}" added into image.`);
          }
        }
      }

      if (ins === "COPY") {
        const sources = node.parsed.sources || [];
        const isFromOtherStage = Boolean(node.parsed.from);
        if (!isFromOtherStage) {
          for (const src of sources) {
            if (SENSITIVE_FILE_RE.test(src)) {
              emit("DX026", node, `Sensitive host path "${src}" copied into image.`);
            }
            if (/(package\*?\.json|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|requirements.*\.txt|pyproject\.toml|poetry\.lock|go\.mod|go\.sum|Gemfile|Cargo\.toml|composer\.json)/i.test(src)) {
              seenManifestCopy = true;
            }
            if (COPY_ALL_RE.test(src) && !seenManifestCopy) {
              seenCopyAll = node;
            }
          }
        }
      }

      if (ins === "WORKDIR") {
        if (!node.parsed.isAbsolute) {
          emit("DX022", node, `WORKDIR "${node.parsed.path}" is relative; use an absolute path.`);
        }
      }

      if (ins === "EXPOSE") {
        for (const p of node.parsed.ports || []) {
          if (p.port === 22) {
            emit("DX010", node, "Port 22 (SSH) exposed in container.");
          } else if (Number.isFinite(p.port) && p.port > 0 && p.port < 1024) {
            emit("DX027", node, `Privileged port ${p.port} exposed; prefer an unprivileged port (>= 1024).`);
          }
        }
      }

      if (ins === "CMD" || ins === "ENTRYPOINT") {
        if (!node.parsed.execForm && node.args.trim()) {
          emit("DX021", node, `${ins} uses shell form instead of JSON exec form; SIGTERM may not reach PID 1.`);
        }
      }

      if (ins === "RUN") {
        const cmd = node.parsed.interpolatedCommand || node.parsed.command || "";
        const mounts = node.parsed.mounts || [];
        const hasCacheMount = mounts.some((m) => m.includes("type=cache"));

        if (/\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z|da|a)?sh\b/i.test(cmd)) {
          emit("DX005", node, "Remote script piped directly to shell via curl/wget | sh.");
        }

        if (/\bchmod\b[^;&\n]*(\b0?777\b|a\+rwx|ugo\+rwx)/i.test(cmd)) {
          emit("DX006", node, "Overly permissive chmod 777 / a+rwx detected.");
        }

        if (/(^|[;&|]\s*|\n\s*)sudo\b/.test(cmd)) {
          emit("DX007", node, "sudo invoked inside RUN instruction.");
        }

        if (/\b(openssh-server|openssh|sshd)\b/.test(cmd) && /\b(install|add)\b/.test(cmd)) {
          emit("DX010", node, "SSH server package installed in container image.");
        }

        if (isFinal && BUILD_TOOL_RE.test(cmd) && /\b(install|add)\b/.test(cmd)) {
          emit("DX011", node, "Compiler/build toolchain installed in final stage; move build steps to a builder stage.");
        }

        if (seenCopyAll && DEP_INSTALL_RE.test(cmd)) {
          emit("DX012", seenCopyAll, `COPY . . on line ${seenCopyAll.startLine} busts Docker build cache before dependency install on line ${node.startLine}.`);
          seenCopyAll = null;
        }

        const hasAptUpdate = /\bapt-get\s+update\b/.test(cmd);
        const hasAptInstall = /\bapt-get\b[^;&\n]*\binstall\b/.test(cmd);
        const hasAptUpgrade = /\bapt-get\b[^;&\n]*\b(upgrade|dist-upgrade)\b/.test(cmd);

        if (hasAptUpgrade) {
          emit("DX024", node, "apt-get upgrade/dist-upgrade breaks build reproducibility.");
        }
        if (hasAptInstall) {
          if (!/--no-install-recommends\b/.test(cmd)) {
            emit("DX013", node, "apt-get install missing --no-install-recommends.");
          }
          if (!hasCacheMount && !/rm\s+-rf?\s+\/var\/lib\/apt\/lists\/\*/.test(cmd)) {
            emit("DX014", node, "apt-get install does not clean /var/lib/apt/lists/* in the same RUN layer.");
          }
          if (prevRunWasAptUpdateOnly && !hasAptUpdate) {
            emit("DX015", node, "apt-get update was run in a separate RUN layer before apt-get install.");
          }
        }
        prevRunWasAptUpdateOnly = hasAptUpdate && !hasAptInstall;

        if (/\bapk\b[^;&\n]*\badd\b/.test(cmd) && !/--no-cache\b/.test(cmd) && !/rm\s+-rf?\s+\/var\/cache\/apk\/\*/.test(cmd)) {
          emit("DX016", node, "apk add missing --no-cache flag.");
        }

        if (/\bpip3?\s+install\b/.test(cmd) && !/--no-cache-dir\b/.test(cmd) && !hasPipNoCacheEnv && !hasCacheMount) {
          emit("DX017", node, "pip install missing --no-cache-dir flag.");
        }

        if (/\bnpm\s+install\b/.test(cmd) && !/\bnpm\s+install\s+(-g|--global)\b/.test(cmd)) {
          emit("DX023", node, "Use deterministic 'npm ci' instead of 'npm install' in Dockerfiles.");
        }

        if (/(^|&&\s*|;\s*)cd\s+[^\s;&|]+/.test(cmd)) {
          emit("DX025", node, "Avoid 'cd' inside RUN; use WORKDIR instead.");
        }

        if (/(?<!\|)\|(?!\|)/.test(cmd) && !hasPipefailShell && !/set\s+-[a-zA-Z]*o\s+pipefail/.test(cmd)) {
          emit("DX028", node, "Piped command in RUN without pipefail; upstream failures will be masked.");
        }
      }
    }

    if (consecutiveRunCount >= 3) {
      emit("DX018", consecutiveRunFirstNode, `${consecutiveRunCount} consecutive RUN instructions can be chained to reduce image layers.`);
    }

    if (isFinal && !isScratch) {
      const isDistrolessNonRoot = isDistroless && /nonroot/i.test(ref.tag || "");
      const userVal = stage.user ? stage.user.split(":")[0].trim() : null;
      const isRootUser = !isDistrolessNonRoot && (!userVal || userVal === "root" || userVal === "0");
      if (isRootUser) {
        const lastUserNode = [...stage.instructions].reverse().find((n) => n.instruction === "USER") || fromNode;
        emit("DX003", lastUserNode, userVal
          ? `Final stage explicitly sets root USER ("${stage.user}").`
          : "Final stage has no non-root USER instruction; container runs as root (UID 0).");
      }

      if (!stage.hasHealthcheck && !isDistroless) {
        emit("DX009", fromNode, "Final stage has no HEALTHCHECK instruction.");
      }
    }
  }

  if (options.dockerignore) {
    if (!options.dockerignore.exists) {
      emit("DX020", null, "No .dockerignore file found alongside Dockerfile; .git and local secrets may enter the build context.");
    } else {
      const diContent = options.dockerignore.content || "";
      const missing = [];
      if (!/^\s*\.git(\/|\s|$)/m.test(diContent)) missing.push(".git");
      if (!/^\s*\.env/m.test(diContent)) missing.push(".env");
      if (missing.length > 0) {
        emit("DX020", null, `.dockerignore exists but does not exclude: ${missing.join(", ")}.`);
      }
    }
  }

  return findings;
}
