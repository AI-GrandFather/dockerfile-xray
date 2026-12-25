/**
 * Zero-dependency docker-compose.yml (v2/v3) YAML subset parser & security auditor.
 */

import { parseIgnoreComment } from "./parser.mjs";

export const COMPOSE_RULES = [
  {
    id: "DXC01",
    severity: "critical",
    category: "security",
    cis: "CIS 5.4",
    title: "Privileged container enabled",
    description: "Running a service with privileged: true grants full host device and kernel capability access.",
    remediation: "Remove privileged: true and grant only specific minimal Linux capabilities or devices."
  },
  {
    id: "DXC02",
    severity: "critical",
    category: "security",
    cis: "CIS 5.31",
    title: "Docker socket mounted into container",
    description: "Mounting /var/run/docker.sock gives the container root-equivalent control over the Docker host.",
    remediation: "Remove the docker.sock mount or use a narrowly scoped, read-only socket proxy."
  },
  {
    id: "DXC03",
    severity: "high",
    category: "security",
    cis: "CIS 5.9",
    title: "Host network namespace shared",
    description: "network_mode: host disables network isolation between the container and the host.",
    remediation: "Use a dedicated bridge network and publish only required ports."
  },
  {
    id: "DXC04",
    severity: "high",
    category: "security",
    cis: "CIS 5.15",
    title: "Host PID or IPC namespace shared",
    description: "pid: host or ipc: host exposes host processes or shared memory to the container.",
    remediation: "Remove pid: host and ipc: host unless strictly required for host debugging."
  },
  {
    id: "DXC05",
    severity: "high",
    category: "security",
    cis: "CIS 5.3",
    title: "Dangerous Linux capability added",
    description: "Adding ALL, SYS_ADMIN, NET_ADMIN, SYS_PTRACE, or SYS_MODULE weakens container isolation.",
    remediation: "Drop all capabilities (cap_drop: [ALL]) and add back only least-privilege capabilities."
  },
  {
    id: "DXC06",
    severity: "critical",
    category: "security",
    cis: "CIS 4.10",
    title: "Plaintext secret in Compose environment",
    description: "Hardcoded passwords, API keys, or tokens in docker-compose.yml leak into version control.",
    remediation: "Use Docker secrets, .env interpolation (${DB_PASSWORD}), or an external secret manager."
  },
  {
    id: "DXC07",
    severity: "high",
    category: "supply-chain",
    cis: "CIS 4.7",
    title: "Unpinned service image tag",
    description: "Using :latest or omitting an image tag makes deployments non-deterministic.",
    remediation: "Pin service images to an explicit version tag or immutable @sha256 digest."
  },
  {
    id: "DXC08",
    severity: "high",
    category: "security",
    cis: "CIS 5.13",
    title: "Database or cache port exposed on all interfaces (0.0.0.0)",
    description: "Publishing sensitive datastore ports (Postgres, MySQL, Redis, MongoDB, Elasticsearch) to 0.0.0.0 exposes them to the LAN/internet.",
    remediation: "Bind to 127.0.0.1 (e.g. 127.0.0.1:5432:5432) or keep the port internal to the Compose network."
  },
  {
    id: "DXC09",
    severity: "medium",
    category: "reliability",
    cis: "CIS 5.10",
    title: "Missing memory or CPU resource limits",
    description: "Without memory/CPU limits, a runaway container can starve the host and neighboring services.",
    remediation: "Configure deploy.resources.limits (memory and cpus) or mem_limit."
  },
  {
    id: "DXC10",
    severity: "low",
    category: "security",
    cis: "CIS 5.12",
    title: "Container root filesystem is writable",
    description: "Setting read_only: true prevents attackers from writing binaries or tampering with system files.",
    remediation: "Set read_only: true and mount tmpfs/volumes only for writable paths like /tmp."
  }
];

const DANGEROUS_CAPS = new Set([
  "ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE",
  "DAC_OVERRIDE", "SYS_RAWIO", "SYS_BOOT", "NET_RAW"
]);

const SENSITIVE_DB_PORTS = new Set([5432, 3306, 6379, 27017, 9200, 9300, 11211, 5984, 1433, 1521]);

const SECRET_KEY_RE = /(password|passwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|token|auth|credential|jwt|signing[_-]?key)/i;
const PLACEHOLDER_RE = /^(\$\{[^}]+\}|\$[A-Z0-9_]+|changeme|example|placeholder|xxx+|your[_-].+|dummy|test|none|null|true|false|\d+)$/i;

function stripYamlComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === "\\" && quote === '"') i++;
      else if (ch === quote) quote = null;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === "#" && (i === 0 || /\s/.test(line[i - 1]))) {
      return { text: line.slice(0, i).trimEnd(), comment: line.slice(i) };
    }
  }
  return { text: line.trimEnd(), comment: "" };
}

function parseScalar(raw) {
  const s = raw.trim();
  if (s === "" || s === "~" || s === "null") return null;
  if (s === "true" || s === "True" || s === "TRUE") return true;
  if (s === "false" || s === "False" || s === "FALSE") return false;
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  if (s.startsWith("[") && s.endsWith("]")) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return splitFlow(inner).map((item) => parseScalar(item));
  }
  if (s.startsWith("{") && s.endsWith("}")) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return {};
    const obj = {};
    for (const part of splitFlow(inner)) {
      const colon = part.indexOf(":");
      if (colon !== -1) {
        obj[part.slice(0, colon).trim().replace(/^["']|["']$/g, "")] = parseScalar(part.slice(colon + 1));
      }
    }
    return obj;
  }
  if (/^-?\d+(\.\d+)?$/.test(s)) return Number(s);
  return s;
}

function splitFlow(str) {
  const items = [];
  let cur = "";
  let quote = null;
  let depth = 0;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (quote) {
      cur += ch;
      if (ch === quote) quote = null;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
    } else if (ch === "[" || ch === "{") {
      depth++;
      cur += ch;
    } else if (ch === "]" || ch === "}") {
      depth--;
      cur += ch;
    } else if (ch === "," && depth === 0) {
      items.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) items.push(cur.trim());
  return items;
}

export function parseComposeYaml(content) {
  const rawLines = content.replace(/\r\n/g, "\n").split("\n");
  const tokens = [];
  let pendingIgnores = [];

  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    const trimmed = raw.trim();
    if (!trimmed) {
      pendingIgnores = [];
      continue;
    }
    if (trimmed.startsWith("#")) {
      const ig = parseIgnoreComment(trimmed);
      if (ig.length) pendingIgnores.push(...ig);
      continue;
    }
    if (trimmed === "---" || trimmed === "...") continue;
    const indent = raw.search(/\S/);
    const { text, comment } = stripYamlComment(raw.slice(indent));
    const lineIgnores = [...new Set([...pendingIgnores, ...parseIgnoreComment(comment)])];
    pendingIgnores = [];
    tokens.push({ indent, text, line: i + 1, ignores: lineIgnores });
  }

  let pos = 0;

  function parseBlock(minIndent) {
    if (pos >= tokens.length || tokens[pos].indent < minIndent) return null;
    const baseIndent = tokens[pos].indent;

    if (tokens[pos].text.startsWith("- ") || tokens[pos].text === "-") {
      const arr = [];
      while (pos < tokens.length && tokens[pos].indent === baseIndent && (tokens[pos].text.startsWith("- ") || tokens[pos].text === "-")) {
        const tok = tokens[pos++];
        const rest = tok.text === "-" ? "" : tok.text.slice(2).trim();
        if (!rest) {
          const nested = parseBlock(baseIndent + 1);
          arr.push({ value: nested, line: tok.line, ignores: tok.ignores });
        } else if (isMappingLine(rest)) {
          const obj = {};
          const { key, valRaw } = splitKeyValue(rest);
          if (valRaw === "" || valRaw === "|" || valRaw === ">") {
            obj[key] = { value: parseBlockOrScalar(valRaw, baseIndent + 2), line: tok.line, ignores: tok.ignores };
          } else {
            obj[key] = { value: parseScalar(valRaw), line: tok.line, ignores: tok.ignores };
          }
          if (pos < tokens.length && tokens[pos].indent > baseIndent) {
            const extra = parseBlock(tokens[pos].indent);
            if (extra && typeof extra === "object" && !Array.isArray(extra)) {
              Object.assign(obj, extra);
            }
          }
          arr.push({ value: obj, line: tok.line, ignores: tok.ignores });
        } else {
          arr.push({ value: parseScalar(rest), line: tok.line, ignores: tok.ignores });
        }
      }
      return arr;
    }

    const map = {};
    while (pos < tokens.length && tokens[pos].indent === baseIndent) {
      const tok = tokens[pos];
      if (!isMappingLine(tok.text)) break;
      pos++;
      const { key, valRaw } = splitKeyValue(tok.text);
      if (valRaw === "|" || valRaw === ">" || valRaw === "|-" || valRaw === ">-") {
        map[key] = { value: parseBlockOrScalar(valRaw, baseIndent + 1), line: tok.line, ignores: tok.ignores };
      } else if (valRaw === "") {
        const nested = pos < tokens.length && tokens[pos].indent > baseIndent
          ? parseBlock(tokens[pos].indent)
          : null;
        map[key] = { value: nested, line: tok.line, ignores: tok.ignores };
      } else {
        map[key] = { value: parseScalar(valRaw), line: tok.line, ignores: tok.ignores };
      }
    }
    return map;
  }

  function parseBlockOrScalar(indicator, minIndent) {
    if (indicator === "|" || indicator === ">" || indicator === "|-" || indicator === ">-") {
      const lines = [];
      while (pos < tokens.length && tokens[pos].indent >= minIndent) {
        lines.push(tokens[pos++].text);
      }
      return lines.join(indicator.startsWith("|") ? "\n" : " ");
    }
    return parseBlock(minIndent);
  }

  return parseBlock(0) || {};
}

function isMappingLine(text) {
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === quote) quote = null;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === ":" && (i === text.length - 1 || /\s/.test(text[i + 1]))) {
      return true;
    }
  }
  return false;
}

function splitKeyValue(text) {
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === quote) quote = null;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === ":" && (i === text.length - 1 || /\s/.test(text[i + 1]))) {
      const key = text.slice(0, i).trim().replace(/^["']|["']$/g, "");
      const valRaw = text.slice(i + 1).trim();
      return { key, valRaw };
    }
  }
  return { key: text.trim(), valRaw: "" };
}

function isIgnored(ruleId, ...ignoreLists) {
  for (const list of ignoreLists) {
    if (!list) continue;
    if (list.includes("ALL") || list.includes("*") || list.includes(ruleId)) return true;
  }
  return false;
}

export function auditCompose(content, filePath = "docker-compose.yml") {
  const ast = parseComposeYaml(content);
  const findings = [];
  const ruleMap = Object.fromEntries(COMPOSE_RULES.map((r) => [r.id, r]));

  const servicesNode = ast.services && ast.services.value && typeof ast.services.value === "object"
    ? ast.services.value
    : null;

  if (!servicesNode) {
    return { filePath, type: "compose", services: [], findings };
  }

  const serviceNames = Object.keys(servicesNode);

  for (const svcName of serviceNames) {
    const svcEntry = servicesNode[svcName];
    const svc = svcEntry && svcEntry.value && typeof svcEntry.value === "object" ? svcEntry.value : null;
    if (!svc) continue;
    const svcLine = svcEntry.line;
    const svcIgnores = svcEntry.ignores || [];

    const emit = (ruleId, line, message, extraIgnores = []) => {
      if (isIgnored(ruleId, svcIgnores, extraIgnores)) return;
      const meta = ruleMap[ruleId];
      findings.push({
        ruleId,
        severity: meta.severity,
        category: meta.category,
        cis: meta.cis,
        title: meta.title,
        message: `[${svcName}] ${message}`,
        remediation: meta.remediation,
        file: filePath,
        line,
        service: svcName
      });
    };

    if (svc.privileged && svc.privileged.value === true) {
      emit("DXC01", svc.privileged.line, "Service runs with privileged: true.", svc.privileged.ignores);
    }

    if (svc.volumes && Array.isArray(svc.volumes.value)) {
      for (const vol of svc.volumes.value) {
        const volStr = typeof vol.value === "string"
          ? vol.value
          : (vol.value && vol.value.source ? String(vol.value.source.value || "") : "");
        if (volStr.includes("docker.sock")) {
          emit("DXC02", vol.line, `Docker socket mounted (${volStr}).`, vol.ignores);
        }
      }
    }

    if (svc.network_mode && String(svc.network_mode.value) === "host") {
      emit("DXC03", svc.network_mode.line, "Service uses network_mode: host.", svc.network_mode.ignores);
    }

    if (svc.pid && String(svc.pid.value) === "host") {
      emit("DXC04", svc.pid.line, "Service uses pid: host.", svc.pid.ignores);
    }
    if (svc.ipc && String(svc.ipc.value) === "host") {
      emit("DXC04", svc.ipc.line, "Service uses ipc: host.", svc.ipc.ignores);
    }

    if (svc.cap_add) {
      const caps = Array.isArray(svc.cap_add.value) ? svc.cap_add.value : [];
      for (const item of caps) {
        const capVal = typeof item === "object" && item !== null && "value" in item ? item.value : item;
        const capLine = typeof item === "object" && item !== null && "line" in item ? item.line : svc.cap_add.line;
        const capIgnores = typeof item === "object" && item !== null && "ignores" in item ? item.ignores : svc.cap_add.ignores;
        const norm = String(capVal || "").toUpperCase().replace(/^CAP_/, "");
        if (DANGEROUS_CAPS.has(norm)) {
          emit("DXC05", capLine, `Dangerous capability added: ${capVal}.`, capIgnores);
        }
      }
    }

    if (svc.environment && svc.environment.value) {
      if (Array.isArray(svc.environment.value)) {
        for (const item of svc.environment.value) {
          const str = String(item.value || "");
          const eq = str.indexOf("=");
          if (eq !== -1) {
            const k = str.slice(0, eq).trim();
            const v = str.slice(eq + 1).trim();
            if (SECRET_KEY_RE.test(k) && v && !PLACEHOLDER_RE.test(v)) {
              emit("DXC06", item.line, `Plaintext secret in environment variable "${k}".`, item.ignores);
            }
          }
        }
      } else if (typeof svc.environment.value === "object") {
        for (const [k, entry] of Object.entries(svc.environment.value)) {
          const v = entry && entry.value !== null && entry.value !== undefined ? String(entry.value).trim() : "";
          if (SECRET_KEY_RE.test(k) && v && !PLACEHOLDER_RE.test(v)) {
            emit("DXC06", entry.line, `Plaintext secret in environment variable "${k}".`, entry.ignores);
          }
        }
      }
    }

    if (svc.image && typeof svc.image.value === "string") {
      const img = svc.image.value.trim();
      const hasDigest = img.includes("@sha256:");
      const lastSlash = img.lastIndexOf("/");
      const lastColon = img.lastIndexOf(":");
      const tag = lastColon > lastSlash ? img.slice(lastColon + 1) : null;
      if (!hasDigest && (!tag || tag === "latest")) {
        emit("DXC07", svc.image.line, `Service image "${img}" is unpinned (uses :latest or omits tag).`, svc.image.ignores);
      }
    }

    if (svc.ports && Array.isArray(svc.ports.value)) {
      for (const portItem of svc.ports.value) {
        if (typeof portItem.value === "string" || typeof portItem.value === "number") {
          const pStr = String(portItem.value).trim();
          const parts = pStr.replace(/\/(tcp|udp)$/i, "").split(":");
          let hostIp = "0.0.0.0";
          let containerPort = NaN;
          if (parts.length === 1) {
            containerPort = Number(parts[0]);
          } else if (parts.length === 2) {
            containerPort = Number(parts[1]);
          } else if (parts.length >= 3) {
            hostIp = parts[0];
            containerPort = Number(parts[2]);
          }
          if (SENSITIVE_DB_PORTS.has(containerPort) && (hostIp === "0.0.0.0" || hostIp === "" || hostIp === "::")) {
            emit("DXC08", portItem.line, `Sensitive datastore port ${containerPort} exposed on all interfaces ("${pStr}").`, portItem.ignores);
          }
        } else if (portItem.value && typeof portItem.value === "object") {
          const target = Number(portItem.value.target?.value);
          const hostIp = String(portItem.value.host_ip?.value || "0.0.0.0");
          if (SENSITIVE_DB_PORTS.has(target) && (hostIp === "0.0.0.0" || hostIp === "::")) {
            emit("DXC08", portItem.line, `Sensitive datastore port ${target} exposed on all interfaces.`, portItem.ignores);
          }
        }
      }
    }

    const hasMemLimit = Boolean(svc.mem_limit?.value || svc.deploy?.value?.resources?.value?.limits?.value);
    if (!hasMemLimit) {
      emit("DXC09", svcLine, "Service has no memory/CPU resource limits (deploy.resources.limits or mem_limit).");
    }

    if (!svc.read_only || svc.read_only.value !== true) {
      emit("DXC10", svcLine, "Service root filesystem is not set to read_only: true.");
    }
  }

  return {
    filePath,
    type: "compose",
    services: serviceNames,
    findings
  };
}
