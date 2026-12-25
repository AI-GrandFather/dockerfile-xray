/**
 * Zero-dependency Dockerfile parser (BuildKit-compatible).
 *
 * Supports:
 * - Parser directives (# escape=..., # syntax=...)
 * - Line continuations (including interleaved comments)
 * - Heredocs (RUN <<EOF ... EOF, COPY <<EOF /dest ... EOF, quoted & <<- strip)
 * - Multi-stage builds (FROM image AS stage) with global ARG interpolation
 * - Stage-scoped ARG & ENV parsing (modern KEY=VAL and legacy KEY VAL)
 * - Variable interpolation ($VAR, ${VAR}, ${VAR:-default}, ${VAR:+alt})
 * - Instruction flags (--from=, --mount=, --chown=, --platform=, etc.)
 * - JSON exec form vs shell form detection
 * - Inline ignore directives (# xray-ignore=DX001,DX002 or # xray-ignore=all)
 */

const KNOWN_INSTRUCTIONS = new Set([
  "FROM", "RUN", "CMD", "LABEL", "MAINTAINER", "EXPOSE", "ENV",
  "ADD", "COPY", "ENTRYPOINT", "VOLUME", "USER", "WORKDIR", "ARG",
  "ONBUILD", "STOPSIGNAL", "HEALTHCHECK", "SHELL"
]);

export function parseIgnoreComment(text) {
  const m = text.match(/#\s*xray-ignore\s*[:=]\s*([A-Za-z0-9_,\-\s*]+)/i);
  if (!m) return [];
  return m[1]
    .split(/[,\s]+/)
    .map((s) => s.trim().toUpperCase())
    .filter(Boolean);
}

export function interpolate(input, vars) {
  if (!input || !input.includes("$")) return input;
  let out = "";
  let i = 0;
  while (i < input.length) {
    const ch = input[i];
    if (ch === "\\" && input[i + 1] === "$") {
      out += "$";
      i += 2;
      continue;
    }
    if (ch === "$") {
      if (input[i + 1] === "{") {
        const close = input.indexOf("}", i + 2);
        if (close !== -1) {
          const expr = input.slice(i + 2, close);
          const defIdx = expr.indexOf(":-");
          const altIdx = expr.indexOf(":+");
          if (defIdx !== -1) {
            const name = expr.slice(0, defIdx);
            const fallback = expr.slice(defIdx + 2);
            const val = vars[name];
            out += val !== undefined && val !== "" ? val : interpolate(fallback, vars);
          } else if (altIdx !== -1) {
            const name = expr.slice(0, altIdx);
            const alt = expr.slice(altIdx + 2);
            const val = vars[name];
            out += val !== undefined && val !== "" ? interpolate(alt, vars) : "";
          } else {
            out += vars[expr] !== undefined ? vars[expr] : input.slice(i, close + 1);
          }
          i = close + 1;
          continue;
        }
      } else {
        const m = input.slice(i + 1).match(/^([A-Za-z_][A-Za-z0-9_]*)/);
        if (m) {
          const name = m[1];
          out += vars[name] !== undefined ? vars[name] : "$" + name;
          i += 1 + name.length;
          continue;
        }
      }
    }
    out += ch;
    i++;
  }
  return out;
}

function splitTrailingComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === "\\" && quote === '"') {
        i++;
      } else if (ch === quote) {
        quote = null;
      }
    } else if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === "#" && (i === 0 || /\s/.test(line[i - 1]))) {
      return { code: line.slice(0, i).trimEnd(), comment: line.slice(i) };
    }
  }
  return { code: line, comment: "" };
}

function detectHeredocs(text) {
  const results = [];
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === "\\" && quote === '"') i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === "<" && text[i + 1] === "<" && text[i + 2] !== "<") {
      let j = i + 2;
      let stripTabs = false;
      if (text[j] === "-") {
        stripTabs = true;
        j++;
      }
      while (j < text.length && (text[j] === " " || text[j] === "\t")) j++;
      let quoted = false;
      let delimiter = "";
      if (text[j] === "'" || text[j] === '"') {
        const q = text[j++];
        quoted = true;
        while (j < text.length && text[j] !== q) delimiter += text[j++];
        if (text[j] === q) j++;
      } else {
        while (j < text.length && /[A-Za-z0-9_.-]/.test(text[j])) delimiter += text[j++];
      }
      if (delimiter) {
        results.push({ delimiter, stripTabs, quoted });
        i = j - 1;
      }
    }
  }
  return results;
}

function extractFlags(rest) {
  const flags = {};
  let s = rest.trimStart();
  while (s.startsWith("--")) {
    let i = 0;
    let quote = null;
    while (i < s.length) {
      const ch = s[i];
      if (quote) {
        if (ch === "\\" && quote === '"') i++;
        else if (ch === quote) quote = null;
      } else if (ch === "'" || ch === '"') {
        quote = ch;
      } else if (/\s/.test(ch)) {
        break;
      }
      i++;
    }
    const token = s.slice(2, i);
    const eq = token.indexOf("=");
    if (eq !== -1) {
      const k = token.slice(0, eq);
      let v = token.slice(eq + 1);
      if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
        v = v.slice(1, -1);
      }
      if (flags[k] !== undefined) {
        flags[k] = Array.isArray(flags[k]) ? [...flags[k], v] : [flags[k], v];
      } else {
        flags[k] = v;
      }
    } else if (token) {
      flags[token] = true;
    }
    s = s.slice(i).trimStart();
  }
  return { flags, remainder: s };
}

function tryParseJsonArray(text) {
  const trimmed = text.trim();
  if (!trimmed.startsWith("[") || !trimmed.endsWith("]")) return null;
  try {
    const parsed = JSON.parse(trimmed);
    if (Array.isArray(parsed) && parsed.every((x) => typeof x === "string")) {
      return parsed;
    }
  } catch {
    return null;
  }
  return null;
}

function parseEnvPairs(text) {
  const s = text.trim();
  if (!s) return [];
  const firstWs = s.search(/\s/);
  const firstToken = firstWs === -1 ? s : s.slice(0, firstWs);
  if (!firstToken.includes("=")) {
    if (firstWs === -1) return [{ key: firstToken, value: "" }];
    return [{ key: firstToken, value: s.slice(firstWs).trim() }];
  }
  const pairs = [];
  let i = 0;
  while (i < s.length) {
    while (i < s.length && /\s/.test(s[i])) i++;
    if (i >= s.length) break;
    const eq = s.indexOf("=", i);
    if (eq === -1) break;
    const key = s.slice(i, eq).trim();
    i = eq + 1;
    let value = "";
    if (s[i] === '"' || s[i] === "'") {
      const q = s[i++];
      while (i < s.length && s[i] !== q) {
        if (s[i] === "\\" && q === '"' && i + 1 < s.length) {
          value += s[i + 1];
          i += 2;
        } else {
          value += s[i++];
        }
      }
      if (s[i] === q) i++;
    } else {
      while (i < s.length && !/\s/.test(s[i])) {
        if (s[i] === "\\" && i + 1 < s.length) {
          value += s[i + 1];
          i += 2;
        } else {
          value += s[i++];
        }
      }
    }
    if (key) pairs.push({ key, value });
  }
  return pairs;
}

function parseArgDefs(text) {
  const tokens = [];
  let cur = "";
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === "\\" && quote === '"' && i + 1 < text.length) {
        cur += text[++i];
      } else if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
    } else if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur) {
        tokens.push(cur);
        cur = "";
      }
    } else {
      cur += ch;
    }
  }
  if (cur) tokens.push(cur);

  return tokens.map((tok) => {
    const eq = tok.indexOf("=");
    if (eq === -1) return { key: tok, defaultValue: undefined };
    return { key: tok.slice(0, eq), defaultValue: tok.slice(eq + 1) };
  });
}

export function parseImageRef(imageRef) {
  const raw = imageRef.trim();
  let digest = null;
  let withoutDigest = raw;
  const atIdx = raw.indexOf("@");
  if (atIdx !== -1) {
    digest = raw.slice(atIdx + 1);
    withoutDigest = raw.slice(0, atIdx);
  }
  const lastSlash = withoutDigest.lastIndexOf("/");
  const lastColon = withoutDigest.lastIndexOf(":");
  let repoPart = withoutDigest;
  let tag = null;
  if (lastColon > lastSlash) {
    repoPart = withoutDigest.slice(0, lastColon);
    tag = withoutDigest.slice(lastColon + 1);
  }
  return { raw, repository: repoPart, tag, digest };
}

export function parseDockerfile(content, filePath = "Dockerfile") {
  const normalized = content.replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");

  const directives = { escape: "\\", syntax: null };
  let idx = 0;

  while (idx < lines.length) {
    const trimmed = lines[idx].trim();
    if (!trimmed) {
      idx++;
      continue;
    }
    const dirMatch = trimmed.match(/^#\s*(escape|syntax)\s*=\s*(.+)$/i);
    if (dirMatch) {
      const key = dirMatch[1].toLowerCase();
      const val = dirMatch[2].trim();
      if (key === "escape" && (val === "\\" || val === "`")) {
        directives.escape = val;
      } else if (key === "syntax") {
        directives.syntax = val;
      }
      idx++;
      continue;
    }
    break;
  }

  const escapeChar = directives.escape;
  const rawInstructions = [];
  let pendingIgnores = [];

  while (idx < lines.length) {
    const line = lines[idx];
    const trimmed = line.trim();
    if (!trimmed) {
      pendingIgnores = [];
      idx++;
      continue;
    }
    if (trimmed.startsWith("#")) {
      const ig = parseIgnoreComment(trimmed);
      if (ig.length > 0) {
        pendingIgnores = [...pendingIgnores, ...ig];
      }
      idx++;
      continue;
    }

    const startLine = idx + 1;
    const rawParts = [line];
    const logicalParts = [];
    let currentLine = line;
    let trailingIgnores = [];

    const checkTrailing = (l) => {
      const { comment } = splitTrailingComment(l);
      if (comment) {
        const ig = parseIgnoreComment(comment);
        if (ig.length) trailingIgnores.push(...ig);
      }
    };

    while (true) {
      const rtrimmed = currentLine.trimEnd();
      if (rtrimmed.endsWith(escapeChar)) {
        logicalParts.push(rtrimmed.slice(0, -1));
        idx++;
        while (idx < lines.length) {
          const nextTrim = lines[idx].trim();
          if (nextTrim.startsWith("#")) {
            rawParts.push(lines[idx]);
            const ig = parseIgnoreComment(nextTrim);
            if (ig.length) trailingIgnores.push(...ig);
            idx++;
            continue;
          }
          break;
        }
        if (idx < lines.length) {
          currentLine = lines[idx];
          rawParts.push(currentLine);
          continue;
        }
        break;
      } else {
        checkTrailing(currentLine);
        logicalParts.push(currentLine);
        idx++;
        break;
      }
    }

    const combined = logicalParts.join(" ").trim();
    const firstSpace = combined.search(/\s/);
    const keyword = (firstSpace === -1 ? combined : combined.slice(0, firstSpace)).toUpperCase();
    const rest = firstSpace === -1 ? "" : combined.slice(firstSpace + 1).trim();

    const heredocs = [];
    if (keyword === "RUN" || keyword === "COPY") {
      const markers = detectHeredocs(rest);
      for (const marker of markers) {
        const bodyLines = [];
        while (idx < lines.length) {
          const hLine = lines[idx];
          rawParts.push(hLine);
          idx++;
          const check = marker.stripTabs ? hLine.replace(/^\t+/, "") : hLine;
          if (check === marker.delimiter) {
            break;
          }
          bodyLines.push(check);
        }
        heredocs.push({
          delimiter: marker.delimiter,
          quoted: marker.quoted,
          content: bodyLines.join("\n")
        });
      }
    }

    const endLine = idx;
    const ignores = [...new Set([...pendingIgnores, ...trailingIgnores])];
    pendingIgnores = [];

    rawInstructions.push({
      instruction: keyword,
      known: KNOWN_INSTRUCTIONS.has(keyword),
      startLine,
      endLine,
      raw: rawParts.join("\n"),
      args: rest,
      heredocs,
      ignores
    });
  }

  const globalArgs = {};
  const stages = [];
  let currentStage = null;
  const allInstructions = [];

  for (const item of rawInstructions) {
    const { instruction, args } = item;
    if (instruction === "ARG" && !currentStage) {
      const defs = parseArgDefs(args);
      for (const d of defs) {
        globalArgs[d.key] = d.defaultValue !== undefined ? interpolate(d.defaultValue, globalArgs) : "";
      }
      const node = {
        ...item,
        stageIndex: -1,
        stageName: null,
        flags: {},
        parsed: { defs }
      };
      allInstructions.push(node);
      continue;
    }

    if (instruction === "FROM") {
      const { flags, remainder } = extractFlags(args);
      const tokens = remainder.trim().split(/\s+/);
      const rawImage = tokens[0] || "";
      const interpolatedImage = interpolate(rawImage, globalArgs);
      let stageName = null;
      if (tokens.length >= 3 && tokens[1].toUpperCase() === "AS") {
        stageName = tokens[2];
      }
      const imageRef = parseImageRef(interpolatedImage);
      const stageIndex = stages.length;
      currentStage = {
        index: stageIndex,
        name: stageName,
        fromLine: item.startLine,
        baseImage: interpolatedImage,
        rawBaseImage: rawImage,
        imageRef,
        platform: flags.platform || null,
        args: {},
        env: {},
        instructions: [],
        user: null,
        workdir: "/",
        shell: ["/bin/sh", "-c"],
        hasHealthcheck: false,
        exposedPorts: []
      };
      stages.push(currentStage);

      const node = {
        ...item,
        stageIndex,
        stageName,
        flags,
        parsed: { imageRef, rawImage, stageName }
      };
      currentStage.instructions.push(node);
      allInstructions.push(node);
      continue;
    }

    if (!currentStage) {
      const node = { ...item, stageIndex: -1, stageName: null, flags: {}, parsed: {} };
      allInstructions.push(node);
      continue;
    }

    const scopeVars = { ...currentStage.args, ...currentStage.env };
    let flags = {};
    let remainder = args;
    if (["RUN", "COPY", "ADD", "HEALTHCHECK"].includes(instruction)) {
      const extracted = extractFlags(args);
      flags = extracted.flags;
      remainder = extracted.remainder;
    }

    let parsed = {};
    if (instruction === "ARG") {
      const defs = parseArgDefs(args);
      for (const d of defs) {
        if (d.defaultValue !== undefined) {
          currentStage.args[d.key] = interpolate(d.defaultValue, scopeVars);
        } else if (globalArgs[d.key] !== undefined) {
          currentStage.args[d.key] = globalArgs[d.key];
        } else {
          currentStage.args[d.key] = "";
        }
      }
      parsed = { defs };
    } else if (instruction === "ENV") {
      const pairs = parseEnvPairs(args).map((p) => ({
        key: p.key,
        value: interpolate(p.value, scopeVars)
      }));
      for (const p of pairs) {
        currentStage.env[p.key] = p.value;
      }
      parsed = { pairs };
    } else if (instruction === "USER") {
      const resolved = interpolate(args.trim(), scopeVars);
      currentStage.user = resolved;
      parsed = { user: resolved };
    } else if (instruction === "WORKDIR") {
      const resolved = interpolate(args.trim(), scopeVars);
      const isAbsolute = resolved.startsWith("/") || /^[A-Za-z]:[\\/]/.test(resolved) || resolved.startsWith("$");
      currentStage.workdir = isAbsolute ? resolved : (currentStage.workdir.replace(/\/$/, "") + "/" + resolved);
      parsed = { path: resolved, isAbsolute };
    } else if (instruction === "EXPOSE") {
      const ports = interpolate(args, scopeVars)
        .split(/\s+/)
        .filter(Boolean)
        .map((p) => {
          const [numStr, proto = "tcp"] = p.split("/");
          return { raw: p, port: Number(numStr), protocol: proto.toLowerCase() };
        });
      currentStage.exposedPorts.push(...ports);
      parsed = { ports };
    } else if (instruction === "SHELL") {
      const jsonArr = tryParseJsonArray(args);
      if (jsonArr) currentStage.shell = jsonArr;
      parsed = { execForm: Boolean(jsonArr), shell: jsonArr };
    } else if (instruction === "HEALTHCHECK") {
      if (remainder.toUpperCase() === "NONE") {
        currentStage.hasHealthcheck = false;
        parsed = { none: true };
      } else {
        currentStage.hasHealthcheck = true;
        parsed = { none: false, cmd: remainder };
      }
    } else if (instruction === "CMD" || instruction === "ENTRYPOINT") {
      const jsonArr = tryParseJsonArray(args);
      parsed = {
        execForm: Boolean(jsonArr),
        argv: jsonArr,
        command: jsonArr ? jsonArr.join(" ") : args
      };
    } else if (instruction === "RUN") {
      const jsonArr = tryParseJsonArray(remainder);
      const heredocBody = item.heredocs.map((h) => h.content).join("\n");
      const fullCommand = heredocBody ? remainder + "\n" + heredocBody : (jsonArr ? jsonArr.join(" ") : remainder);
      parsed = {
        execForm: Boolean(jsonArr),
        argv: jsonArr,
        command: fullCommand,
        interpolatedCommand: interpolate(fullCommand, scopeVars),
        mounts: flags.mount ? (Array.isArray(flags.mount) ? flags.mount : [flags.mount]) : []
      };
    } else if (instruction === "COPY" || instruction === "ADD") {
      const jsonArr = tryParseJsonArray(remainder);
      let sources = [];
      let dest = "";
      if (jsonArr && jsonArr.length >= 2) {
        sources = jsonArr.slice(0, -1);
        dest = jsonArr[jsonArr.length - 1];
      } else {
        const parts = remainder.split(/\s+/).filter(Boolean);
        if (parts.length >= 2) {
          sources = parts.slice(0, -1);
          dest = parts[parts.length - 1];
        } else if (parts.length === 1) {
          sources = parts;
        }
      }
      parsed = {
        from: flags.from || null,
        chown: flags.chown || null,
        sources: sources.map((s) => interpolate(s, scopeVars)),
        dest: interpolate(dest, scopeVars)
      };
    }

    const node = {
      ...item,
      stageIndex: currentStage.index,
      stageName: currentStage.name,
      flags,
      parsed
    };
    currentStage.instructions.push(node);
    allInstructions.push(node);
  }

  return {
    filePath,
    directives,
    globalArgs,
    stages,
    instructions: allInstructions,
    lineCount: lines.length
  };
}
