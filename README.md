# dockerfile-xray

[![CI](https://github.com/AI-GrandFather/dockerfile-xray/actions/workflows/ci.yml/badge.svg)](https://github.com/AI-GrandFather/dockerfile-xray/actions/workflows/ci.yml)
[![Node](https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen)](https://nodejs.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-blue)](./package.json)
[![npm](https://img.shields.io/npm/v/dockerfile-xray)](https://www.npmjs.com/package/dockerfile-xray)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](./LICENSE)

Zero-dependency **Dockerfile & `docker-compose.yml` security auditor**, **layer bloat estimator**, **cache-bust detector**, **SARIF 2.1.0 reporter**, and **auto-hardener**.

Built on Node.js 20+ standard libraries only (`"dependencies": {}`). Offline, deterministic, and fast enough to run on every commit.

---

![Terminal demo of dockerfile-xray](docs/demo.svg)

Run it without cloning or installing (Node.js 20 or newer):

```bash
npx dockerfile-xray scan Dockerfile.vulnerable
```

[What changed in the latest version](CHANGELOG.md)

## Why `dockerfile-xray`?

Most container linters either require a heavy Go/Haskell binary, skip `docker-compose.yml`, ignore BuildKit heredocs, or tell you what is wrong without showing how much image bloat you save or generating a hardened diff.

`dockerfile-xray` combines five tools in one zero-dependency ESM package:

1. **Real BuildKit-aware Dockerfile parser** (`src/parser.mjs`): handles `# escape=...`, line continuations with interleaved comments, `RUN <<EOF` / `COPY <<EOF` heredocs, multi-stage builds, stage-scoped `ARG`/`ENV` interpolation, flags (`--from=`, `--mount=`), and inline `# xray-ignore=DX001`.
2. **Zero-dep `docker-compose.yml` YAML parser & auditor** (`src/compose.mjs`): line-accurate auditing of `privileged`, `/var/run/docker.sock` mounts, `network_mode: host`, `pid: host`, dangerous `cap_add`, plaintext secrets, unpinned tags, `0.0.0.0` DB ports, resource limits, and `read_only`.
3. **38 rules mapped to CIS Docker Benchmark v1.6** (`DX001`–`DX028` for Dockerfiles, `DXC01`–`DXC10` for Compose): security, supply chain, Shannon-entropy secret detection, layer bloat, and build-cache invalidation.
4. **Multi-stage layer stack model & cache-bust highlighter** (`src/layers.mjs`): estimates final image size (MB), potential MB saved per fix, and pinpoints the exact `COPY . .` line that busts your dependency cache on every edit.
5. **Auto-hardener & rich reporters** (`src/fixer.mjs`, `src/reporters.mjs`, `src/report-html.mjs`): outputs unified diffs, colorized terminal reports, **SARIF 2.1.0** for GitHub Code Scanning, and a **standalone interactive HTML report** (zero CDN links) with a multi-stage layer timeline SVG and side-by-side diff viewer.

---

## Quick Start

```bash
git clone https://github.com/AI-GrandFather/dockerfile-xray.git
cd dockerfile-xray
npm test
```

### Scan a Dockerfile or repository

```bash
node bin/dockerfile-xray.mjs scan examples/
node bin/dockerfile-xray.mjs scan examples/Dockerfile.vulnerable --fix-preview
node bin/dockerfile-xray.mjs scan . --fail-on high
node bin/dockerfile-xray.mjs scan . --json
```

### Generate a hardened unified diff

```bash
node bin/dockerfile-xray.mjs diff examples/Dockerfile.vulnerable
```

### Generate an interactive HTML report (zero external CDN links)

```bash
node bin/dockerfile-xray.mjs report examples/ --out report.html
```

### Generate SARIF 2.1.0 for GitHub Code Scanning

```bash
node bin/dockerfile-xray.mjs sarif . --out xray.sarif --fail-on critical
```

### List all 38 rules

```bash
node bin/dockerfile-xray.mjs rules
```

---

## Inline Ignore Directives

Suppress a specific rule on the next instruction (or trailing on the same line):

```dockerfile
# xray-ignore=DX001,DX019
FROM ubuntu:latest
```

---

## GitHub Actions Integration (SARIF)

```yaml
- name: Run dockerfile-xray
  run: node bin/dockerfile-xray.mjs sarif . --out dockerfile-xray.sarif --fail-on high

- name: Upload SARIF to GitHub Code Scanning
  uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: dockerfile-xray.sarif
```

---

## Rule Highlights

| ID Range | Scope | Examples |
| --- | --- | --- |
| `DX001`–`DX011`, `DX026`–`DX027` | Security & Supply Chain | Unpinned `:latest`, root `USER`, baked `ENV`/`ARG` secrets (pattern + Shannon entropy), `curl \| sh`, `chmod 777`, `sudo`, remote `ADD`, missing `HEALTHCHECK`, SSH/port 22, compilers in final stage, copying `.env`/`.pem` |
| `DX012`–`DX020` | Cache & Layer Bloat | Cache-busting `COPY . .` before `npm ci`/`pip install`/`go mod download`, missing `--no-install-recommends`, uncleaned `/var/lib/apt/lists/*`, split `apt-get update`, `apk add` without `--no-cache`, `pip` without `--no-cache-dir`, consecutive `RUN` layers, heavy base images, missing `.dockerignore` |
| `DX021`–`DX025`, `DX028` | Reliability | Shell-form `CMD`/`ENTRYPOINT`, relative `WORKDIR`, `npm install` vs `npm ci`, `apt-get upgrade`, `cd` in `RUN`, pipes without `pipefail` |
| `DXC01`–`DXC10` | `docker-compose.yml` | `privileged: true`, `docker.sock` mount, `network_mode: host`, `pid: host`, dangerous `cap_add`, plaintext `environment` secrets, unpinned image tags, `0.0.0.0` DB ports, missing resource limits, writable rootfs |

---

## License

MIT © 2026 [Mian Muhammad Athar](https://atharbuilds.com)
