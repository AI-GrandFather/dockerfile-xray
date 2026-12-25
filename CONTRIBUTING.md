# Contributing to dockerfile-xray

Thank you for considering contributing to `dockerfile-xray`.

## Design Principles

1. **Zero external dependencies**: Everything runs on Node.js 20+ built-ins only. Do not add entries to `dependencies` or `devDependencies`.
2. **Real parsing, not naive regexes**: Dockerfile and Compose rules should inspect structured AST nodes from `src/parser.mjs` and `src/compose.mjs`.
3. **Deterministic & offline**: No network calls during scanning or testing.
4. **Actionable findings**: Every rule must have a stable ID (`DX0xx` or `DXCxx`), severity, CIS Docker Benchmark reference (when applicable), exact line number, and concrete remediation.

## Adding a Rule

1. Register the rule metadata in `src/rules.mjs` (`RULES`) or `src/compose.mjs` (`COMPOSE_RULES`).
2. Add the detection logic with inline ignore support (`# xray-ignore=DX0xx`).
3. If the fix is mechanically safe, add a rewrite in `src/fixer.mjs`.
4. Add positive and negative test cases in `test/run.mjs`.
5. Run `npm test` and verify all tests pass.
