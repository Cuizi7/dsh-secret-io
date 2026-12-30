# Changelog

All notable changes to `dsh-secret-io` are documented in this file.

## [0.1.2] - 2026-12-29

### Added
- `secret_exec` now supports background execution (`run_in_background: true`) via DSH's native `ctx.jobs` registry (`kind: "secret-exec"`), reusing `job_output`, `job_kill`, `job_list`, and completion wakeups without adding extra tools; explicit `timeoutMs` expiries report `timed out after <ms>ms` in job status detail to distinguish timeouts from manual `job_kill` cancellations.
- Streaming cross-chunk secret redactor (`redactor.createStream()`) to catch secrets split across incremental stdout/stderr polls, with immediate newline flushing for single-line secrets, hidden `spillPath`, and automatic spill-file deletion on job settlement.
- `secret_exec` now reports resolved `cwd` in both structured output (`presentationMeta` included) and rendered text, prefers `workingDirectory.ensure()`, and documents ephemeral `/tmp` behavior under `workspace-write` sandboxes (e.g. Linux bubblewrap).

### Changed
- Updated plugin display titles to `Secret Input & Exec` (`en`) / `安全密钥输入与执行` (`zh`) and highlighted `secret_exec` background execution & streaming redaction in package/README copy.
- Normalized `package.json` `repository.url` to `git+https://...` format.

## [0.1.1] - 2026-12-29

### Changed
- Updated plugin display titles to `Secret input` (`en`) and `安全密钥输入` (`zh`) to accurately reflect v1 scope (secret input & safe external consumption).
- Added localized plugin detail docs (`README.md` / `README.zh.md`) with real desktop and mobile screenshots (`docs/screenshots/desktop.png`, `docs/screenshots/mobile.png`).
- Added open-source package metadata (`author`, `repository`, `homepage`, `bugs`, `dsh-plugin` keyword) and GitHub Actions CI workflow (Node 22 & 24).

## [0.1.0] - 2026-12-29

### Added
- Four Host tools for DeepSeek Harness (`0.4.x`): `secret_check`, `secret_request`, `secret_render`, and `secret_exec`.
- Password-masked `conversation.composer` takeover card with Show/Hide eye toggle, auto-remask on blur/clear, multiline support (with non-WebKit fallback), existing-credential preview & replace flow, and responsive desktop/mobile (`390px`) layout aligned with DSH's native chat column.
- Owner-only exact Fetch routes (`/api/dsh-secret-io/{watch,submit,cancel}`) with strict JSON content-type, payload size cap, and `Cache-Control: no-store`.
- Atomic `0600`/`0640`/`0400` `${credential:REF}` template rendering honoring `ctx.sandboxPolicy` and `ctx.approval` with `realpath` symlink-escape protection.
- Sandboxed `secret_exec` with explicit env ref injection, reserved env denylist, multi-variant stdout/stderr redaction, and spill-file cleanup.
- English and Chinese localization (`locale/en.json`, `locale/zh.json`) and original SVG icon.
