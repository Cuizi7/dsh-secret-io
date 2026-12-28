# dsh-secret-io

A lightweight, zero-dependency DeepSeek Harness (`dsh` `0.4.x`) plugin strictly scoped to the **Secret I/O boundary** between humans, the DSH host, and external services — keeping secret plaintext out of LLM context, session logs, and upstream model API requests.

一个面向 DeepSeek Harness（DSH `0.4.x`）的零依赖通用插件，严格聚焦于 **「人 ↔ DSH 宿主 ↔ 外部服务」之间的 Secret I/O 边界**，确保密钥明文绝不进入对话历史、会话日志或 LLM API 请求。

## What It Does

- **Stores secrets in DSH's native credential store** (`ctx.credentials` → `$DSH_HOME/.credentials.yaml`, `0600` permissions, POSIX `refs` namespace) so MCP servers (`${credential:REF}`) and LLM adapters (`apiKeyEnv`) consume saved secrets directly without extra plumbing.
- **No global vault UI**: Managing `.credentials.yaml` globally belongs to DSH itself; this plugin handles only in-conversation secret input and redacted external output.

### Tools Registered

| Tool | Purpose | What the LLM Sees |
| --- | --- | --- |
| `secret_check` | Check whether named credential refs are already configured | `{ ref, configured, source?, writable }` only (no plaintext, no `masked` preview) |
| `secret_request` | Open a password-masked composer card in the active conversation so the user can enter secrets directly into DSH credentials | `{ status, results: [{ ref, outcome, configured }] }` only |
| `secret_render` | Render `${credential:REF}` templates (escaped via `$${credential:REF}`) into local files atomically with `0600` / `0640` / `0400` permissions while honoring `ctx.sandboxPolicy` and `ctx.approval` | `{ ok, outputPath, bytesWritten, mode, refsUsed }` only |
| `secret_exec` | Run a foreground shell command via `ctx.shell` (inheriting DSH sandbox policy and approval escalation) with explicit credential refs injected into `env`, automatic multi-variant stdout/stderr redaction, and spill-file deletion | Redacted stdout/stderr, redaction count, and exit/sandbox markers |

## Password-Masked Composer Input

When the agent calls `secret_request`, the active session's composer temporarily shows a password-masked form:

- Single-line secrets use native `type="password"` with `autocomplete="new-password"`, spellcheck disabled, and an inline Show/Hide eye toggle.
- Multi-line secrets (e.g., PEM private keys) use masked textareas with the same Show/Hide toggle.
- Revealed fields automatically re-mask on clear or blur while preserving unsaved drafts when you switch windows to copy a key.
- Unsubmitted input lives only in memory — never written to `localStorage` or `sessionStorage`.

## Security Boundary

- **Protects against**: Secret plaintext (or leaky partial masks) entering LLM conversation history, session logs, tool results, or upstream LLM API requests.
- **Does not protect against**: An agent with local shell/file permissions intentionally reading `$DSH_HOME/.credentials.yaml` under the same OS user (same boundary as `@deepseek-ai/dsh-credentials-local`).
- **Owner-only transport**: Browser-to-Host RPC endpoints (`dsh-secret-io/watch`, `dsh-secret-io/submit`, `dsh-secret-io/cancel`) run over DSH's transport-independent `ctx.connection.rpc` channel and require `peer.principal.kind === 'owner'`.
- **Safe env denylist**: `secret_exec` rejects `DSH_*`, `PATH`, `HOME`, `SHELL`, `USER`, `LD_*`, `DYLD_*`, `NODE_OPTIONS`, `BASH_ENV`, `ENV`, and `IFS`.

## Installation

Install from a local directory, tarball, or npm package:

```sh
dsh plugin --profile web add dsh-secret-io
```

Or from the DSH Web UI: **Plugins → Add plugin**.

## Configuration (Optional)

In your profile `cordis.patch.yml`:

```yaml
- id: dsh-secret-io
  config:
    watchHoldMs: 25000
    maxFieldsPerRequest: 10
    maxExecRefs: 32
    maxSecretBytes: 131072
```

## Roadmap

- **v2 (`secret_present`)**: Reverse display — when the user asks DSH for a stored secret or secret-bearing snippet (such as a deployed client config URI), the model invokes a present handle and the UI renders a password-masked card fetched directly from the Host on explicit user reveal/copy, without plaintext ever touching the LLM.

## License

MIT
