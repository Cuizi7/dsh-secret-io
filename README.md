# dsh-secret-io

English | [中文](README.zh.md)

A lightweight, zero-dependency [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) (`dsh` `0.4.x`) plugin for **secure human secret input and safe external-service consumption** — keeping secret plaintext out of LLM context, session logs, and upstream model API requests.

## Screenshots

### Desktop

![Desktop password-masked secret input card in an active DSH conversation](docs/screenshots/desktop.png)

### Mobile

![Mobile narrow-screen password-masked secret input card](docs/screenshots/mobile.png)

## Why This Plugin

When an agent helps you configure an MCP server (such as Metaso or Exa) or deploy a service (such as an Xray config with a UUID), you shouldn't have to paste API keys into chat or SSH in manually to edit files:

- **Native DSH credential store**: Secrets are written directly from the browser card to `ctx.credentials` (`$DSH_HOME/.credentials.yaml`, `0600`, POSIX `refs` namespace), so MCP servers (`${credential:REF}`) and LLM adapters (`apiKeyEnv`) consume them natively.
- **Strictly scoped**: Does not add a global credentials manager UI (DSH owns `.credentials.yaml` management); focuses purely on in-conversation masked input and safe secret consumption.
- **Zero runtime dependencies & zero install scripts**: Pure ESM JavaScript (`index.js` + `client.js`), easy to audit.

## Tools Registered

| Tool | Purpose | What the LLM Sees |
| --- | --- | --- |
| `secret_check` | Check whether named credential refs are stored locally in DSH credentials | `{ ref, configured, source?, writable }` only (no plaintext, no `masked` preview) |
| `secret_request` | Open a password-masked composer card in the active conversation so the user can enter secrets directly into DSH credentials | `{ status, results: [{ ref, outcome, configured }] }` only |
| `secret_render` | Render `${credential:REF}` templates (escape literals as `$${credential:REF}`) into files atomically with `0600` / `0640` / `0400` permissions while honoring `ctx.sandboxPolicy` and `ctx.approval` | `{ ok, outputPath, bytesWritten, mode, refsUsed }` only |
| `secret_exec` | Run a foreground shell command via `ctx.shell` (inheriting DSH sandbox policy and approval escalation) with explicit credential refs injected into `env`, multi-variant stdout/stderr redaction, and spill-file deletion | Redacted stdout/stderr, redaction count, and exit/sandbox markers |

## Password-Masked Composer Input

When the agent calls `secret_request`, the active session's composer shows a centered takeover card aligned with the conversation column (desktop and mobile):

- Native `type="password"` with `autocomplete="new-password"`, spellcheck disabled, and an inline Show/Hide eye toggle.
- Multi-line support (e.g., PEM private keys) with WebKit text-security masking and a non-WebKit masked fallback.
- Already-configured fields display a masked preview and stay unchanged unless you click **Replace** and save.
- Auto-remasks on clear or blur while preserving unsaved drafts when switching windows to copy a key; unsubmitted values stay strictly in memory (never written to `localStorage` or `sessionStorage`).

## Installation

### Via CLI

```sh
dsh plugin --profile web add dsh-secret-io
```

### Via DSH Web UI

Open **Plugins → Add plugin** and enter `dsh-secret-io` (or install from a configured plugin market index).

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

## Security Boundary

- **Protects against**: Secret plaintext (or leaky partial masks) entering LLM conversation history, session logs, search caches, tool results, or upstream model API requests.
- **Does not protect against**: An agent with local shell/file access intentionally reading `$DSH_HOME/.credentials.yaml` under the same OS user (same model as `@deepseek-ai/dsh-credentials-local`).
- **Owner-only transport**: Host endpoints (`/api/dsh-secret-io/{watch,submit,cancel}`) register as exact Fetch routes via `ctx.connection.fetch.register` and require `peer.principal.kind === 'owner'` with strict `Content-Type: application/json`, bounded body size, and `Cache-Control: no-store`.
- **Sandbox confinement**: Under `workspace-write`, `secret_render` restricts writes to `workspaceRoot` and configured `additionalWritableRoots` (excluding shared `/tmp`) and resolves symlinks via `realpath` before writing.
- **Env denylist**: `secret_exec` blocks injecting `DSH_*`, `PATH`, `HOME`, `SHELL`, `USER`, `LD_*`, `DYLD_*`, `NODE_OPTIONS`, `BASH_ENV`, `ENV`, and `IFS`. Redaction applies to captured stdout/stderr and discards truncated spill files (it does not redact files written to disk or outbound network requests made by the command itself).

## Development

```sh
npm test
```

## Roadmap

- **Reverse secret display (`secret_present`, planned)**: Let the user ask DSH to display a stored secret or generated config snippet in a masked card fetched directly from the Host on explicit reveal/copy without touching LLM context.

## License

[MIT](LICENSE)
