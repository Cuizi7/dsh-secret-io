import { renderSecretExecText } from './exec.js'

const ESCALATION_PROPERTIES = {
  sandbox_permissions: {
    type: 'string',
    enum: ['workspace-write', 'danger-full-access'],
    description:
      'Optional narrower-to-wider sandbox override requested only after a sandbox denial; triggers a user approval prompt.',
  },
  justification: {
    type: 'string',
    description: 'One-sentence reason required when requesting wider sandbox_permissions.',
  },
}

export function createSecretCheckTool(service) {
  return {
    name: 'secret_check',
    description:
      'Check whether one or more credential references are already stored in DSH credentials without ever reading or exposing secret values. Note: configured: true only means a value is stored locally — it does NOT validate the secret against any upstream service. `source` indicates where the value comes from (e.g. "file", "env", "project-env", "home-env"). If writable: false, the credential comes from a read-only source and cannot be overwritten via secret_request — tell the user to update that source directly. Always check before calling secret_request, and never ask the user to paste secrets into chat.',
    host: 'independent',
    isConcurrencySafe: () => true,
    parameters: {
      type: 'object',
      properties: {
        refs: {
          type: 'array',
          items: { type: 'string' },
          description: 'POSIX environment-variable-style credential names to inspect, e.g. ["EXA_API_KEY", "XRAY_UUID"].',
        },
      },
      required: ['refs'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          results: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                ref: { type: 'string' },
                configured: { type: 'boolean' },
                source: { type: 'string' },
                writable: { type: 'boolean' },
              },
              required: ['ref', 'configured', 'writable'],
              additionalProperties: false,
            },
          },
        },
        required: ['results'],
        additionalProperties: false,
      },
      render(_args, value) {
        return [{ type: 'text', text: JSON.stringify(value, null, 2) }]
      },
    },
    execute(args) {
      return service.checkSecrets(args)
    },
  }
}

export function createSecretRequestTool(service) {
  return {
    name: 'secret_request',
    description:
      'Open a password-masked input card in the active conversation so the user can enter one or more secrets directly into DSH credentials without exposing any plaintext to the LLM or session log. Already-configured fields show a masked preview to the user and are kept (outcome: "kept") unless the user clicks Replace and submits a new value (outcome: "saved"); cancelling (status: "cancelled") never modifies existing stored values. Never ask the user to paste API keys, passwords, UUIDs, or private keys in chat; call this tool instead.',
    host: 'independent',
    isConcurrencySafe: () => false,
    parameters: {
      type: 'object',
      properties: {
        reason: {
          type: 'string',
          description:
            'Short, direct explanation of why these secrets are needed (one concise sentence). Do not repeat privacy or non-disclosure disclaimers — the card already displays a fixed local-only privacy notice.',
        },
        fields: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              ref: {
                type: 'string',
                description: 'POSIX credential reference name, e.g. "EXA_API_KEY" or "XRAY_UUID".',
              },
              label: {
                type: 'string',
                description: 'Optional display label shown above the password input.',
              },
              description: {
                type: 'string',
                description:
                  'Optional brief format or usage hint (e.g. "Standard UUID format"). Keep concise and do not repeat privacy disclaimers or chat-safety reminders.',
              },
              multiline: {
                type: 'boolean',
                description: 'Set true for multi-line secrets such as PEM private keys (default false).',
              },
              required: {
                type: 'boolean',
                description: 'Whether the user must provide or keep a value (default true).',
              },
            },
            required: ['ref'],
            additionalProperties: false,
          },
          description: 'Ordered list of secret fields to collect (1 to 10 unique refs).',
        },
      },
      required: ['reason', 'fields'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          status: {
            type: 'string',
            enum: ['submitted', 'cancelled'],
          },
          results: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                ref: { type: 'string' },
                outcome: {
                  type: 'string',
                  enum: ['saved', 'kept', 'skipped', 'cancelled'],
                },
                configured: { type: 'boolean' },
              },
              required: ['ref', 'outcome', 'configured'],
              additionalProperties: false,
            },
          },
        },
        required: ['status', 'results'],
        additionalProperties: false,
      },
      render(_args, value) {
        return [{ type: 'text', text: JSON.stringify(value, null, 2) }]
      },
    },
    execute(args, exec) {
      return service.requestSecrets(args, exec)
    },
  }
}

export function createSecretRenderTool(service, { allowEscalation }) {
  const properties = {
    templatePath: {
      type: 'string',
      description: 'Path to a template file containing ${credential:REF} placeholders (mutually exclusive with template).',
    },
    template: {
      type: 'string',
      description: 'Inline template text containing ${credential:REF} placeholders (mutually exclusive with templatePath). Escape literals as $${credential:REF}.',
    },
    outputPath: {
      type: 'string',
      description: 'Destination file path written atomically with restricted permissions.',
    },
    mode: {
      type: 'string',
      enum: ['0600', '0640', '0400'],
      description: 'POSIX file mode applied to the created file (default "0600").',
    },
    overwrite: {
      type: 'boolean',
      description: 'Whether to overwrite an existing file at outputPath (default true).',
    },
    ...(allowEscalation ? ESCALATION_PROPERTIES : {}),
  }

  return {
    name: 'secret_render',
    description:
      'Render a template containing ${credential:REF} placeholders using stored DSH credentials and write the output file atomically with 0600 permissions without exposing any secret values to the LLM. Fails before touching disk if any referenced credential is missing.',
    isConcurrencySafe: () => false,
    parameters: {
      type: 'object',
      properties,
      required: ['outputPath'],
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          ok: { type: 'boolean' },
          outputPath: { type: 'string' },
          bytesWritten: { type: 'integer' },
          mode: { type: 'string' },
          refsUsed: {
            type: 'array',
            items: { type: 'string' },
          },
        },
        required: ['ok', 'outputPath', 'bytesWritten', 'mode', 'refsUsed'],
        additionalProperties: false,
      },
      render(_args, value) {
        return [{ type: 'text', text: JSON.stringify(value, null, 2) }]
      },
    },
    execute(args, exec) {
      return service.renderTemplate(args, exec)
    },
  }
}

export function createSecretExecTool(service, { allowEscalation, allowBackground = false }) {
  const properties = {
    description: {
      type: 'string',
      description: 'Concise 5-10 word description of the command being run.',
    },
    command: {
      type: 'string',
      description: 'Bash command referencing injected secrets only via environment variables (e.g. "$XRAY_UUID").',
    },
    refs: {
      type: 'array',
      items: { type: 'string' },
      description: 'Explicit list of DSH credential reference names to inject as environment variables.',
    },
    workdir: {
      type: 'string',
      description: 'Optional working directory override (relative paths resolve from session cwd).',
    },
    timeoutMs: {
      type: 'number',
      description: allowBackground
        ? 'Optional execution timeout in milliseconds (kills the process on expiry; omitted with run_in_background means no timeout).'
        : 'Optional execution timeout in milliseconds.',
    },
    ...(allowBackground
      ? {
          run_in_background: {
            type: 'boolean',
            description:
              'Run in the background and return a job id immediately (collect streaming redacted output with job_output, stop with job_kill). Omit timeoutMs for no timeout, or pass timeoutMs to kill on expiry.',
          },
        }
      : {}),
    ...(allowEscalation ? ESCALATION_PROPERTIES : {}),
  }

  return {
    name: 'secret_exec',
    description:
      'Execute a shell command inside DSH sandbox policy with explicit DSH credentials injected as environment variables. Each call runs in a fresh shell; under workspace-write sandboxes (such as Linux bubblewrap), /tmp may be an ephemeral per-call tmpfs that is NOT shared across tool calls — write files that must persist across calls into the workspace (cwd). Redaction covers captured stdout and stderr (including streaming background output) and discards spill files — it does NOT redact files written to disk or outbound network requests made by the command itself, so keep commands narrowly scoped.',
    isConcurrencySafe: () => false,
    parameters: {
      type: 'object',
      properties,
      required: ['description', 'command', 'refs'],
      additionalProperties: false,
    },
    output: {
      schema: {
        oneOf: [
          {
            type: 'object',
            properties: {
              kind: { type: 'string', const: 'background' },
              jobId: { type: 'string' },
              cwd: { type: 'string' },
              timeoutMs: { type: 'number' },
              shortRefs: {
                type: 'array',
                items: { type: 'string' },
              },
            },
            required: ['kind', 'jobId'],
            additionalProperties: false,
          },
          {
            type: 'object',
            properties: {
              kind: { type: 'string', const: 'foreground' },
              cwd: { type: 'string' },
              exitCode: { oneOf: [{ type: 'integer' }, { type: 'null' }] },
              signal: { oneOf: [{ type: 'string' }, { type: 'null' }] },
              timedOut: { type: 'boolean' },
              aborted: { type: 'boolean' },
              timeoutMs: { type: 'number' },
              stdout: { type: 'string' },
              stderr: { type: 'string' },
              stdoutTruncated: { type: 'boolean' },
              stderrTruncated: { type: 'boolean' },
              redactedCount: { type: 'integer' },
              shortRefs: {
                type: 'array',
                items: { type: 'string' },
              },
              sandbox: {
                type: 'object',
                properties: {
                  mode: { type: 'string' },
                  denied: { type: 'boolean' },
                  runnerFailed: { type: 'boolean' },
                },
                required: ['mode', 'denied'],
                additionalProperties: false,
              },
              canEscalate: { type: 'boolean' },
            },
            required: [
              'kind',
              'exitCode',
              'signal',
              'timedOut',
              'aborted',
              'timeoutMs',
              'stdout',
              'stderr',
              'stdoutTruncated',
              'stderrTruncated',
              'redactedCount',
              'canEscalate',
            ],
            additionalProperties: false,
          },
        ],
      },
      render(_args, value) {
        return [{ type: 'text', text: renderSecretExecText(value) }]
      },
      presentationMeta(_args, value) {
        return typeof value?.cwd === 'string' && value.cwd.length > 0 ? { cwd: value.cwd } : undefined
      },
    },
    execute(args, exec) {
      return service.execWithSecrets(args, exec)
    },
  }
}
