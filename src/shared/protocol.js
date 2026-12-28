export const PLUGIN_ID = 'dsh-secret-io'

export const RPC_CHANNEL = '/api'
export const RPC_PREFIX = 'dsh-secret-io/'

export const RPC_ENDPOINTS = Object.freeze({
  WATCH: 'dsh-secret-io/watch',
  SUBMIT: 'dsh-secret-io/submit',
  CANCEL: 'dsh-secret-io/cancel',
})

export const DEFAULTS = Object.freeze({
  watchHoldMs: 25_000,
  maxFieldsPerRequest: 10,
  maxExecRefs: 32,
  maxSecretBytes: 131_072,
})

export const ALLOWED_FILE_MODES = new Set(['0600', '0640', '0400'])
