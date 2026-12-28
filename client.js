window.__ModuleLoader__.load({
  id: 'dsh-secret-io',
  factory(require) {
    const React = require('react')
    const h = React.createElement

    const RPC_CHANNEL = '/api'
    const EP_WATCH = 'dsh-secret-io/watch'
    const EP_SUBMIT = 'dsh-secret-io/submit'
    const EP_CANCEL = 'dsh-secret-io/cancel'
    const LOCALE_NS = 'dshSecretIo'

    const DICT_EN = {
      title: 'Secure secret input',
      subtitle: 'Saved directly to local DSH credentials — never sent to the model or session log.',
      cancel: 'Cancel',
      save: 'Save securely',
      saving: 'Saving…',
      required: 'Required',
      optional: 'Optional',
      showSecret: 'Show secret',
      hideSecret: 'Hide secret',
      placeholder: 'Enter secret value…',
      multilinePlaceholder: 'Paste multi-line secret…',
      existingConfigured: 'Already configured',
      keepExisting: 'Keep existing value',
      replaceValue: 'Replace',
      readOnlyHint: 'This credential is provided by a read-only source and cannot be overwritten here.',
      missingRequired: 'Please fill in all required secret fields.',
      submitFailed: 'Failed to save credentials. Please try again.',
      cancelFailed: 'Failed to cancel request.',
      privacyFooter: 'Plaintext stays on this host and is never shared with the LLM.',
      multilineMaskedHint: 'Hidden (click eye icon to inspect or edit in plain text)',
    }

    const DICT_ZH = {
      title: '安全密钥输入',
      subtitle: '密钥将直接写入本机 DSH 凭据存储，绝不会进入对话历史或发送给模型。',
      cancel: '取消',
      save: '安全保存',
      saving: '保存中…',
      required: '必填',
      optional: '选填',
      showSecret: '显示密钥',
      hideSecret: '隐藏密钥',
      placeholder: '输入密钥值…',
      multilinePlaceholder: '粘贴多行密钥（如 PEM 私钥）…',
      existingConfigured: '已配置',
      keepExisting: '保留已有值',
      replaceValue: '替换',
      readOnlyHint: '该凭据来自只读来源，无法在此覆盖写入。',
      missingRequired: '请填写所有必填密钥项。',
      submitFailed: '保存凭据失败，请重试。',
      cancelFailed: '取消请求失败。',
      privacyFooter: '明文仅保存在本机宿主凭据库中，模型与会话日志均不可见。',
      multilineMaskedHint: '已隐藏内容（点击右侧眼睛图标可临时查看）',
    }

    const STYLES = `
.dsh-secret-io-card {
  width: 100%;
  box-sizing: border-box;
  border-radius: 16px;
  background: var(--dsw-alias-bg-layer-2);
  border: 1px solid var(--dsw-alias-border-l3);
  color: var(--dsw-alias-label-primary);
  font-family: var(--dsw-font-family, system-ui, sans-serif);
  padding: 16px 18px;
  display: flex;
  flex-direction: column;
  gap: 12px;
  box-shadow: var(--dsw-elevation-panel, 0 2px 12px rgba(0, 0, 0, 0.08));
}
.dsh-secret-io-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}
.dsh-secret-io-title-wrap {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}
.dsh-secret-io-lock {
  width: 18px;
  height: 18px;
  flex-shrink: 0;
  color: var(--dsw-alias-state-business-primary);
}
.dsh-secret-io-title {
  margin: 0;
  font-size: 14px;
  font-weight: 600;
  line-height: 20px;
  color: var(--dsw-alias-label-primary);
}
.dsh-secret-io-reason {
  margin: 2px 0 0;
  font-size: 13px;
  line-height: 19px;
  color: var(--dsw-alias-label-secondary);
  word-break: break-word;
}
.dsh-secret-io-fields {
  display: flex;
  flex-direction: column;
  gap: 12px;
  max-height: 46vh;
  overflow-y: auto;
  padding-right: 2px;
}
.dsh-secret-io-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.dsh-secret-io-field-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.dsh-secret-io-label-group {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  min-width: 0;
}
.dsh-secret-io-label {
  font-size: 13px;
  font-weight: 600;
  color: var(--dsw-alias-label-primary);
}
.dsh-secret-io-ref {
  font-family: var(--ds-font-family-code, ui-monospace, monospace);
  font-size: 11px;
  padding: 1px 6px;
  border-radius: 6px;
  background: var(--dsw-alias-bg-module-platform);
  color: var(--dsw-alias-label-secondary);
}
.dsh-secret-io-badge-req {
  font-size: 11px;
  color: var(--dsw-alias-state-error-primary);
}
.dsh-secret-io-badge-opt {
  font-size: 11px;
  color: var(--dsw-alias-label-tertiary);
}
.dsh-secret-io-desc {
  margin: 0;
  font-size: 12px;
  line-height: 17px;
  color: var(--dsw-alias-label-tertiary);
}
.dsh-secret-io-input-row {
  position: relative;
  display: flex;
  align-items: stretch;
  gap: 6px;
}
.dsh-secret-io-input,
.dsh-secret-io-textarea {
  flex: 1 1 auto;
  min-width: 0;
  box-sizing: border-box;
  border-radius: 10px;
  border: 1px solid var(--dsw-alias-border-l3);
  background: var(--dsw-alias-bg-base);
  color: var(--dsw-alias-label-primary);
  font-family: var(--ds-font-family-code, ui-monospace, monospace);
  font-size: 13px;
  line-height: 20px;
  padding: 8px 40px 8px 12px;
  outline: none;
  transition: border-color 120ms ease;
}
.dsh-secret-io-input:focus,
.dsh-secret-io-textarea:focus {
  border-color: var(--dsw-alias-state-business-primary);
  box-shadow: 0 0 0 2px var(--dsw-alias-state-business-tertiary);
}
.dsh-secret-io-textarea {
  min-height: 82px;
  resize: vertical;
}
.dsh-secret-io-textarea-masked {
  -webkit-text-security: disc;
  text-security: disc;
}
.dsh-secret-io-eye {
  position: absolute;
  right: 6px;
  top: 50%;
  transform: translateY(-50%);
  width: 28px;
  height: 28px;
  border: 0;
  border-radius: 7px;
  background: transparent;
  color: var(--dsw-alias-label-secondary);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  padding: 0;
}
.dsh-secret-io-eye-multiline {
  top: 6px;
  transform: none;
}
.dsh-secret-io-multiline-fallback {
  flex: 1 1 auto;
  min-width: 0;
  min-height: 82px;
  box-sizing: border-box;
  border-radius: 10px;
  border: 1px solid var(--dsw-alias-border-l3);
  background: var(--dsw-alias-bg-base);
  color: var(--dsw-alias-label-secondary);
  font-family: var(--ds-font-family-code, ui-monospace, monospace);
  font-size: 13px;
  line-height: 20px;
  padding: 10px 44px 10px 12px;
  display: flex;
  flex-direction: column;
  justify-content: center;
  gap: 4px;
  cursor: pointer;
}
.dsh-secret-io-eye:hover {
  background: var(--dsw-alias-interactive-bg-hover);
  color: var(--dsw-alias-label-primary);
}
.dsh-secret-io-existing-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 12px;
  border-radius: 10px;
  background: var(--dsw-alias-bg-module-platform);
  border: 1px solid var(--dsw-alias-border-l2);
  font-size: 12px;
  color: var(--dsw-alias-label-secondary);
}
.dsh-secret-io-existing-info {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  overflow: hidden;
}
.dsh-secret-io-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--dsw-alias-state-success-primary);
  flex-shrink: 0;
}
.dsh-secret-io-masked-preview {
  font-family: var(--ds-font-family-code, ui-monospace, monospace);
  color: var(--dsw-alias-label-primary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.dsh-secret-io-link-btn {
  border: 0;
  background: transparent;
  color: var(--dsw-alias-link);
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  padding: 4px 8px;
  border-radius: 6px;
  flex-shrink: 0;
}
.dsh-secret-io-link-btn:hover {
  background: var(--dsw-alias-interactive-bg-hover);
}
.dsh-secret-io-error {
  margin: 0;
  font-size: 12px;
  line-height: 18px;
  color: var(--dsw-alias-state-error-primary);
}
.dsh-secret-io-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding-top: 4px;
  border-top: 1px solid var(--dsw-alias-border-l2);
}
.dsh-secret-io-note {
  margin: 0;
  font-size: 12px;
  color: var(--dsw-alias-label-tertiary);
}
.dsh-secret-io-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-left: auto;
}
.dsh-secret-io-btn {
  height: 34px;
  padding: 0 14px;
  border-radius: 9px;
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  border: 1px solid var(--dsw-alias-border-l3);
  background: transparent;
  color: var(--dsw-alias-label-primary);
  display: inline-flex;
  align-items: center;
  justify-content: center;
}
.dsh-secret-io-btn:hover:not(:disabled) {
  background: var(--dsw-alias-interactive-bg-hover);
}
.dsh-secret-io-btn-primary {
  border-color: transparent;
  background: var(--dsw-alias-button-primary-fill);
  color: var(--dsw-alias-label-primary-inverted);
}
.dsh-secret-io-btn-primary:hover:not(:disabled) {
  background: var(--dsw-alias-button-primary-hover);
}
.dsh-secret-io-btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}
@media (pointer: coarse) {
  .dsh-secret-io-input,
  .dsh-secret-io-textarea {
    font-size: 16px;
    min-height: 44px;
    padding-right: 48px;
  }
  .dsh-secret-io-btn,
  .dsh-secret-io-link-btn {
    min-height: 44px;
  }
  .dsh-secret-io-eye {
    width: 44px;
    height: 44px;
    right: 0;
  }
  .dsh-secret-io-eye-multiline {
    top: 2px;
  }
}
`

    function LockIcon() {
      return h(
        'svg',
        {
          className: 'dsh-secret-io-lock',
          viewBox: '0 0 20 20',
          fill: 'none',
          'aria-hidden': true,
        },
        h('path', {
          d: 'M6.5 9V6.5a3.5 3.5 0 1 1 7 0V9',
          stroke: 'currentColor',
          strokeWidth: '1.6',
          strokeLinecap: 'round',
        }),
        h('rect', {
          x: '4',
          y: '9',
          width: '12',
          height: '8.5',
          rx: '2.2',
          stroke: 'currentColor',
          strokeWidth: '1.6',
        }),
      )
    }

    function EyeIcon({ visible }) {
      if (visible) {
        return h(
          'svg',
          { width: 16, height: 16, viewBox: '0 0 20 20', fill: 'none', 'aria-hidden': true },
          h('path', {
            d: 'M2.5 10s2.8-5 7.5-5 7.5 5 7.5 5-2.8 5-7.5 5-7.5-5-7.5-5Z',
            stroke: 'currentColor',
            strokeWidth: '1.5',
          }),
          h('circle', { cx: '10', cy: '10', r: '2.2', stroke: 'currentColor', strokeWidth: '1.5' }),
        )
      }
      return h(
        'svg',
        { width: 16, height: 16, viewBox: '0 0 20 20', fill: 'none', 'aria-hidden': true },
        h('path', {
          d: 'M3 3l14 14M8.4 8.4a2.2 2.2 0 0 0 3.2 3.2M5.7 5.9C3.9 7.1 2.7 9 2.5 10c.8 1.6 3.5 5 7.5 5 1.5 0 2.9-.4 4.1-1.1M10 5c4 0 6.7 3.4 7.5 5-.3.6-1 1.7-2 2.7',
          stroke: 'currentColor',
          strokeWidth: '1.5',
          strokeLinecap: 'round',
        }),
      )
    }

    function fallbackTranslator(ctx) {
      const locale = ctx.get ? ctx.get('locale') : ctx.locale
      if (locale && typeof locale.bind === 'function') {
        const bound = locale.bind(LOCALE_NS)
        return (key) => {
          const val = bound(key)
          return val && val !== key ? val : DICT_EN[key] || key
        }
      }
      const isZh = typeof navigator !== 'undefined' && /^zh\b/i.test(navigator.language || '')
      const dict = isZh ? DICT_ZH : DICT_EN
      return (key) => dict[key] || DICT_EN[key] || key
    }

    function supportsTextSecurity() {
      return (
        typeof CSS !== 'undefined' &&
        typeof CSS.supports === 'function' &&
        (CSS.supports('-webkit-text-security', 'disc') || CSS.supports('text-security', 'disc'))
      )
    }

    function createComposerCard(ctx) {
      return function SecretRequestComposer(props) {
        const req = props.matched
        const t = typeof props.t === 'function'
          ? (k) => {
              const v = props.t(k)
              return v && v !== k ? v : DICT_EN[k] || k
            }
          : fallbackTranslator(ctx)

        const [values, setValues] = React.useState(() => {
          const init = {}
          for (const f of req.fields) init[f.ref] = ''
          return init
        })
        const [keepMap, setKeepMap] = React.useState(() => {
          const init = {}
          for (const f of req.fields) init[f.ref] = Boolean(f.existing && f.existing.configured)
          return init
        })
        const [revealed, setRevealed] = React.useState({})
        const [submitting, setSubmitting] = React.useState(false)
        const [error, setError] = React.useState('')
        const inputRefs = React.useRef({})

        React.useEffect(() => {
          const firstEditable = req.fields.find((f) => !(f.existing && f.existing.configured) && f.existing?.writable !== false)
          if (firstEditable && inputRefs.current[firstEditable.ref]) {
            inputRefs.current[firstEditable.ref].focus()
          }
        }, [req.requestId])

        const handleCancel = React.useCallback(async () => {
          if (submitting) return
          setSubmitting(true)
          setError('')
          try {
            const res = await ctx.connection.rpc.call(RPC_CHANNEL, EP_CANCEL, { requestId: req.requestId })
            if (!res || !res.ok) {
              setError((res && res.error && res.error.message) || t('cancelFailed'))
              setSubmitting(false)
            }
          } catch {
            setError(t('cancelFailed'))
            setSubmitting(false)
          }
        }, [req.requestId, submitting])

        const handleSubmit = React.useCallback(
          async (ev) => {
            if (ev && typeof ev.preventDefault === 'function') ev.preventDefault()
            if (submitting) return
            setError('')

            const entries = []
            for (const f of req.fields) {
              const isKeeping = Boolean(keepMap[f.ref]) && Boolean(f.existing && f.existing.configured)
              const val = values[f.ref] || ''
              if (isKeeping) {
                entries.push({ ref: f.ref, action: 'keep' })
              } else if (val.length > 0) {
                entries.push({ ref: f.ref, action: 'set', value: val })
              } else if (!f.required) {
                entries.push({ ref: f.ref, action: 'skip' })
              } else {
                setError(t('missingRequired'))
                if (inputRefs.current[f.ref]) inputRefs.current[f.ref].focus()
                return
              }
            }

            setSubmitting(true)
            try {
              const res = await ctx.connection.rpc.call(RPC_CHANNEL, EP_SUBMIT, {
                requestId: req.requestId,
                entries,
              })
              if (!res || !res.ok) {
                setError((res && res.error && res.error.message) || t('submitFailed'))
                setSubmitting(false)
              }
            } catch {
              setError(t('submitFailed'))
              setSubmitting(false)
            }
          },
          [req.requestId, req.fields, keepMap, values, submitting],
        )

        const handleCardKeyDown = (ev) => {
          if (ev.key === 'Escape' && !ev.isComposing && !submitting) {
            ev.preventDefault()
            ev.stopPropagation()
            handleCancel()
          }
        }

        const fieldNodes = req.fields.map((f, idx) => {
          const configured = Boolean(f.existing && f.existing.configured)
          const writable = !f.existing || f.existing.writable !== false
          const keeping = configured && Boolean(keepMap[f.ref])
          const isVisible = Boolean(revealed[f.ref])
          const inputId = `dsh-secret-io-${req.requestId}-${f.ref}`
          const toggleId = `${inputId}-toggle`

          const onBlur = (ev) => {
            if (typeof document !== 'undefined' && typeof document.hasFocus === 'function' && !document.hasFocus()) {
              return
            }
            const nextTarget = ev.relatedTarget
            if (nextTarget && nextTarget.id === toggleId) {
              return
            }
            if (revealed[f.ref]) {
              setRevealed((prev) => ({ ...prev, [f.ref]: false }))
            }
          }

          const onChange = (ev) => {
            const nextVal = ev.target.value
            setValues((prev) => ({ ...prev, [f.ref]: nextVal }))
            if (nextVal.length === 0 && revealed[f.ref]) {
              setRevealed((prev) => ({ ...prev, [f.ref]: false }))
            }
            if (error) setError('')
          }

          const onKeyDown = (ev) => {
            if (!f.multiline && ev.key === 'Enter' && !ev.isComposing && !ev.shiftKey) {
              ev.preventDefault()
              const nextField = req.fields.slice(idx + 1).find((nf) => {
                const nfKeeping = Boolean(nf.existing && nf.existing.configured && keepMap[nf.ref])
                return !nfKeeping && !(values[nf.ref] && values[nf.ref].length > 0)
              })
              if (nextField && inputRefs.current[nextField.ref]) {
                inputRefs.current[nextField.ref].focus()
              } else {
                handleSubmit()
              }
            }
          }

          let controlNode
          if (keeping) {
            controlNode = h(
              'div',
              { className: 'dsh-secret-io-existing-bar' },
              h(
                'div',
                { className: 'dsh-secret-io-existing-info' },
                h('span', { className: 'dsh-secret-io-dot', 'aria-hidden': true }),
                h('span', null, t('existingConfigured')),
                f.existing && f.existing.masked
                  ? h('span', { className: 'dsh-secret-io-masked-preview' }, f.existing.masked)
                  : null,
              ),
              writable
                ? h(
                    'button',
                    {
                      type: 'button',
                      className: 'dsh-secret-io-link-btn',
                      disabled: submitting,
                      onClick: () => {
                        setKeepMap((prev) => ({ ...prev, [f.ref]: false }))
                        setTimeout(() => {
                          if (inputRefs.current[f.ref]) inputRefs.current[f.ref].focus()
                        }, 0)
                      },
                    },
                    t('replaceValue'),
                  )
                : null,
            )
          } else if (!writable) {
            controlNode = h('p', { className: 'dsh-secret-io-desc' }, t('readOnlyHint'))
          } else {
            const commonProps = {
              id: inputId,
              ref: (el) => {
                inputRefs.current[f.ref] = el
              },
              value: values[f.ref] || '',
              onChange,
              onBlur,
              onKeyDown,
              disabled: submitting,
              autoComplete: 'new-password',
              spellCheck: false,
              autoCorrect: 'off',
              autoCapitalize: 'off',
              'data-1p-ignore': 'true',
              'data-lpignore': 'true',
              'aria-required': f.required ? 'true' : 'false',
            }

            const canMaskTextarea = supportsTextSecurity()
            const curVal = values[f.ref] || ''
            let inputEl
            if (f.multiline && !isVisible && !canMaskTextarea) {
              inputEl = h(
                'div',
                {
                  id: inputId,
                  tabIndex: submitting ? -1 : 0,
                  role: 'textbox',
                  'aria-multiline': 'true',
                  'aria-label': f.label || f.ref,
                  className: 'dsh-secret-io-multiline-fallback',
                  onClick: () => setRevealed((prev) => ({ ...prev, [f.ref]: true })),
                  onPaste: (ev) => {
                    const pasted = ev.clipboardData && ev.clipboardData.getData('text')
                    if (typeof pasted === 'string' && pasted.length > 0) {
                      ev.preventDefault()
                      setValues((prev) => ({ ...prev, [f.ref]: pasted }))
                    }
                  },
                },
                curVal.length > 0
                  ? h('span', null, '•'.repeat(Math.min(curVal.length, 32)))
                  : h('span', null, t('multilineMaskedHint')),
              )
            } else if (f.multiline) {
              inputEl = h('textarea', {
                ...commonProps,
                className: `dsh-secret-io-textarea${isVisible ? '' : ' dsh-secret-io-textarea-masked'}`,
                placeholder: t('multilinePlaceholder'),
                rows: 3,
              })
            } else {
              inputEl = h('input', {
                ...commonProps,
                type: isVisible ? 'text' : 'password',
                className: 'dsh-secret-io-input',
                placeholder: t('placeholder'),
              })
            }

            controlNode = h(
              'div',
              { className: 'dsh-secret-io-input-row' },
              inputEl,
              h(
                'button',
                {
                  id: toggleId,
                  type: 'button',
                  className: `dsh-secret-io-eye${f.multiline ? ' dsh-secret-io-eye-multiline' : ''}`,
                  disabled: submitting,
                  'aria-label': isVisible ? t('hideSecret') : t('showSecret'),
                  'aria-pressed': isVisible ? 'true' : 'false',
                  title: isVisible ? t('hideSecret') : t('showSecret'),
                  onMouseDown: (ev) => ev.preventDefault(),
                  onClick: () => setRevealed((prev) => ({ ...prev, [f.ref]: !prev[f.ref] })),
                },
                h(EyeIcon, { visible: isVisible }),
              ),
            )
          }

          return h(
            'div',
            { key: f.ref, className: 'dsh-secret-io-field' },
            h(
              'div',
              { className: 'dsh-secret-io-field-head' },
              h(
                'div',
                { className: 'dsh-secret-io-label-group' },
                h('label', { className: 'dsh-secret-io-label', htmlFor: inputId }, f.label || f.ref),
                f.label && f.label !== f.ref ? h('code', { className: 'dsh-secret-io-ref' }, f.ref) : null,
                h(
                  'span',
                  { className: f.required ? 'dsh-secret-io-badge-req' : 'dsh-secret-io-badge-opt' },
                  f.required ? t('required') : t('optional'),
                ),
              ),
              configured && !keeping
                ? h(
                    'button',
                    {
                      type: 'button',
                      className: 'dsh-secret-io-link-btn',
                      disabled: submitting,
                      onClick: () => {
                        setValues((prev) => ({ ...prev, [f.ref]: '' }))
                        setRevealed((prev) => ({ ...prev, [f.ref]: false }))
                        setKeepMap((prev) => ({ ...prev, [f.ref]: true }))
                      },
                    },
                    t('keepExisting'),
                  )
                : null,
            ),
            f.description ? h('p', { className: 'dsh-secret-io-desc' }, f.description) : null,
            controlNode,
          )
        })

        return h(
          'form',
          {
            className: 'dsh-secret-io-card',
            'data-dsh-secret-io-card': req.requestId,
            onSubmit: handleSubmit,
            onKeyDown: handleCardKeyDown,
            noValidate: true,
          },
          h(
            'div',
            { className: 'dsh-secret-io-header' },
            h(
              'div',
              { style: { minWidth: 0 } },
              h(
                'div',
                { className: 'dsh-secret-io-title-wrap' },
                h(LockIcon),
                h('h3', { className: 'dsh-secret-io-title' }, t('title')),
              ),
              h('p', { className: 'dsh-secret-io-reason' }, req.reason),
            ),
          ),
          h('div', { className: 'dsh-secret-io-fields' }, fieldNodes),
          error ? h('p', { className: 'dsh-secret-io-error', role: 'alert' }, error) : null,
          h(
            'div',
            { className: 'dsh-secret-io-footer' },
            h('p', { className: 'dsh-secret-io-note' }, t('privacyFooter')),
            h(
              'div',
              { className: 'dsh-secret-io-actions' },
              h(
                'button',
                {
                  type: 'button',
                  className: 'dsh-secret-io-btn',
                  disabled: submitting,
                  onClick: handleCancel,
                },
                t('cancel'),
              ),
              h(
                'button',
                {
                  type: 'submit',
                  className: 'dsh-secret-io-btn dsh-secret-io-btn-primary',
                  disabled: submitting,
                },
                submitting ? t('saving') : t('save'),
              ),
            ),
          ),
        )
      }
    }

    return {
      inject: ['slots', 'connection'],
      apply(ctx) {
        const locale = ctx.get ? ctx.get('locale') : ctx.locale
        if (locale && typeof locale.register === 'function') {
          ctx.effect(() => locale.register(LOCALE_NS, { en: DICT_EN, zh: DICT_ZH }), 'dsh-secret-io: locale')
        }

        ctx.effect(() => {
          if (typeof document === 'undefined' || !document.head) return undefined
          const styleEl = document.createElement('style')
          styleEl.setAttribute('data-dsh-secret-io', '1')
          styleEl.textContent = STYLES
          document.head.appendChild(styleEl)
          return () => styleEl.remove()
        }, 'dsh-secret-io: styles')

        const ComposerCard = createComposerCard(ctx)
        const activeSlots = new Map()

        function syncRequests(requests) {
          const nextById = new Map()
          for (const req of Array.isArray(requests) ? requests : []) {
            if (req && typeof req.requestId === 'string') {
              nextById.set(req.requestId, req)
            }
          }

          for (const [id, entry] of activeSlots.entries()) {
            if (!nextById.has(id)) {
              entry.dispose()
              activeSlots.delete(id)
            }
          }

          for (const [id, req] of nextById.entries()) {
            if (activeSlots.has(id)) continue
            const select = (owner) => (owner && owner.sessionId === req.sessionId ? req : null)
            const dispose = ctx.slots.inject('conversation.composer', () =>
              ctx.slots.register(
                {
                  name: 'conversation.composer',
                  priority: 5,
                  locale: LOCALE_NS,
                  select,
                },
                ComposerCard,
              ),
            )
            activeSlots.set(id, { req, dispose })
          }
        }

        function clearAllSlots() {
          for (const entry of activeSlots.values()) {
            try {
              entry.dispose()
            } catch {
              // Ignore teardown error
            }
          }
          activeSlots.clear()
        }

        ctx.effect(() => {
          let stopped = false
          let loopGen = 0
          let currentVersion
          let inFlightController = null
          let retryTimer = null
          let backoffMs = 500

          const scheduleNext = (delayMs, gen) => {
            if (stopped || gen !== loopGen) return
            clearTimeout(retryTimer)
            retryTimer = setTimeout(() => pollLoop(gen), delayMs)
          }

          async function pollLoop(gen) {
            if (stopped || gen !== loopGen) return
            const controller = new AbortController()
            inFlightController = controller
            try {
              const res = await ctx.connection.rpc.call(
                RPC_CHANNEL,
                EP_WATCH,
                currentVersion === undefined ? {} : { sinceVersion: currentVersion },
                controller.signal,
              )
              if (stopped || gen !== loopGen) return
              if (res && res.ok && res.value) {
                backoffMs = 500
                currentVersion = res.value.version
                syncRequests(res.value.requests)
                scheduleNext(0, gen)
                return
              }
            } catch {
              // Handled below via backoff
            }
            if (stopped || gen !== loopGen) return
            const delay = backoffMs
            backoffMs = Math.min(backoffMs * 2, 10_000)
            scheduleNext(delay, gen)
          }

          const offReset = ctx.on('connection/reset', () => {
            if (stopped) return
            loopGen += 1
            currentVersion = undefined
            backoffMs = 500
            if (inFlightController) inFlightController.abort()
            scheduleNext(50, loopGen)
          })

          pollLoop(loopGen)

          return () => {
            stopped = true
            loopGen += 1
            clearTimeout(retryTimer)
            if (inFlightController) inFlightController.abort()
            if (typeof offReset === 'function') offReset()
            clearAllSlots()
          }
        }, 'dsh-secret-io: watch')
      },
    }
  },
})
