import { useCallback, useEffect, useState, type CSSProperties, type FormEvent, type ReactElement } from 'react'
import { formatMessage, type AuthLocaleKey } from './locales.ts'

interface AuthStatusResponse {
  readonly configured: boolean
  readonly allowedHosts: readonly string[]
  readonly updatedAt: string | null
  readonly allowsRemoteAuthorities: boolean
  readonly isLoopback: boolean
  readonly minPasswordLength: number
  readonly sessionTtlDays: number
}

interface AuthMutationResponse {
  readonly ok: boolean
  readonly error?: string
  readonly missing?: readonly string[]
  readonly invalid?: readonly string[]
  readonly allowedHosts?: readonly string[]
  readonly updatedAt?: string
  readonly reloginRequired?: boolean
}

/** Props supplied to the `settings.section` component by DSH 0.3. */
export interface AuthSettingsSectionProps {
  readonly t: (key: AuthLocaleKey) => string
  readonly close?: () => void
}

const styles = {
  root: {
    display: 'flex',
    flexDirection: 'column',
    gap: 16,
    maxWidth: 620,
    color: 'var(--dsw-alias-label-primary)',
    fontSize: 13,
    lineHeight: 1.5,
  } satisfies CSSProperties,
  header: {
    display: 'flex',
    flexDirection: 'column',
    gap: 6,
  } satisfies CSSProperties,
  titleRow: {
    display: 'flex',
    alignItems: 'center',
    gap: 8,
    flexWrap: 'wrap',
  } satisfies CSSProperties,
  title: {
    margin: 0,
    fontSize: 18,
    fontWeight: 600,
    color: 'var(--dsw-alias-label-primary)',
  } satisfies CSSProperties,
  desc: {
    margin: 0,
    fontSize: 13,
    color: 'var(--dsw-alias-label-secondary)',
  } satisfies CSSProperties,
  badge: (active: boolean): CSSProperties => ({
    display: 'inline-flex',
    alignItems: 'center',
    padding: '2px 8px',
    borderRadius: 999,
    fontSize: 12,
    fontWeight: 500,
    border: `1px solid ${active ? 'var(--dsw-alias-state-success-primary, #16a34a)' : 'var(--dsw-alias-border-l2)'}`,
    color: active ? 'var(--dsw-alias-state-success-primary, #16a34a)' : 'var(--dsw-alias-label-secondary)',
  }),
  card: {
    display: 'flex',
    flexDirection: 'column',
    gap: 12,
    padding: 16,
    borderRadius: 'var(--dsw-radius-md, 10px)',
    border: '1px solid var(--dsw-alias-border-l2)',
    background: 'var(--dsw-alias-bg-layer-2, transparent)',
  } satisfies CSSProperties,
  sectionTitle: {
    margin: 0,
    fontSize: 14,
    fontWeight: 600,
    color: 'var(--dsw-alias-label-primary)',
  } satisfies CSSProperties,
  metaGrid: {
    display: 'grid',
    gridTemplateColumns: 'minmax(120px, auto) 1fr',
    gap: '6px 16px',
    margin: 0,
  } satisfies CSSProperties,
  metaKey: {
    color: 'var(--dsw-alias-label-secondary)',
  } satisfies CSSProperties,
  metaVal: {
    margin: 0,
    color: 'var(--dsw-alias-label-primary)',
  } satisfies CSSProperties,
  notice: (tone: 'warn' | 'error' | 'ok'): CSSProperties => ({
    padding: '10px 12px',
    borderRadius: 'var(--dsw-radius-sm, 8px)',
    border: `1px solid ${tone === 'error' ? 'var(--dsw-alias-state-error-primary, #dc2626)' : tone === 'ok' ? 'var(--dsw-alias-state-success-primary, #16a34a)' : 'var(--dsw-alias-border-l2)'}`,
    color: tone === 'error' ? 'var(--dsw-alias-state-error-primary, #dc2626)' : tone === 'ok' ? 'var(--dsw-alias-state-success-primary, #16a34a)' : 'var(--dsw-alias-label-primary)',
    fontSize: 13,
    display: 'flex',
    flexDirection: 'column',
    gap: 8,
  }),
  hostList: {
    display: 'flex',
    flexDirection: 'column',
    gap: 8,
    margin: 0,
    padding: 0,
    listStyle: 'none',
  } satisfies CSSProperties,
  hostItem: {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 12,
    padding: '8px 10px',
    borderRadius: 'var(--dsw-radius-sm, 8px)',
    border: '1px solid var(--dsw-alias-border-l2)',
    background: 'var(--dsw-alias-bg-layer-1, rgba(127, 127, 127, 0.06))',
  } satisfies CSSProperties,
  hostCode: {
    fontSize: 13,
    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
    wordBreak: 'break-all',
  } satisfies CSSProperties,
  addHostRow: {
    display: 'flex',
    gap: 8,
    alignItems: 'center',
    flexWrap: 'wrap',
  } satisfies CSSProperties,
  field: {
    display: 'flex',
    flexDirection: 'column',
    gap: 6,
  } satisfies CSSProperties,
  label: {
    fontSize: 13,
    fontWeight: 500,
    color: 'var(--dsw-alias-label-primary)',
  } satisfies CSSProperties,
  input: {
    height: 36,
    padding: '0 10px',
    borderRadius: 'var(--dsw-radius-sm, 8px)',
    border: '1px solid var(--dsw-alias-border-l2)',
    background: 'var(--dsw-alias-bg-layer-1, transparent)',
    color: 'var(--dsw-alias-label-primary)',
    fontSize: 14,
  } satisfies CSSProperties,
  hint: {
    margin: 0,
    fontSize: 12,
    color: 'var(--dsw-alias-label-tertiary, var(--dsw-alias-label-secondary))',
  } satisfies CSSProperties,
  row: {
    display: 'flex',
    alignItems: 'center',
    gap: 8,
    flexWrap: 'wrap',
  } satisfies CSSProperties,
  button: (variant: 'primary' | 'secondary' | 'danger', disabled: boolean): CSSProperties => ({
    height: 34,
    padding: '0 14px',
    borderRadius: 'var(--dsw-radius-sm, 8px)',
    border: variant === 'secondary' ? '1px solid var(--dsw-alias-border-l2)' : '0',
    background: variant === 'primary'
      ? 'var(--dsw-alias-state-business-primary, #2563eb)'
      : variant === 'danger'
        ? 'var(--dsw-alias-state-error-primary, #dc2626)'
        : 'transparent',
    color: variant === 'secondary' ? 'var(--dsw-alias-label-primary)' : '#ffffff',
    fontSize: 13,
    fontWeight: 500,
    cursor: disabled ? 'not-allowed' : 'pointer',
    opacity: disabled ? 0.6 : 1,
  }),
}

function mapMissingRule(rule: string, minLength: number, t: AuthSettingsSectionProps['t']): string {
  switch (rule) {
    case 'minLength':
      return formatMessage(t('errMinLength'), { min: minLength })
    case 'maxLength':
      return t('errMaxLength')
    case 'uppercase':
      return t('errUppercase')
    case 'lowercase':
      return t('errLowercase')
    case 'digit':
      return t('errDigit')
    default:
      return t('errGeneric')
  }
}

function mapApiError(payload: AuthMutationResponse, minLength: number, t: AuthSettingsSectionProps['t']): string {
  if (payload.error === 'weak_password' && payload.missing && payload.missing.length > 0) {
    return payload.missing.map(rule => mapMissingRule(rule, minLength, t)).join(' ')
  }
  if (payload.error === 'invalid_host') return t('errInvalidHost')
  if (payload.error === 'invalid_current_password') return t('errInvalidCurrent')
  if (payload.error === 'loopback_required') return t('errLoopbackRequired')
  return t('errGeneric')
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<{ readonly ok: boolean; readonly data: T }> {
  const response = await fetch(url, { credentials: 'same-origin', ...init })
  const data = await response.json() as T
  return { ok: response.ok, data }
}

/**
 * Render the single-password remote access configuration page inside DSH Settings.
 * @param props - Localized dictionary binding from `dshAuth`.
 * @returns Settings section UI element.
 */
export function AuthSettingsSection({ t }: AuthSettingsSectionProps): ReactElement {
  const [status, setStatus] = useState<AuthStatusResponse | undefined>(undefined)
  const [loadFailed, setLoadFailed] = useState(false)
  const [currentPassword, setCurrentPassword] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | undefined>(undefined)
  const [notice, setNotice] = useState<string | undefined>(undefined)
  const [confirmingClear, setConfirmingClear] = useState(false)
  const [hostDraft, setHostDraft] = useState('')

  const loadStatus = useCallback(async (): Promise<void> => {
    setLoadFailed(false)
    try {
      const { ok, data } = await requestJson<AuthStatusResponse>('/auth/api/status')
      if (!ok) throw new Error('status request failed')
      setStatus(data)
    } catch {
      setLoadFailed(true)
    }
  }, [])

  useEffect(() => {
    void loadStatus()
  }, [loadStatus])

  const onSubmit = useCallback(async (event: FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault()
    if (!status) return
    setError(undefined)
    setNotice(undefined)
    if (status.configured && !status.isLoopback && currentPassword.length === 0) {
      setError(t('errCurrentRequired'))
      return
    }
    if (password !== confirmPassword) {
      setError(t('errMismatch'))
      return
    }
    setBusy(true)
    try {
      const { ok, data } = await requestJson<AuthMutationResponse>('/auth/api/password', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          password,
          ...(status.configured && !status.isLoopback ? { currentPassword } : {}),
        }),
      })
      if (!ok || !data.ok) {
        setError(mapApiError(data, status.minPasswordLength, t))
        return
      }
      if (data.reloginRequired) {
        window.location.assign('/auth/login')
        return
      }
      setCurrentPassword('')
      setPassword('')
      setConfirmPassword('')
      setNotice(t('okSaved'))
      await loadStatus()
    } catch {
      setError(t('errGeneric'))
    } finally {
      setBusy(false)
    }
  }, [confirmPassword, currentPassword, loadStatus, password, status, t])

  const onRevokeSessions = useCallback(async (): Promise<void> => {
    setBusy(true)
    setError(undefined)
    setNotice(undefined)
    try {
      const { ok, data } = await requestJson<AuthMutationResponse>('/auth/api/sessions/revoke', { method: 'POST' })
      if (!ok || !data.ok) {
        setError(mapApiError(data, status?.minPasswordLength ?? 8, t))
        return
      }
      if (data.reloginRequired) {
        window.location.assign('/auth/login')
        return
      }
      setNotice(t('okRevoked'))
    } catch {
      setError(t('errGeneric'))
    } finally {
      setBusy(false)
    }
  }, [status, t])

  const onClearPassword = useCallback(async (): Promise<void> => {
    setBusy(true)
    setError(undefined)
    setNotice(undefined)
    try {
      const { ok, data } = await requestJson<AuthMutationResponse>('/auth/api/password', { method: 'DELETE' })
      if (!ok || !data.ok) {
        setError(mapApiError(data, status?.minPasswordLength ?? 8, t))
        return
      }
      setConfirmingClear(false)
      setNotice(t('okCleared'))
      await loadStatus()
    } catch {
      setError(t('errGeneric'))
    } finally {
      setBusy(false)
    }
  }, [loadStatus, status, t])

  const onLogout = useCallback(async (): Promise<void> => {
    setBusy(true)
    setError(undefined)
    try {
      const response = await fetch('/auth/logout', { method: 'POST', credentials: 'same-origin' })
      if (!response.ok) {
        setError(t('errGeneric'))
        return
      }
      window.location.assign('/auth/login')
    } catch {
      setError(t('errGeneric'))
    } finally {
      setBusy(false)
    }
  }, [t])

  const saveAllowedHosts = useCallback(async (nextHosts: readonly string[], clearDraft: boolean): Promise<void> => {
    setBusy(true)
    setError(undefined)
    setNotice(undefined)
    try {
      const { ok, data } = await requestJson<AuthMutationResponse>('/auth/api/hosts', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ hosts: nextHosts }),
      })
      if (!ok || !data.ok) {
        setError(mapApiError(data, status?.minPasswordLength ?? 8, t))
        return
      }
      if (clearDraft) setHostDraft('')
      setNotice(t('okHostsSaved'))
      await loadStatus()
    } catch {
      setError(t('errGeneric'))
    } finally {
      setBusy(false)
    }
  }, [loadStatus, status, t])

  const onAddHost = useCallback((event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault()
    if (!status) return
    const trimmed = hostDraft.trim()
    if (!trimmed) return
    void saveAllowedHosts([...status.allowedHosts, trimmed], true)
  }, [hostDraft, saveAllowedHosts, status])

  const onRemoveHost = useCallback((target: string): void => {
    if (!status) return
    void saveAllowedHosts(status.allowedHosts.filter(entry => entry !== target), false)
  }, [saveAllowedHosts, status])

  if (loadFailed) {
    return (
      <div style={styles.root}>
        <div style={styles.notice('error')} role="alert">
          <span>{t('loadError')}</span>
          <div>
            <button type="button" style={styles.button('secondary', false)} onClick={() => void loadStatus()}>
              {t('retry')}
            </button>
          </div>
        </div>
      </div>
    )
  }

  if (!status) {
    return <div style={styles.root}><p style={styles.desc}>{t('loading')}</p></div>
  }

  return (
    <div style={styles.root}>
      <header style={styles.header}>
        <div style={styles.titleRow}>
          <h2 style={styles.title}>{t('title')}</h2>
          <span style={styles.badge(status.configured)}>
            {status.configured ? t('statusConfigured') : t('statusUnconfigured')}
          </span>
        </div>
        <p style={styles.desc}>{t('description')}</p>
      </header>

      <section style={styles.card}>
        <dl style={styles.metaGrid}>
          <dt style={styles.metaKey}>{t('sourceLabel')}</dt>
          <dd style={styles.metaVal}>{status.isLoopback ? t('sourceLoopback') : t('sourceRemote')}</dd>
          <dt style={styles.metaKey}>{t('ttlLabel')}</dt>
          <dd style={styles.metaVal}>{formatMessage(t('ttlDays'), { days: status.sessionTtlDays })}</dd>
          {status.updatedAt ? (
            <>
              <dt style={styles.metaKey}>{t('updatedLabel')}</dt>
              <dd style={styles.metaVal}>{new Date(status.updatedAt).toLocaleString()}</dd>
            </>
          ) : null}
        </dl>
      </section>

      {error ? <div style={styles.notice('error')} role="alert">{error}</div> : null}
      {notice ? <div style={styles.notice('ok')} role="status">{notice}</div> : null}

      <section style={styles.card}>
        <h3 style={styles.sectionTitle}>{t('hostsTitle')}</h3>
        <p style={styles.hint}>{t('hostsDescription')}</p>
        {status.allowedHosts.length === 0 ? (
          <div style={status.allowsRemoteAuthorities ? styles.hint : styles.notice('warn')}>
            {status.allowsRemoteAuthorities ? t('hostsExternalNote') : t('hostsEmpty')}
          </div>
        ) : (
          <ul style={styles.hostList}>
            {status.allowedHosts.map(entry => (
              <li key={entry} style={styles.hostItem}>
                <code style={styles.hostCode}>{entry}</code>
                {status.isLoopback ? (
                  <button
                    type="button"
                    style={styles.button('secondary', busy)}
                    disabled={busy}
                    onClick={() => onRemoveHost(entry)}
                  >
                    {t('hostsRemove')}
                  </button>
                ) : null}
              </li>
            ))}
          </ul>
        )}
        {status.allowedHosts.length > 0 && status.allowsRemoteAuthorities ? (
          <p style={styles.hint}>{t('hostsExternalNote')}</p>
        ) : null}
        {status.isLoopback ? (
          <form onSubmit={onAddHost} style={styles.addHostRow}>
            <input
              type="text"
              value={hostDraft}
              onChange={(event) => setHostDraft(event.target.value)}
              placeholder={t('hostsPlaceholder')}
              style={{ ...styles.input, flex: 1, minWidth: 220 }}
              disabled={busy}
              aria-label={t('hostsTitle')}
            />
            <button type="submit" style={styles.button('primary', busy || !hostDraft.trim())} disabled={busy || !hostDraft.trim()}>
              {t('hostsAdd')}
            </button>
          </form>
        ) : (
          <p style={styles.hint}>{t('hostsLoopbackHint')}</p>
        )}
      </section>

      <section style={styles.card}>
        <h3 style={styles.sectionTitle}>
          {status.configured ? t('formTitleChange') : t('formTitleSet')}
        </h3>
        <form onSubmit={(event) => void onSubmit(event)} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {status.configured && !status.isLoopback ? (
              <div style={styles.field}>
                <label htmlFor="dsh-auth-current-password" style={styles.label}>{t('currentPassword')}</label>
                <input
                  id="dsh-auth-current-password"
                  type="password"
                  autoComplete="current-password"
                  value={currentPassword}
                  onChange={(event) => setCurrentPassword(event.target.value)}
                  style={styles.input}
                  disabled={busy}
                  required
                />
              </div>
            ) : null}
            <div style={styles.field}>
              <label htmlFor="dsh-auth-new-password" style={styles.label}>{t('newPassword')}</label>
              <input
                id="dsh-auth-new-password"
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                style={styles.input}
                disabled={busy}
                required
              />
              <p style={styles.hint}>{formatMessage(t('passwordRule'), { min: status.minPasswordLength })}</p>
            </div>
            <div style={styles.field}>
              <label htmlFor="dsh-auth-confirm-password" style={styles.label}>{t('confirmPassword')}</label>
              <input
                id="dsh-auth-confirm-password"
                type="password"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(event) => setConfirmPassword(event.target.value)}
                style={styles.input}
                disabled={busy}
                required
              />
            </div>
            <div style={styles.row}>
              <button type="submit" style={styles.button('primary', busy)} disabled={busy}>
                {busy ? t('submitting') : status.configured ? t('submitChange') : t('submitSet')}
              </button>
            </div>
          </form>
      </section>

      {status.configured || !status.isLoopback ? (
        <section style={styles.card}>
          <h3 style={styles.sectionTitle}>{t('actionsTitle')}</h3>
          <div style={styles.row}>
            {status.configured ? (
              <button type="button" style={styles.button('secondary', busy)} disabled={busy} onClick={() => void onRevokeSessions()}>
                {t('revokeSessions')}
              </button>
            ) : null}
            {status.configured && status.isLoopback && !confirmingClear ? (
              <button type="button" style={styles.button('danger', busy)} disabled={busy} onClick={() => setConfirmingClear(true)}>
                {t('clearPassword')}
              </button>
            ) : null}
            {!status.isLoopback ? (
              <button type="button" style={styles.button('secondary', busy)} disabled={busy} onClick={() => void onLogout()}>
                {t('logout')}
              </button>
            ) : null}
          </div>
          {confirmingClear ? (
            <div style={styles.notice('warn')}>
              <span>{t('clearConfirmHint')}</span>
              <div style={styles.row}>
                <button type="button" style={styles.button('danger', busy)} disabled={busy} onClick={() => void onClearPassword()}>
                  {t('confirmClear')}
                </button>
                <button type="button" style={styles.button('secondary', busy)} disabled={busy} onClick={() => setConfirmingClear(false)}>
                  {t('cancel')}
                </button>
              </div>
            </div>
          ) : null}
        </section>
      ) : null}
    </div>
  )
}
