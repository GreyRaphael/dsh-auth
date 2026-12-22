import { randomBytes } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { chmod, mkdir, rename, rm, writeFile } from 'node:fs/promises'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { DUMMY_HASH, hashPassword, validatePassword, verifyPassword, type PasswordRule } from './crypto.ts'
import { normalizeAllowedHost } from './request-scope.ts'
import { signSessionToken, verifySessionToken } from './session.ts'

const STATE_VERSION = 1
const SECRET_BYTES = 32

/** Durable JSON schema written to `state.json` with mode `0600`. */
export interface PersistedAuthState {
  readonly version: typeof STATE_VERSION
  readonly passwordHash: string | null
  readonly sessionSecret: string
  readonly allowedHosts: readonly string[]
  readonly updatedAt: string | null
}

/** Public status fields derived from the active state without leaking secrets. */
export interface AuthStateSummary {
  readonly configured: boolean
  readonly allowedHosts: readonly string[]
  readonly updatedAt: string | null
}

/** Outcome of updating the managed remote allowlist. */
export type SetAllowedHostsResult =
  | { readonly ok: true; readonly allowedHosts: readonly string[]; readonly removedAny: boolean }
  | { readonly ok: false; readonly invalid: readonly string[] }

/** Outcome of attempting to set or replace the remote access password. */
export type SetPasswordResult =
  | { readonly ok: true; readonly updatedAt: string }
  | { readonly ok: false; readonly missing: readonly PasswordRule[] }

/**
 * Resolve the default durable state file path under `$DSH_HOME/dsh-auth/state.json`.
 * @returns Absolute path to the state file.
 */
export function defaultStatePath(): string {
  const home = process.env.DSH_HOME?.trim() || join(homedir(), '.dsh')
  return join(home, 'dsh-auth', 'state.json')
}

function generateSecret(): string {
  return randomBytes(SECRET_BYTES).toString('base64url')
}

function createInitialState(): PersistedAuthState {
  return {
    version: STATE_VERSION,
    passwordHash: null,
    sessionSecret: generateSecret(),
    allowedHosts: [],
    updatedAt: null,
  }
}

function validateAllowedHostList(input: readonly unknown[]): SetAllowedHostsResult {
  const unique: string[] = []
  const seen = new Set<string>()
  const invalid: string[] = []
  for (const item of input) {
    if (typeof item !== 'string') {
      invalid.push(String(item))
      continue
    }
    const normalized = normalizeAllowedHost(item)
    if (normalized === undefined) {
      invalid.push(item)
      continue
    }
    if (!seen.has(normalized)) {
      seen.add(normalized)
      unique.push(normalized)
    }
  }
  return invalid.length === 0
    ? { ok: true, allowedHosts: unique, removedAny: false }
    : { ok: false, invalid }
}

function parsePersistedState(raw: string, path: string): PersistedAuthState {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch (error) {
    throw new Error(`dsh-auth: invalid JSON in state file ${path}: ${error instanceof Error ? error.message : String(error)}`)
  }
  if (typeof parsed !== 'object' || parsed === null) {
    throw new Error(`dsh-auth: state file ${path} must contain a JSON object`)
  }
  const record = parsed as Record<string, unknown>
  if (record.version !== STATE_VERSION) {
    throw new Error(`dsh-auth: unsupported state version ${String(record.version)} in ${path}`)
  }
  if (record.passwordHash !== null && typeof record.passwordHash !== 'string') {
    throw new Error(`dsh-auth: invalid passwordHash in ${path}`)
  }
  if (typeof record.sessionSecret !== 'string' || record.sessionSecret.length === 0) {
    throw new Error(`dsh-auth: invalid sessionSecret in ${path}`)
  }
  if (record.updatedAt !== null && typeof record.updatedAt !== 'string') {
    throw new Error(`dsh-auth: invalid updatedAt in ${path}`)
  }
  let allowedHosts: readonly string[] = []
  if (record.allowedHosts !== undefined) {
    if (!Array.isArray(record.allowedHosts)) {
      throw new Error(`dsh-auth: invalid allowedHosts in ${path}`)
    }
    const checked = validateAllowedHostList(record.allowedHosts)
    if (!checked.ok) {
      throw new Error(`dsh-auth: invalid allowedHosts entries in ${path}: ${checked.invalid.join(', ')}`)
    }
    allowedHosts = checked.allowedHosts
  }
  // Older state files may include `passwordVersion`; ignore it because secret rotation already revokes sessions.
  return {
    version: STATE_VERSION,
    passwordHash: record.passwordHash,
    sessionSecret: record.sessionSecret,
    allowedHosts,
    updatedAt: record.updatedAt,
  }
}

async function writeAtomicJson(path: string, data: PersistedAuthState): Promise<void> {
  const dir = dirname(path)
  await mkdir(dir, { recursive: true, mode: 0o700 })
  const tmpPath = `${path}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`
  const payload = `${JSON.stringify(data, null, 2)}\n`
  try {
    await writeFile(tmpPath, payload, { encoding: 'utf8', mode: 0o600 })
    await chmod(tmpPath, 0o600)
    await rename(tmpPath, path)
  } catch (error) {
    await rm(tmpPath, { force: true }).catch(() => undefined)
    throw error
  }
}

/** Durable single-password state store backed by an atomic `0600` JSON file. */
export class AuthStateStore {
  readonly path: string
  private state: PersistedAuthState
  private persisted: boolean
  private writeChain: Promise<void> = Promise.resolve()
  private readonly listeners = new Set<() => void>()

  /**
   * Load persisted auth state synchronously, or initialize an unconfigured in-memory state.
   * Throws loudly when an existing state file is corrupt.
   * @param path - Target JSON state file path.
   */
  constructor(path: string = defaultStatePath()) {
    this.path = path
    if (existsSync(path)) {
      this.state = parsePersistedState(readFileSync(path, 'utf8'), path)
      this.persisted = true
    } else {
      this.state = createInitialState()
      this.persisted = false
    }
  }

  /** Whether a remote access password is currently configured. */
  get hasPassword(): boolean {
    return this.state.passwordHash !== null
  }

  /** Normalized remote authorities allowed to reach this instance through dsh-auth. */
  get allowedHosts(): readonly string[] {
    return this.state.allowedHosts
  }

  /** Read public status without exposing secrets or hashes. */
  status(): AuthStateSummary {
    return {
      configured: this.state.passwordHash !== null,
      allowedHosts: [...this.state.allowedHosts],
      updatedAt: this.state.updatedAt,
    }
  }

  /**
   * Verify a candidate password in constant time against the configured hash or dummy hash.
   * @param password - Raw candidate password.
   * @returns True only when a password is configured and matches.
   */
  async verify(password: string): Promise<boolean> {
    const hash = this.state.passwordHash
    const matched = await verifyPassword(password, hash ?? DUMMY_HASH)
    return hash !== null && matched
  }

  /**
   * Verify a signed session cookie token synchronously.
   * @param token - Cookie token value.
   * @param nowMs - Current timestamp in milliseconds.
   * @returns True only when a password is configured and the token is valid for the current epoch.
   */
  verifySession(token: string | undefined, nowMs: number = Date.now()): boolean {
    if (this.state.passwordHash === null) return false
    return verifySessionToken(token, this.state.sessionSecret, nowMs)
  }

  /**
   * Mint a new session token signed with the current secret.
   * @param ttlSeconds - Session lifetime in seconds.
   * @param nowMs - Current timestamp in milliseconds.
   * @returns Signed session token string.
   */
  signSession(ttlSeconds: number, nowMs: number = Date.now()): string {
    return signSessionToken(this.state.sessionSecret, ttlSeconds, nowMs)
  }

  /**
   * Validate, hash, and persist a new remote password while invalidating all previous sessions.
   * @param password - Raw new password.
   * @param minLength - Configured minimum length requirement.
   * @returns Success with update timestamp, or unmet validation rules.
   */
  async setPassword(password: string, minLength: number): Promise<SetPasswordResult> {
    const check = validatePassword(password, minLength)
    if (!check.ok) return check
    const passwordHash = await hashPassword(password)
    const updatedAt = new Date().toISOString()
    await this.commit((current) => ({
      version: STATE_VERSION,
      passwordHash,
      sessionSecret: generateSecret(),
      allowedHosts: current.allowedHosts,
      updatedAt,
    }))
    return { ok: true, updatedAt }
  }

  /** Clear the configured password, disable remote access, and invalidate all sessions while keeping allowedHosts. */
  async clearPassword(): Promise<void> {
    const updatedAt = new Date().toISOString()
    await this.commit((current) => ({
      version: STATE_VERSION,
      passwordHash: null,
      sessionSecret: generateSecret(),
      allowedHosts: current.allowedHosts,
      updatedAt,
    }))
  }

  /**
   * Validate, deduplicate, and persist the remote host allowlist without rotating passwords or sessions.
   * @param hosts - Candidate remote `host` or `host:port` entries.
   * @returns Normalized list and whether any prior entry was removed, or invalid entries.
   */
  async setAllowedHosts(hosts: readonly unknown[]): Promise<SetAllowedHostsResult> {
    const checked = validateAllowedHostList(hosts)
    if (!checked.ok) return checked
    let removedAny = false
    await this.commit((current) => {
      const nextSet = new Set(checked.allowedHosts)
      removedAny = current.allowedHosts.some(entry => !nextSet.has(entry))
      return {
        ...current,
        allowedHosts: checked.allowedHosts,
      }
    })
    return { ok: true, allowedHosts: checked.allowedHosts, removedAny }
  }

  /** Rotate the session secret so every issued cookie stops validating immediately. */
  async revokeSessions(): Promise<void> {
    await this.commit((current) => ({
      ...current,
      sessionSecret: generateSecret(),
    }), this.persisted || this.state.passwordHash !== null)
  }

  /** Subscribe to committed state changes (password or allowedHosts updates). */
  subscribe(listener: () => void): () => void {
    this.listeners.add(listener)
    return () => { this.listeners.delete(listener) }
  }

  private async commit(
    updater: (current: PersistedAuthState) => PersistedAuthState,
    persist: boolean = true,
  ): Promise<void> {
    const task = this.writeChain.then(async () => {
      const next = updater(this.state)
      if (persist) {
        await writeAtomicJson(this.path, next)
        this.persisted = true
      }
      this.state = next
      for (const listener of this.listeners) listener()
    })
    // Keep the queue alive even after a failed write.
    this.writeChain = task.catch(() => undefined)
    await task
  }
}
