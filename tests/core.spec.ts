import { createHmac } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { hashPassword, validatePassword, verifyPassword } from '../src/crypto.ts'
import {
  evaluateAllowedHostTrust,
  isHtmlNavigation,
  isLoopbackHostname,
  isLoopbackRequest,
  matchesAllowedHost,
  normalizeAllowedHost,
  RateLimiter,
  sanitizeNext,
} from '../src/request-scope.ts'
import { buildClearCookie, buildSessionCookie, getHeader, parseCookie, shouldUseSecureCookie, signSessionToken, verifySessionToken } from '../src/session.ts'
import { AuthStateStore } from '../src/state.ts'

const tempDirs: string[] = []

function makeTempStateFile(): string {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-auth-core-'))
  tempDirs.push(dir)
  return join(dir, 'dsh-auth', 'state.json')
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true })
})

describe('password validation and scrypt hashing', () => {
  it('enforces configurable minimum length plus uppercase, lowercase, and digit', () => {
    expect(validatePassword('Abc1234', 8)).toEqual({ ok: false, missing: ['minLength'] })
    expect(validatePassword('abcdefgh', 8)).toEqual({ ok: false, missing: ['uppercase', 'digit'] })
    expect(validatePassword('ABCDEFGH', 8)).toEqual({ ok: false, missing: ['lowercase', 'digit'] })
    expect(validatePassword('Abcdefgh', 8)).toEqual({ ok: false, missing: ['digit'] })
    expect(validatePassword('12345678', 8)).toEqual({ ok: false, missing: ['uppercase', 'lowercase'] })
    expect(validatePassword('Abcdef12', 8)).toEqual({ ok: true })
    expect(validatePassword('Abcdef12', 12)).toEqual({ ok: false, missing: ['minLength'] })
    expect(validatePassword(`Aa1${'x'.repeat(126)}`, 8)).toEqual({ ok: false, missing: ['maxLength'] })
  })

  it('hashes and verifies with random salts and rejects malformed hashes', async () => {
    const h1 = await hashPassword('Abcdef12')
    const h2 = await hashPassword('Abcdef12')
    expect(h1).not.toBe(h2)
    expect(await verifyPassword('Abcdef12', h1)).toBe(true)
    expect(await verifyPassword('Abcdef13', h1)).toBe(false)
    expect(await verifyPassword('Abcdef12', 'not-a-hash')).toBe(false)
    expect(await verifyPassword('Abcdef12', 'scrypt$0$8$1$abc$def')).toBe(false)
  })
})

describe('session tokens and cookies', () => {
  it('signs and verifies tokens bound to secret and expiry, including legacy payloads with v', () => {
    const now = 1_700_000_000_000
    const token = signSessionToken('secret-1', 60, now)
    expect(verifySessionToken(token, 'secret-1', now + 59_000)).toBe(true)
    expect(verifySessionToken(token, 'secret-1', now + 60_000)).toBe(false)
    expect(verifySessionToken(token, 'secret-2', now)).toBe(false)
    expect(verifySessionToken(`${token}x`, 'secret-1', now)).toBe(false)
    expect(verifySessionToken('malformed', 'secret-1', now)).toBe(false)

    // Legacy tokens carrying `{ v, exp }` remain valid when signed with the active secret.
    const legacyPayload = Buffer.from(JSON.stringify({ v: 2, exp: now + 60_000 }), 'utf8').toString('base64url')
    const legacySig = createHmac('sha256', 'secret-1').update(legacyPayload).digest('base64url')
    expect(verifySessionToken(`${legacyPayload}.${legacySig}`, 'secret-1', now + 10_000)).toBe(true)
  })

  it('parses, formats, and decides Secure cookie attributes accurately', () => {
    expect(parseCookie('foo=bar; dsh_auth=abc.def; baz=1', 'dsh_auth')).toBe('abc.def')
    expect(parseCookie('foo=bar', 'dsh_auth')).toBeUndefined()
    expect(buildSessionCookie('dsh_auth', 'tok', 3600, false)).toBe('dsh_auth=tok; Max-Age=3600; Path=/; HttpOnly; SameSite=Lax')
    expect(buildSessionCookie('dsh_auth', 'tok', 3600, true)).toContain('; Secure')
    expect(buildClearCookie('dsh_auth', false)).toBe('dsh_auth=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax')

    expect(shouldUseSecureCookie('always', 'http:', {})).toBe(true)
    expect(shouldUseSecureCookie('never', 'https:', {})).toBe(false)
    expect(shouldUseSecureCookie('auto', 'http:', {})).toBe(false)
    expect(shouldUseSecureCookie('auto', 'https:', {})).toBe(true)
    expect(shouldUseSecureCookie('auto', 'http:', { 'x-forwarded-proto': 'https, http' })).toBe(true)

    expect(getHeader({ Host: 'dsh.gewei.fun:8443', Cookie: 'dsh_auth=tok' }, 'host')).toBe('dsh.gewei.fun:8443')
    expect(getHeader({ Cookie: ['a=1', 'b=2'] }, 'cookie')).toBe('a=1')
    expect(getHeader(new Headers({ Host: 'dsh.gewei.fun:8443' }), 'host')).toBe('dsh.gewei.fun:8443')
  })
})

describe('AuthStateStore persistence and revocation', () => {
  it('keeps sessions valid across reload and invalidates on password change, revoke, or clear', async () => {
    const file = makeTempStateFile()
    const first = new AuthStateStore(file)
    expect(first.hasPassword).toBe(false)
    expect(await first.verify('Abcdef12')).toBe(false)

    expect(await first.setPassword('weak', 8)).toEqual({
      ok: false,
      missing: ['minLength', 'uppercase', 'digit'],
    })

    const saved = await first.setPassword('Abcdef12', 8)
    expect(saved.ok).toBe(true)
    if (process.platform !== 'win32') {
      expect(statSync(file).mode & 0o777).toBe(0o600)
    }
    const token = first.signSession(3600)
    expect(first.verifySession(token)).toBe(true)

    // Simulate process restart reading the same state file.
    const reloaded = new AuthStateStore(file)
    expect(reloaded.hasPassword).toBe(true)
    expect(await reloaded.verify('Abcdef12')).toBe(true)
    expect(await reloaded.verify('WrongPass1')).toBe(false)
    expect(reloaded.verifySession(token)).toBe(true)

    // Password change invalidates existing token immediately.
    await reloaded.setPassword('NewPass1', 8)
    expect(reloaded.verifySession(token)).toBe(false)
    const token2 = reloaded.signSession(3600)
    expect(reloaded.verifySession(token2)).toBe(true)

    // Session revoke rotates secret and persists across restart.
    await reloaded.revokeSessions()
    expect(reloaded.verifySession(token2)).toBe(false)
    const token3 = reloaded.signSession(3600)
    expect(new AuthStateStore(file).verifySession(token2)).toBe(false)
    expect(new AuthStateStore(file).verifySession(token3)).toBe(true)

    // Clear password disables remote verification completely.
    await reloaded.clearPassword()
    expect(reloaded.hasPassword).toBe(false)
    expect(reloaded.verifySession(token3)).toBe(false)
    expect(await reloaded.verify('NewPass1')).toBe(false)
    expect(JSON.parse(readFileSync(file, 'utf8')).passwordHash).toBeNull()
  })

  it('loads legacy state files containing passwordVersion seamlessly', async () => {
    const file = makeTempStateFile()
    mkdirSync(join(file, '..'), { recursive: true })
    const hash = await hashPassword('LegacyPass1')
    writeFileSync(file, JSON.stringify({
      version: 1,
      passwordHash: hash,
      passwordVersion: 2,
      sessionSecret: 'legacy-secret',
      updatedAt: '2026-12-19T00:00:00.000Z',
    }), 'utf8')
    const loaded = new AuthStateStore(file)
    expect(loaded.hasPassword).toBe(true)
    expect(await loaded.verify('LegacyPass1')).toBe(true)
    const legacyToken = signSessionToken('legacy-secret', 60)
    expect(loaded.verifySession(legacyToken)).toBe(true)
  })

  it('persists allowedHosts with deduplication and keeps them when clearing password', async () => {
    const file = makeTempStateFile()
    const store = new AuthStateStore(file)
    expect(store.allowedHosts).toEqual([])
    expect(await store.setAllowedHosts(['http://bad.example'])).toEqual({
      ok: false,
      invalid: ['http://bad.example'],
    })
    expect(await store.setAllowedHosts(['203.0.113.10:3081', 'DSH.Example.COM', 'dsh.example.com'])).toEqual({
      ok: true,
      allowedHosts: ['203.0.113.10:3081', 'dsh.example.com'],
      removedAny: false,
    })
    const reloaded = new AuthStateStore(file)
    expect(reloaded.allowedHosts).toEqual(['203.0.113.10:3081', 'dsh.example.com'])
    expect(await reloaded.setPassword('Pass1234', 8)).toMatchObject({ ok: true })
    expect(reloaded.allowedHosts).toEqual(['203.0.113.10:3081', 'dsh.example.com'])
    await reloaded.clearPassword()
    expect(reloaded.allowedHosts).toEqual(['203.0.113.10:3081', 'dsh.example.com'])
    expect(await reloaded.setAllowedHosts(['dsh.example.com'])).toEqual({
      ok: true,
      allowedHosts: ['dsh.example.com'],
      removedAny: true,
    })
  })

  it('throws loudly when the state file is corrupt', () => {
    const file = makeTempStateFile()
    const dir = join(file, '..')
    // Ensure parent exists through a normal write first.
    return new AuthStateStore(file).setPassword('Abcdef12', 8).then(() => {
      writeFileSync(file, '{broken json', 'utf8')
      expect(() => new AuthStateStore(file)).toThrow(/invalid JSON/i)
      expect(dir).toBeTruthy()
    })
  })
})

describe('request scoping and rate limiting', () => {
  it('classifies loopback vs remote hosts including x-forwarded-host', () => {
    expect(isLoopbackHostname('localhost')).toBe(true)
    expect(isLoopbackHostname('127.0.0.1')).toBe(true)
    expect(isLoopbackHostname('127.255.0.5')).toBe(true)
    expect(isLoopbackHostname('[::1]')).toBe(true)
    expect(isLoopbackHostname('203.0.113.10')).toBe(false)

    expect(isLoopbackRequest({ host: '127.0.0.1:3080' })).toBe(true)
    expect(isLoopbackRequest({ host: 'localhost:3080' })).toBe(true)
    expect(isLoopbackRequest({ host: '127.0.0.1:3080', 'x-forwarded-host': '203.0.113.10:3080' })).toBe(false)
    expect(isLoopbackRequest({ host: '203.0.113.10:3080' })).toBe(false)
    expect(isLoopbackRequest({})).toBe(false)
  })

  it('validates and evaluates managed allowedHosts with cross-scheme Origin checks', () => {
    expect(normalizeAllowedHost('203.0.113.10:3081')).toBe('203.0.113.10:3081')
    expect(normalizeAllowedHost('203.0.113.10')).toBe('203.0.113.10')
    expect(normalizeAllowedHost('DSH.Example.COM')).toBe('dsh.example.com')
    expect(normalizeAllowedHost('[::1]:3081')).toBeUndefined()
    expect(normalizeAllowedHost('127.0.0.1:3081')).toBeUndefined()
    expect(normalizeAllowedHost('localhost:3081')).toBeUndefined()
    expect(normalizeAllowedHost('https://dsh.example.com')).toBeUndefined()
    expect(normalizeAllowedHost('dsh.example.com/path')).toBeUndefined()
    expect(normalizeAllowedHost('dsh.example.com:')).toBeUndefined()
    expect(normalizeAllowedHost('dsh.example.com:080')).toBeUndefined()
    expect(normalizeAllowedHost('user@dsh.example.com')).toBeUndefined()

    const list = ['203.0.113.10:3081', 'dsh.example.com']
    expect(matchesAllowedHost('203.0.113.10:3081', list)).toBe(true)
    expect(matchesAllowedHost('203.0.113.10:3080', list)).toBe(false)
    expect(matchesAllowedHost('dsh.example.com:443', list)).toBe(true)
    expect(matchesAllowedHost('other.example.com', list)).toBe(false)

    expect(evaluateAllowedHostTrust({ host: 'evil.example' }, list)).toBe('unmatched')
    expect(evaluateAllowedHostTrust({ host: '203.0.113.10:3081', origin: 'null' }, list)).toBe('forbidden')
    expect(evaluateAllowedHostTrust({ host: '203.0.113.10:3081', 'sec-fetch-site': 'cross-site' }, list)).toBe('forbidden')
    expect(evaluateAllowedHostTrust({ host: 'dsh.example.com', origin: 'https://dsh.example.com' }, list, 'http:')).toBe('trusted')
    expect(evaluateAllowedHostTrust({ host: '203.0.113.10:3081', origin: 'http://203.0.113.10:3081' }, list)).toBe('trusted')
  })

  it('sanitizes next targets and classifies html navigations', () => {
    expect(sanitizeNext('/chat/123?tab=1')).toBe('/chat/123?tab=1')
    expect(sanitizeNext('https://evil.example')).toBe('/')
    expect(sanitizeNext('//evil.example')).toBe('/')
    expect(sanitizeNext('/auth/login')).toBe('/')
    expect(sanitizeNext('/\\evil')).toBe('/')
    expect(sanitizeNext('')).toBe('/')

    expect(isHtmlNavigation('GET', '/', {})).toBe(true)
    expect(isHtmlNavigation('GET', '/workspace', { accept: 'text/html' })).toBe(true)
    expect(isHtmlNavigation('GET', '/api/remote.mux', { accept: 'text/html' })).toBe(false)
    expect(isHtmlNavigation('GET', '/plugins/dsh-auth/client.js', { accept: 'text/html' })).toBe(false)
    expect(isHtmlNavigation('POST', '/', { accept: 'text/html' })).toBe(false)
  })

  it('enforces rolling-window lockout and resets on success', () => {
    let clock = 1_000_000
    const limiter = new RateLimiter({ maxFailures: 3, windowSeconds: 60, now: () => clock })
    expect(limiter.check('1.2.3.4')).toEqual({ allowed: true })
    limiter.recordFailure('1.2.3.4')
    limiter.recordFailure('1.2.3.4')
    expect(limiter.check('1.2.3.4')).toEqual({ allowed: true })
    limiter.recordFailure('1.2.3.4')
    expect(limiter.check('1.2.3.4')).toEqual({ allowed: false, retryAfterSeconds: 60 })
    clock += 60_000
    expect(limiter.check('1.2.3.4')).toEqual({ allowed: true })
    limiter.recordFailure('1.2.3.4')
    limiter.reset('1.2.3.4')
    expect(limiter.check('1.2.3.4')).toEqual({ allowed: true })
  })
})
