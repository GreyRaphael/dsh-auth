import type { IncomingMessage, ServerResponse } from 'node:http'
import type { ConnectionLike, WebRoute, WebServerLike } from './host-types.ts'
import { renderLoginPage } from './login-page.ts'
import type { RemotePeerPool } from './peer-pool.ts'
import { hostLabel, isLoopbackRequest, sanitizeNext, type RateLimiter } from './request-scope.ts'
import {
  buildClearCookie,
  buildSessionCookie,
  getHeader,
  parseCookie,
  shouldUseSecureCookie,
  type CookieSecureMode,
  type HeaderBag,
} from './session.ts'
import type { AuthStateStore } from './state.ts'

/** Login page and form submission endpoint. */
export const LOGIN_PATH = '/auth/login'
/** Logout endpoint clearing the remote session cookie. */
export const LOGOUT_PATH = '/auth/logout'
/** Authenticated status endpoint read by the WebUI settings panel. */
export const STATUS_PATH = '/auth/api/status'
/** Authenticated password setup, rotation, and removal endpoint. */
export const PASSWORD_PATH = '/auth/api/password'
/** Authenticated endpoint revoking every active remote session. */
export const REVOKE_SESSIONS_PATH = '/auth/api/sessions/revoke'
/** Authenticated loopback-only endpoint managing allowed remote authorities. */
export const HOSTS_PATH = '/auth/api/hosts'

const MAX_FORM_BODY_BYTES = 4 * 1024
const MAX_JSON_BODY_BYTES = 4 * 1024
const SECONDS_PER_DAY = 86_400

/** Shared dependencies injected into the HTTP route builders. */
export interface AuthRoutesDeps {
  readonly state: AuthStateStore
  readonly peerPool: RemotePeerPool
  readonly limiter: RateLimiter
  readonly webServer: WebServerLike
  readonly connection: ConnectionLike
  readonly cookieName: string
  readonly cookieSecure: CookieSecureMode
  readonly minPasswordLength: number
  readonly sessionTtlDays: number
}

class BodyError extends Error {
  readonly status: 400 | 413

  constructor(status: 400 | 413, message: string) {
    super(message)
    this.status = status
  }
}

async function readBody(req: IncomingMessage, maxBytes: number): Promise<string> {
  const chunks: Buffer[] = []
  let total = 0
  for await (const chunk of req) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    total += buffer.length
    if (total > maxBytes) throw new BodyError(413, 'request body too large')
    chunks.push(buffer)
  }
  return Buffer.concat(chunks).toString('utf8')
}

async function readJsonObject(req: IncomingMessage): Promise<Record<string, unknown>> {
  const raw = await readBody(req, MAX_JSON_BODY_BYTES)
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    throw new BodyError(400, 'invalid JSON body')
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new BodyError(400, 'expected JSON object')
  }
  return parsed as Record<string, unknown>
}

function sendHtml(res: ServerResponse, status: number, html: string): void {
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  })
  res.end(html)
}

function sendJson(res: ServerResponse, status: number, body: Record<string, unknown>): void {
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  })
  res.end(JSON.stringify(body))
}

function redirect(res: ServerResponse, location: string): void {
  res.writeHead(302, {
    location,
    'cache-control': 'no-store',
  })
  res.end()
}

function isCrossSite(req: IncomingMessage): boolean {
  return getHeader(req.headers, 'sec-fetch-site')?.toLowerCase() === 'cross-site'
}

function clientKey(req: IncomingMessage): string {
  return req.socket.remoteAddress ?? 'unknown'
}

function sessionCookieFromRequest(deps: AuthRoutesDeps, req: IncomingMessage): string | undefined {
  return parseCookie(getHeader(req.headers, 'cookie'), deps.cookieName)
}

function secureFor(deps: AuthRoutesDeps, req: IncomingMessage): boolean {
  return shouldUseSecureCookie(deps.cookieSecure, deps.webServer.protocol, req.headers)
}

/**
 * Check whether an HTTP request carries a valid signed remote session cookie.
 * @param state - Durable auth state store verifying the cookie signature.
 * @param cookieName - Configured session cookie name.
 * @param headers - Request headers containing `Cookie`.
 * @returns True only when a password is configured and the cookie validates.
 */
export function hasValidRemoteSession(
  state: AuthStateStore,
  cookieName: string,
  headers: HeaderBag,
): boolean {
  const token = parseCookie(getHeader(headers, 'cookie'), cookieName)
  return state.verifySession(token)
}

function createLoginRoute(deps: AuthRoutesDeps): WebRoute {
  return {
    kind: 'exact',
    path: LOGIN_PATH,
    auth: 'anonymous',
    async handler(req, res) {
      const host = hostLabel(req.headers)
      if (req.method === 'GET' || req.method === 'HEAD') {
        const url = new URL(req.url ?? LOGIN_PATH, 'http://dsh.invalid')
        const next = sanitizeNext(url.searchParams.get('next'))
        if (hasValidRemoteSession(deps.state, deps.cookieName, req.headers)) {
          redirect(res, next)
          return
        }
        const status = deps.state.hasPassword ? 200 : 503
        const html = renderLoginPage({ host, next, configured: deps.state.hasPassword })
        if (req.method === 'HEAD') {
          res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' })
          res.end()
          return
        }
        sendHtml(res, status, html)
        return
      }
      if (req.method !== 'POST') {
        res.writeHead(405, { allow: 'GET, HEAD, POST', 'cache-control': 'no-store' })
        res.end('method not allowed')
        return
      }
      if (isCrossSite(req)) {
        sendHtml(res, 403, renderLoginPage({ host, next: '/', configured: deps.state.hasPassword, error: '已拒绝跨站登录请求。' }))
        return
      }
      let raw: string
      try {
        raw = await readBody(req, MAX_FORM_BODY_BYTES)
      } catch (error) {
        const status = error instanceof BodyError ? error.status : 400
        sendHtml(res, status, renderLoginPage({ host, next: '/', configured: deps.state.hasPassword, error: '请求格式无效。' }))
        return
      }
      const params = new URLSearchParams(raw)
      const next = sanitizeNext(params.get('next'))
      if (!deps.state.hasPassword) {
        sendHtml(res, 503, renderLoginPage({ host, next, configured: false }))
        return
      }
      const key = clientKey(req)
      const check = deps.limiter.check(key)
      if (!check.allowed) {
        res.setHeader('retry-after', String(check.retryAfterSeconds))
        sendHtml(res, 429, renderLoginPage({ host, next, configured: true, retryAfterSeconds: check.retryAfterSeconds }))
        return
      }
      const password = params.get('password') ?? ''
      const matched = await deps.state.verify(password)
      if (!matched) {
        deps.limiter.recordFailure(key)
        sendHtml(res, 401, renderLoginPage({ host, next, configured: true, error: '密码错误，请重试。' }))
        return
      }
      deps.limiter.reset(key)
      const ttlSeconds = deps.sessionTtlDays * SECONDS_PER_DAY
      const token = deps.state.signSession(ttlSeconds)
      res.setHeader('set-cookie', buildSessionCookie(deps.cookieName, token, ttlSeconds, secureFor(deps, req)))
      redirect(res, next)
    },
  }
}

function createLogoutRoute(deps: AuthRoutesDeps): WebRoute {
  return {
    kind: 'exact',
    path: LOGOUT_PATH,
    auth: 'anonymous',
    handler(req, res) {
      if (req.method !== 'POST') {
        res.writeHead(405, { allow: 'POST', 'cache-control': 'no-store' })
        res.end('method not allowed')
        return
      }
      if (isCrossSite(req)) {
        sendJson(res, 403, { ok: false, error: 'cross_site' })
        return
      }
      res.setHeader('set-cookie', buildClearCookie(deps.cookieName, secureFor(deps, req)))
      const contentType = getHeader(req.headers, 'content-type') ?? ''
      const accept = getHeader(req.headers, 'accept') ?? ''
      if (contentType.includes('application/x-www-form-urlencoded') || accept.includes('text/html')) {
        redirect(res, LOGIN_PATH)
        return
      }
      sendJson(res, 200, { ok: true })
    },
  }
}

function createStatusRoute(deps: AuthRoutesDeps): WebRoute {
  return {
    kind: 'exact',
    path: STATUS_PATH,
    auth: 'required',
    handler(req, res) {
      if (req.method !== 'GET') {
        res.writeHead(405, { allow: 'GET', 'cache-control': 'no-store' })
        res.end('method not allowed')
        return
      }
      const summary = deps.state.status()
      sendJson(res, 200, {
        configured: summary.configured,
        allowedHosts: summary.allowedHosts,
        updatedAt: summary.updatedAt,
        allowsRemoteAuthorities: deps.connection.allowsRemoteAuthorities,
        isLoopback: isLoopbackRequest(req.headers),
        minPasswordLength: deps.minPasswordLength,
        sessionTtlDays: deps.sessionTtlDays,
      })
    },
  }
}

function createPasswordRoute(deps: AuthRoutesDeps): WebRoute {
  return {
    kind: 'exact',
    path: PASSWORD_PATH,
    auth: 'required',
    async handler(req, res) {
      const loopback = isLoopbackRequest(req.headers)
      if (req.method === 'DELETE') {
        if (!loopback) {
          sendJson(res, 403, { ok: false, error: 'loopback_required' })
          return
        }
        await deps.state.clearPassword()
        await deps.peerPool.revokeAll()
        sendJson(res, 200, { ok: true })
        return
      }
      if (req.method !== 'POST') {
        res.writeHead(405, { allow: 'POST, DELETE', 'cache-control': 'no-store' })
        res.end('method not allowed')
        return
      }
      if (!deps.state.hasPassword && !loopback) {
        sendJson(res, 403, { ok: false, error: 'loopback_required' })
        return
      }
      let body: Record<string, unknown>
      try {
        body = await readJsonObject(req)
      } catch (error) {
        const status = error instanceof BodyError ? error.status : 400
        sendJson(res, status, { ok: false, error: 'invalid_request' })
        return
      }
      if (deps.state.hasPassword && !loopback) {
        const currentPassword = typeof body.currentPassword === 'string' ? body.currentPassword : ''
        if (!(await deps.state.verify(currentPassword))) {
          sendJson(res, 401, { ok: false, error: 'invalid_current_password' })
          return
        }
      }
      const nextPassword = typeof body.password === 'string' ? body.password : ''
      const result = await deps.state.setPassword(nextPassword, deps.minPasswordLength)
      if (!result.ok) {
        sendJson(res, 400, { ok: false, error: 'weak_password', missing: result.missing })
        return
      }
      await deps.peerPool.revokeAll()
      if (!loopback && sessionCookieFromRequest(deps, req) !== undefined) {
        res.setHeader('set-cookie', buildClearCookie(deps.cookieName, secureFor(deps, req)))
      }
      sendJson(res, 200, { ok: true, updatedAt: result.updatedAt, reloginRequired: !loopback })
    },
  }
}

function createRevokeSessionsRoute(deps: AuthRoutesDeps): WebRoute {
  return {
    kind: 'exact',
    path: REVOKE_SESSIONS_PATH,
    auth: 'required',
    async handler(req, res) {
      if (req.method !== 'POST') {
        res.writeHead(405, { allow: 'POST', 'cache-control': 'no-store' })
        res.end('method not allowed')
        return
      }
      const loopback = isLoopbackRequest(req.headers)
      await deps.state.revokeSessions()
      await deps.peerPool.revokeAll()
      if (!loopback && sessionCookieFromRequest(deps, req) !== undefined) {
        res.setHeader('set-cookie', buildClearCookie(deps.cookieName, secureFor(deps, req)))
      }
      sendJson(res, 200, { ok: true, reloginRequired: !loopback })
    },
  }
}

function createHostsRoute(deps: AuthRoutesDeps): WebRoute {
  return {
    kind: 'exact',
    path: HOSTS_PATH,
    auth: 'required',
    async handler(req, res) {
      if (req.method !== 'POST') {
        res.writeHead(405, { allow: 'POST', 'cache-control': 'no-store' })
        res.end('method not allowed')
        return
      }
      if (!isLoopbackRequest(req.headers)) {
        sendJson(res, 403, { ok: false, error: 'loopback_required' })
        return
      }
      let body: Record<string, unknown>
      try {
        body = await readJsonObject(req)
      } catch (error) {
        const status = error instanceof BodyError ? error.status : 400
        sendJson(res, status, { ok: false, error: 'invalid_request' })
        return
      }
      if (!Array.isArray(body.hosts)) {
        sendJson(res, 400, { ok: false, error: 'invalid_request' })
        return
      }
      const result = await deps.state.setAllowedHosts(body.hosts)
      if (!result.ok) {
        sendJson(res, 400, { ok: false, error: 'invalid_host', invalid: result.invalid })
        return
      }
      if (result.removedAny) await deps.peerPool.revokeAll()
      sendJson(res, 200, { ok: true, allowedHosts: result.allowedHosts })
    },
  }
}

/**
 * Build all HTTP routes owned by dsh-auth.
 * @param deps - Shared route dependencies.
 * @returns Ordered route definitions ready for `webServer.register()`.
 */
export function buildAuthRoutes(deps: AuthRoutesDeps): readonly WebRoute[] {
  return [
    createLoginRoute(deps),
    createLogoutRoute(deps),
    createStatusRoute(deps),
    createPasswordRoute(deps),
    createRevokeSessionsRoute(deps),
    createHostsRoute(deps),
  ]
}
