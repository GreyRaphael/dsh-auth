import { symbols, type Context } from '@deepseek-ai/cordis'
import z from '@deepseek-ai/schemastery'
import type { ConnectionLike } from './host-types.ts'
import { renderUnconfiguredPage } from './login-page.ts'
import { RemotePeerPool } from './peer-pool.ts'
import {
  evaluateAllowedHostTrust,
  hostLabel,
  isHtmlNavigation,
  isLoopbackRequest,
  RateLimiter,
  sanitizeNext,
} from './request-scope.ts'
import {
  buildAuthRoutes,
  hasValidRemoteSession,
  LOGIN_PATH,
  LOGOUT_PATH,
} from './routes.ts'
import { type CookieSecureMode } from './session.ts'
import { AuthStateStore, defaultStatePath } from './state.ts'

/** Stable Cordis plugin name for dsh-auth. */
export const name = 'dsh-auth'

/** DSH 0.3 host services required for native authentication and routes. */
export const inject = ['webServer', 'connection', 'connection.authentication'] as const

/** Plugin configuration schema exposed in `cordis.patch.yml`. */
export interface Config {
  /** Minimum password length; defaults to 8 and cannot go below 8. */
  minPasswordLength?: number
  /** Remote session cookie lifetime in days; defaults to 7. */
  sessionTtlDays?: number
  /** Session cookie name; defaults to `dsh_auth`. */
  cookieName?: string
  /** Whether to emit the `Secure` attribute on session cookies. */
  cookieSecure?: CookieSecureMode
  /** Maximum consecutive failed remote logins before lockout. */
  rateLimitMaxFailures?: number
  /** Rolling failure-tracking and lockout window in seconds. */
  rateLimitWindowSeconds?: number
  /** Optional override for the durable JSON state file path. */
  stateFile?: string
}

type ResolvedConfig = Required<Config>

/** Schemastery validator for {@link Config}. */
export const Config = z.object({
  minPasswordLength: z.natural().min(8).max(128).default(8),
  sessionTtlDays: z.natural().min(1).max(30).default(7),
  cookieName: z.string().pattern(/^[A-Za-z0-9_-]+$/).default('dsh_auth'),
  cookieSecure: z.union([z.const('auto'), z.const('always'), z.const('never')]).default('auto'),
  rateLimitMaxFailures: z.natural().min(1).default(5),
  rateLimitWindowSeconds: z.natural().min(10).default(60),
  stateFile: z.string().default(''),
})

const UNAUTHORIZED_UPGRADE = [
  'HTTP/1.1 401 Unauthorized',
  'Connection: close',
  'Cache-Control: no-store',
  'Content-Type: text/plain; charset=utf-8',
  'Content-Length: 12',
  '',
  'unauthorized',
].join('\r\n')

function bindTrustedHostsSync(
  connection: ConnectionLike,
  state: AuthStateStore,
): { readonly sync: () => void; readonly dispose: () => void } {
  const original: unknown = Reflect.get(connection, symbols.original)
  const raw = (original !== null && typeof original === 'object' ? original : connection) as {
    trustedHosts?: unknown
  }
  const target = Array.isArray(raw.trustedHosts) ? raw.trustedHosts as string[] : undefined
  if (target === undefined || Object.isFrozen(target)) {
    return { sync() {}, dispose() {} }
  }
  const base = target.filter((entry): entry is string => typeof entry === 'string')
  const sync = (): void => {
    const managed = state.hasPassword ? state.allowedHosts : []
    const merged = [...base]
    const seen = new Set(merged.map(entry => entry.toLowerCase()))
    for (const host of managed) {
      const lower = host.toLowerCase()
      if (!seen.has(lower)) {
        seen.add(lower)
        merged.push(host)
      }
    }
    target.splice(0, target.length, ...merged)
  }
  const dispose = (): void => {
    target.splice(0, target.length, ...base)
  }
  sync()
  return { sync, dispose }
}

/**
 * Mount the single-password remote access gate onto DSH 0.3 native seams.
 * @param ctx - Cordis plugin context providing `webServer`, `connection`, and `connection.authentication`.
 * @param config - Raw or validated plugin configuration.
 */
export function apply(ctx: Context, config: Config = {}): void {
  const resolved = Config(config) as ResolvedConfig
  const log = ctx.logger(name)
  const statePath = resolved.stateFile.trim() || defaultStatePath()
  const state = new AuthStateStore(statePath)
  const limiter = new RateLimiter({
    maxFailures: resolved.rateLimitMaxFailures,
    windowSeconds: resolved.rateLimitWindowSeconds,
  })
  const peerPool = new RemotePeerPool(ctx.connection, (error) => {
    log.error('remote peer lifecycle failed', error)
  })

  ctx.effect(() => () => peerPool.revokeAll(), 'dsh-auth: remote peer pool')

  // Mirror active WebUI-managed allowedHosts into DSH's connection.trustedHosts array
  // so sibling plugins using connection.admit() or connection.trustedHosts work without restarting.
  const trustedHostsSync = bindTrustedHostsSync(ctx.connection, state)
  ctx.effect(() => {
    const unsubscribe = state.subscribe(() => trustedHostsSync.sync())
    return () => {
      unsubscribe()
      trustedHostsSync.dispose()
    }
  }, 'dsh-auth: sync connection.trustedHosts')

  // Register the remote-only authentication provider; loopback requests defer to DSH native auth.
  ctx.effect(() => {
    const dispose = ctx['connection.authentication'].register({
      authenticate(request) {
        if (request.signal?.aborted || request.socket?.destroyed) return undefined
        if (isLoopbackRequest(request.headers)) return undefined
        if (!hasValidRemoteSession(state, resolved.cookieName, request.headers)) return undefined
        return peerPool.current()
      },
    })
    return () => dispose()
  }, 'dsh-auth: authentication provider')

  // Prepend authorization for dsh-auth's WebUI-managed remote allowlist so changes take effect without restarting.
  ctx.on('webserver/authorize', (request, policy) => {
    if (isLoopbackRequest(request.headers)) return undefined
    const trust = evaluateAllowedHostTrust(request.headers, state.allowedHosts, ctx.webServer.protocol)
    if (trust === 'unmatched') return undefined
    if (trust === 'forbidden') return { kind: 'deny', status: 403 }
    if (policy === 'anonymous') return { kind: 'allow' }
    if (request.signal?.aborted || request.socket?.destroyed) {
      return { kind: 'deny', status: 401 }
    }
    if (!hasValidRemoteSession(state, resolved.cookieName, request.headers)) {
      return { kind: 'deny', status: 401 }
    }
    const peer = peerPool.current()
    return peer === undefined ? { kind: 'deny', status: 503 } : { kind: 'allow', peer }
  }, { prepend: true })

  // Gate non-loopback HTTP requests independently of any stale native DSH cookie.
  ctx.on('webserver/request', async (req, res, next) => {
    if (req.socket.destroyed || res.destroyed) return
    const url = new URL(req.url ?? '/', 'http://dsh.invalid')
    if (url.pathname === LOGIN_PATH || url.pathname === LOGOUT_PATH) {
      await next()
      return
    }
    if (isLoopbackRequest(req.headers)) {
      await next()
      return
    }
    const trust = evaluateAllowedHostTrust(req.headers, state.allowedHosts, ctx.webServer.protocol)
    if (trust === 'forbidden') {
      await next()
      return
    }
    if (trust === 'unmatched') {
      const admission = ctx.connection.admit({
        headers: req.headers,
        method: req.method,
        url: url.href,
        socket: req.socket,
      })
      if ('rejection' in admission && admission.rejection === 403) {
        await next()
        return
      }
    }
    if (hasValidRemoteSession(state, resolved.cookieName, req.headers)) {
      await next()
      return
    }
    const htmlNav = isHtmlNavigation(req.method, url.pathname, req.headers)
    if (!state.hasPassword) {
      if (htmlNav) {
        res.writeHead(503, {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
        })
        res.end(req.method === 'HEAD' ? undefined : renderUnconfiguredPage(hostLabel(req.headers)))
        return
      }
      res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
      res.end('remote password not configured')
      return
    }
    if (htmlNav) {
      const target = sanitizeNext(`${url.pathname}${url.search}`)
      res.writeHead(302, {
        location: `${LOGIN_PATH}?next=${encodeURIComponent(target)}`,
        'cache-control': 'no-store',
      })
      res.end()
      return
    }
    res.writeHead(401, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
    res.end('unauthorized')
  }, { prepend: true })

  // Block remote WebSocket upgrades that lack a valid dsh-auth cookie.
  ctx.on('webserver/upgrade', async (req, socket, _head, _peer, next) => {
    if (isLoopbackRequest(req.headers)) {
      await next()
      return
    }
    if (!hasValidRemoteSession(state, resolved.cookieName, req.headers)) {
      socket.end(UNAUTHORIZED_UPGRADE)
      return
    }
    await next()
  }, { prepend: true })

  const routes = buildAuthRoutes({
    state,
    peerPool,
    limiter,
    webServer: ctx.webServer,
    connection: ctx.connection,
    cookieName: resolved.cookieName,
    cookieSecure: resolved.cookieSecure,
    minPasswordLength: resolved.minPasswordLength,
    sessionTtlDays: resolved.sessionTtlDays,
  })
  for (const route of routes) {
    ctx.effect(() => ctx.webServer.register(route), `dsh-auth: route ${route.path}`)
  }
}
