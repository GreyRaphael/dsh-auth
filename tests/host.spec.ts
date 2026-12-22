import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Context, Service, symbols } from '@deepseek-ai/cordis'
import { afterEach, describe, expect, it } from 'vitest'
import * as dshAuth from '../src/index.ts'
import type { AuthRequestFacts, AuthenticationProvider, PeerAdmission, PeerScope, WebAdmission, WebAuthPolicy, WebRoute } from '../src/host-types.ts'
import { evaluateAllowedHostTrust, isLoopbackRequest, matchesAllowedHost } from '../src/request-scope.ts'
import { getHeader, parseCookie, type HeaderBag } from '../src/session.ts'

interface TestHarness {
  readonly port: number
  readonly ctx: Context
  readonly connection: {
    readonly trustedHosts: string[]
    readonly allowsRemoteAuthorities: boolean
    admit(req: AuthRequestFacts): PeerAdmission
  }
  readonly webServer: {
    register(route: WebRoute): () => void
  }
  readonly nativePeer: PeerScope
  readonly createdPeers: PeerScope[]
  disposePlugin(): Promise<void>
  stop(): Promise<void>
}

const cleanups: Array<() => Promise<void>> = []

function makePeer(id: string): PeerScope {
  const controller = new AbortController()
  return {
    id,
    signal: controller.signal,
    async dispose() {
      controller.abort()
    },
  }
}

async function startHarness(options: {
  stateFile: string
  trustedHosts?: string[]
  rateLimitMaxFailures?: number
}): Promise<TestHarness> {
  const ctx = new Context()
  const trustedHosts = [...(options.trustedHosts ?? ['203.0.113.10:3080'])]
  const routes = new Map<string, WebRoute>()
  const providers = new Set<AuthenticationProvider>()
  const createdPeers: PeerScope[] = []
  const nativePeer = makePeer('native-owner')

  const isTrustedHost = (headers: HeaderBag, hosts: readonly string[]): boolean => {
    if (isLoopbackRequest(headers)) return true
    return evaluateAllowedHostTrust(headers, hosts, 'http:') === 'trusted'
  }

  const authenticate = (request: AuthRequestFacts): PeerScope | undefined => {
    if (request.signal?.aborted || request.socket?.destroyed) return undefined
    for (const provider of providers) {
      const peer = provider.authenticate(request)
      if (peer && !peer.signal.aborted) return peer
    }
    // Simulate DSH native local cookie when the test sends `x-native-cookie: 1`.
    if (getHeader(request.headers, 'x-native-cookie') === '1') return nativePeer
    return undefined
  }

  const webServer = {
    protocol: 'http:' as const,
    register(route: WebRoute) {
      routes.set(route.path, route)
      return () => { routes.delete(route.path) }
    },
  }

  // Mirror DSH 0.3 HostConnectionService: Cordis Service proxy + mutable trustedHosts + prototype admit().
  class MockHostConnectionService extends Service {
    trustedHosts: string[]
    allowsRemoteAuthorities: boolean

    constructor(serviceCtx: Context, hosts: string[]) {
      super(serviceCtx, 'connection')
      this.trustedHosts = hosts
      this.allowsRemoteAuthorities = hosts.length > 0
    }

    admit(req: AuthRequestFacts): PeerAdmission {
      if (!isTrustedHost(req.headers, this.trustedHosts)) return { rejection: 403 }
      const peer = authenticate(req)
      return peer ? { peer } : { rejection: 401 }
    }

    createPeer(): PeerScope {
      const peer = makePeer(`remote-${createdPeers.length + 1}`)
      createdPeers.push(peer)
      return peer
    }
  }

  const authRegistry = {
    register(provider: AuthenticationProvider) {
      providers.add(provider)
      return async () => { providers.delete(provider) }
    },
  }

  ctx.provide('webServer', webServer)
  const rawConnection = new MockHostConnectionService(ctx, trustedHosts)
  ctx.provide('connection.authentication', authRegistry)

  // Register DSH's fallback authorize listener AFTER dsh-auth attaches (simulating connection loaded before dsh-auth via prepend).
  const authorizeRequest = (headers: IncomingMessage['headers'], url: URL, transport: 'http' | 'upgrade', policy: WebAuthPolicy): WebAdmission => {
    const decided = ctx.bail(webServer, 'webserver/authorize', { headers, url, transport }, policy)
    if (decided !== undefined) return decided
    return policy === 'anonymous' ? { kind: 'allow' } : { kind: 'deny', status: 503 }
  }

  ctx.on('webserver/authorize', (request, policy) => {
    if (!isTrustedHost(request.headers, rawConnection.trustedHosts)) return { kind: 'deny', status: 403 }
    if (policy === 'anonymous') return { kind: 'allow' }
    const peer = authenticate({ ...request, url: request.url.href })
    return peer ? { kind: 'allow', peer } : { kind: 'deny', status: 401 }
  })

  const fiber = ctx.plugin(dshAuth, {
    stateFile: options.stateFile,
    rateLimitMaxFailures: options.rateLimitMaxFailures ?? 3,
    rateLimitWindowSeconds: 60,
  })
  await fiber

  const dispatchRoute = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const url = new URL(req.url ?? '/', 'http://dsh.invalid')
    const route = routes.get(url.pathname)
    const policy: WebAuthPolicy = route?.auth ?? 'required'
    const admission = authorizeRequest(req.headers, url, 'http', policy)
    if (admission.kind === 'deny') {
      res.writeHead(admission.status)
      res.end(admission.status === 403 ? 'forbidden' : 'unauthorized')
      return
    }
    if (!route) {
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end(`ok:${admission.peer?.id ?? 'anon'}:${url.pathname}`)
      return
    }
    await route.handler(req, res, admission.peer)
  }

  const server = createServer((req, res) => {
    void ctx.waterfall(webServer, 'webserver/request', req, res, () => dispatchRoute(req, res))
      .catch((error: unknown) => {
        if (!res.headersSent) res.writeHead(500)
        res.end(String(error))
      })
  })

  server.on('upgrade', (req, socket, head) => {
    const url = new URL(req.url ?? '/', 'http://dsh.invalid')
    const admission = authorizeRequest(req.headers, url, 'upgrade', 'required')
    if (admission.kind === 'deny') {
      const reason = admission.status === 403 ? '403 Forbidden' : '401 Unauthorized'
      const body = admission.status === 403 ? 'forbidden' : 'unauthorized'
      socket.end(`HTTP/1.1 ${reason}\r\nConnection: close\r\nContent-Length: ${body.length}\r\n\r\n${body}`)
      return
    }
    const peer = admission.peer
    void ctx.waterfall(webServer, 'webserver/upgrade', req, socket, head, peer, async () => {
      socket.end(`HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Peer: ${peer?.id ?? ''}\r\n\r\n`)
    })
  })

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as AddressInfo).port

  let pluginDisposed = false
  const disposePlugin = async (): Promise<void> => {
    if (pluginDisposed) return
    pluginDisposed = true
    await fiber.dispose()
  }

  let stopped = false
  const stop = async (): Promise<void> => {
    if (stopped) return
    stopped = true
    await new Promise<void>((resolve) => server.close(() => resolve()))
    await disposePlugin()
  }
  cleanups.push(stop)
  return { port, ctx, connection: rawConnection, webServer, nativePeer, createdPeers, disposePlugin, stop }
}

interface HttpResult {
  readonly status: number
  readonly headers: Record<string, string | string[] | undefined>
  readonly body: string
}

function send(
  port: number,
  options: { method?: string; path: string; headers?: Record<string, string>; body?: string },
): Promise<HttpResult> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({
      hostname: '127.0.0.1',
      port,
      method: options.method ?? 'GET',
      path: options.path,
      headers: options.headers,
    }, (res) => {
      const chunks: Buffer[] = []
      res.on('data', (chunk) => chunks.push(Buffer.from(chunk)))
      res.on('end', () => resolve({
        status: res.statusCode ?? 0,
        headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      }))
    })
    req.on('error', reject)
    if (options.body !== undefined) req.write(options.body)
    req.end()
  })
}

function sendUpgrade(port: number, headers: Record<string, string>): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({
      hostname: '127.0.0.1',
      port,
      method: 'GET',
      path: '/api/remote.mux',
      headers: {
        connection: 'Upgrade',
        upgrade: 'websocket',
        ...headers,
      },
    })
    req.on('upgrade', (res, socket) => {
      socket.destroy()
      resolve(`HTTP/1.1 ${res.statusCode} x-peer=${String(res.headers['x-peer'] ?? '')}`)
    })
    req.on('response', (res) => {
      const chunks: Buffer[] = []
      res.on('data', (c) => chunks.push(Buffer.from(c)))
      res.on('end', () => resolve(`HTTP/1.1 ${res.statusCode} ${Buffer.concat(chunks).toString('utf8')}`))
    })
    req.on('error', reject)
    req.end()
  })
}

afterEach(async () => {
  for (const fn of cleanups.splice(0).reverse()) await fn()
})

describe('dsh-auth host integration', () => {
  it('rejects invalid cookieName characters in Config', () => {
    expect(() => dshAuth.Config({ cookieName: 'bad;name' })).toThrow()
    expect(() => dshAuth.Config({ cookieName: 'bad name' })).toThrow()
    expect(dshAuth.Config({ cookieName: 'dsh_auth-1' }).cookieName).toBe('dsh_auth-1')
  })

  it('supports localhost bypass, initial setup, remote single-password login, restart survival, revocation, and host-fence security', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'dsh-auth-host-'))
    const stateFile = join(dir, 'state.json')
    try {
      const h1 = await startHarness({ stateFile })
      const localHost = `127.0.0.1:${h1.port}`
      const remoteHost = '203.0.113.10:3080'

      // 1. Loopback requests bypass dsh-auth and use DSH native auth.
      const localOk = await send(h1.port, {
        path: '/',
        headers: { host: localHost, 'x-native-cookie': '1' },
      })
      expect(localOk.status).toBe(200)
      expect(localOk.body).toBe('ok:native-owner:/')

      const statusRes = await send(h1.port, {
        path: '/auth/api/status',
        headers: { host: localHost, 'x-native-cookie': '1' },
      })
      expect(statusRes.status).toBe(200)
      expect(JSON.parse(statusRes.body).sessionTtlDays).toBe(7)

      // 2. Spoofing localhost without native cookie is still rejected by DSH native auth.
      const spoofed = await send(h1.port, { path: '/', headers: { host: localHost } })
      expect(spoofed.status).toBe(401)

      // 3. Untrusted remote host stays 403 via DSH Host fence.
      const untrusted = await send(h1.port, { path: '/', headers: { host: 'evil.example:3080' } })
      expect(untrusted.status).toBe(403)

      // 4. Remote access before password setup fails closed (even with stale native cookie).
      const uncfgPage = await send(h1.port, {
        path: '/',
        headers: { host: remoteHost, accept: 'text/html', 'x-native-cookie': '1' },
      })
      expect(uncfgPage.status).toBe(503)
      expect(uncfgPage.body).toContain('尚未设置远程访问密码')
      const uncfgApi = await send(h1.port, {
        path: '/api/ping',
        headers: { host: remoteHost, 'x-native-cookie': '1' },
      })
      expect(uncfgApi.status).toBe(403)
      const uncfgWs = await sendUpgrade(h1.port, { host: remoteHost, 'x-native-cookie': '1' })
      expect(uncfgWs).toContain('401')

      // 5. Remote cannot set initial password.
      const remoteSetup = await send(h1.port, {
        method: 'POST',
        path: '/auth/api/password',
        headers: { host: remoteHost, 'content-type': 'application/json', 'x-native-cookie': '1' },
        body: JSON.stringify({ password: 'Password1' }),
      })
      expect(remoteSetup.status).toBe(403)

      // 6. Local sets initial password; weak password rejected, valid 8-char password accepted.
      const weak = await send(h1.port, {
        method: 'POST',
        path: '/auth/api/password',
        headers: { host: localHost, 'content-type': 'application/json', 'x-native-cookie': '1' },
        body: JSON.stringify({ password: 'password' }),
      })
      expect(weak.status).toBe(400)
      expect(JSON.parse(weak.body).missing).toEqual(['uppercase', 'digit'])

      const strong = await send(h1.port, {
        method: 'POST',
        path: '/auth/api/password',
        headers: { host: localHost, 'content-type': 'application/json', 'x-native-cookie': '1' },
        body: JSON.stringify({ password: 'Pass1234' }),
      })
      expect(strong.status).toBe(200)
      expect(JSON.parse(strong.body).ok).toBe(true)

      // 7. Remote unauthenticated HTML redirects to /auth/login; API returns 401.
      const redir = await send(h1.port, {
        path: '/chat?tab=1',
        headers: { host: remoteHost, accept: 'text/html' },
      })
      expect(redir.status).toBe(302)
      expect(redir.headers.location).toBe('/auth/login?next=%2Fchat%3Ftab%3D1')
      const loginPage = await send(h1.port, {
        path: '/auth/login?next=%2F',
        headers: { host: remoteHost, accept: 'text/html' },
      })
      expect(loginPage.status).toBe(200)
      expect(loginPage.body).toContain('<meta name="referrer" content="same-origin">')
      expect(loginPage.body).not.toContain('no-referrer')
      const apiDenied = await send(h1.port, { path: '/api/ping', headers: { host: remoteHost } })
      expect(apiDenied.status).toBe(401)

      // 8. Wrong password returns 401 and hits rate limit after 3 failures.
      for (let i = 0; i < 3; i++) {
        const bad = await send(h1.port, {
          method: 'POST',
          path: '/auth/login',
          headers: { host: remoteHost, 'content-type': 'application/x-www-form-urlencoded' },
          body: 'password=Wrong123&next=%2F',
        })
        expect(bad.status).toBe(401)
      }
      const locked = await send(h1.port, {
        method: 'POST',
        path: '/auth/login',
        headers: { host: remoteHost, 'content-type': 'application/x-www-form-urlencoded' },
        body: 'password=Pass1234&next=%2F',
      })
      expect(locked.status).toBe(429)
      expect(locked.headers['retry-after']).toBeDefined()

      // 9. Restart with same stateFile clears in-memory rate limit and keeps password.
      await h1.stop()
      const h2 = await startHarness({ stateFile })
      const loginOk = await send(h2.port, {
        method: 'POST',
        path: '/auth/login',
        headers: { host: remoteHost, 'content-type': 'application/x-www-form-urlencoded' },
        body: 'password=Pass1234&next=%2F',
      })
      expect(loginOk.status).toBe(302)
      expect(loginOk.headers.location).toBe('/')
      const setCookie = String(loginOk.headers['set-cookie'])
      expect(setCookie).toContain('dsh_auth=')
      expect(setCookie).toContain('Max-Age=604800')
      expect(setCookie).not.toContain('; Secure')
      const cookieVal = parseCookie(setCookie.split(';')[0], 'dsh_auth')
      expect(cookieVal).toBeTruthy()
      const cookieHeader = `dsh_auth=${cookieVal}`

      // 10. Authenticated remote HTTP and WebSocket succeed.
      const remotePage = await send(h2.port, { path: '/', headers: { host: remoteHost, cookie: cookieHeader } })
      expect(remotePage.status).toBe(200)
      expect(remotePage.body).toBe('ok:remote-1:/')
      const remoteWs = await sendUpgrade(h2.port, { host: remoteHost, cookie: cookieHeader })
      expect(remoteWs).toBe('HTTP/1.1 101 x-peer=remote-1')

      // 11. Restart again — the same remote cookie keeps working without re-login.
      await h2.stop()
      const h3 = await startHarness({ stateFile })
      const afterRestart = await send(h3.port, { path: '/', headers: { host: remoteHost, cookie: cookieHeader } })
      expect(afterRestart.status).toBe(200)
      expect(h3.createdPeers).toHaveLength(1)
      const activePeer = h3.createdPeers[0]!

      // 12. Revoking sessions aborts the active remote Peer and rejects the old cookie.
      const revoked = await send(h3.port, {
        method: 'POST',
        path: '/auth/api/sessions/revoke',
        headers: { host: `127.0.0.1:${h3.port}`, 'x-native-cookie': '1' },
      })
      expect(revoked.status).toBe(200)
      expect(activePeer.signal.aborted).toBe(true)
      const afterRevoke = await send(h3.port, { path: '/api/ping', headers: { host: remoteHost, cookie: cookieHeader } })
      expect(afterRevoke.status).toBe(401)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('requires currentPassword for remote password changes and rejects remote clear', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'dsh-auth-remote-'))
    const stateFile = join(dir, 'state.json')
    try {
      const h = await startHarness({ stateFile })
      const localHost = `127.0.0.1:${h.port}`
      const remoteHost = '203.0.113.10:3080'

      await send(h.port, {
        method: 'POST',
        path: '/auth/api/password',
        headers: { host: localHost, 'content-type': 'application/json', 'x-native-cookie': '1' },
        body: JSON.stringify({ password: 'FirstPass1' }),
      })
      const login = await send(h.port, {
        method: 'POST',
        path: '/auth/login',
        headers: { host: remoteHost, 'content-type': 'application/x-www-form-urlencoded' },
        body: 'password=FirstPass1&next=%2F',
      })
      const cookieVal = parseCookie(String(login.headers['set-cookie']).split(';')[0], 'dsh_auth')
      const cookieHeader = `dsh_auth=${cookieVal}`

      const missingCurrent = await send(h.port, {
        method: 'POST',
        path: '/auth/api/password',
        headers: { host: remoteHost, cookie: cookieHeader, 'content-type': 'application/json' },
        body: JSON.stringify({ password: 'SecondPass2' }),
      })
      expect(missingCurrent.status).toBe(401)

      const remoteClear = await send(h.port, {
        method: 'DELETE',
        path: '/auth/api/password',
        headers: { host: remoteHost, cookie: cookieHeader },
      })
      expect(remoteClear.status).toBe(403)

      const rotated = await send(h.port, {
        method: 'POST',
        path: '/auth/api/password',
        headers: { host: remoteHost, cookie: cookieHeader, 'content-type': 'application/json' },
        body: JSON.stringify({ currentPassword: 'FirstPass1', password: 'SecondPass2' }),
      })
      expect(rotated.status).toBe(200)
      expect(JSON.parse(rotated.body).reloginRequired).toBe(true)

      const staleCheck = await send(h.port, { path: '/', headers: { host: remoteHost, cookie: cookieHeader } })
      expect(staleCheck.status).toBe(302)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('authorizes WebUI-managed allowedHosts live without cordis.patch.yml trustedHosts', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'dsh-auth-hosts-'))
    const stateFile = join(dir, 'state.json')
    try {
      const h = await startHarness({ stateFile, trustedHosts: [] })
      const localHost = `127.0.0.1:${h.port}`
      const remoteHost = '203.0.113.10:3081'

      // Initially blocked because neither connection.trustedHosts nor allowedHosts permits it.
      const blocked = await send(h.port, { path: '/', headers: { host: remoteHost, accept: 'text/html' } })
      expect(blocked.status).toBe(403)

      // Add remote host from localhost -> takes effect immediately with zero restart.
      const addBad = await send(h.port, {
        method: 'POST',
        path: '/auth/api/hosts',
        headers: { host: localHost, 'content-type': 'application/json', 'x-native-cookie': '1' },
        body: JSON.stringify({ hosts: ['http://203.0.113.10:3081'] }),
      })
      expect(addBad.status).toBe(400)

      const addOk = await send(h.port, {
        method: 'POST',
        path: '/auth/api/hosts',
        headers: { host: localHost, 'content-type': 'application/json', 'x-native-cookie': '1' },
        body: JSON.stringify({ hosts: [remoteHost] }),
      })
      expect(addOk.status).toBe(200)
      expect(JSON.parse(addOk.body).allowedHosts).toEqual([remoteHost])

      const uncfg = await send(h.port, { path: '/', headers: { host: remoteHost, accept: 'text/html' } })
      expect(uncfg.status).toBe(503)

      // Set password locally, sign in remotely with same-origin Origin, test HTTP + WS + remote edit refusal.
      await send(h.port, {
        method: 'POST',
        path: '/auth/api/password',
        headers: { host: localHost, 'content-type': 'application/json', 'x-native-cookie': '1' },
        body: JSON.stringify({ password: 'Pass1234' }),
      })
      const badOrigin = await send(h.port, {
        method: 'POST',
        path: '/auth/login',
        headers: { host: remoteHost, origin: 'null', 'content-type': 'application/x-www-form-urlencoded' },
        body: 'password=Pass1234&next=%2F',
      })
      expect(badOrigin.status).toBe(403)

      const login = await send(h.port, {
        method: 'POST',
        path: '/auth/login',
        headers: { host: remoteHost, origin: `http://${remoteHost}`, 'content-type': 'application/x-www-form-urlencoded' },
        body: 'password=Pass1234&next=%2F',
      })
      expect(login.status).toBe(302)
      const cookieVal = parseCookie(String(login.headers['set-cookie']).split(';')[0], 'dsh_auth')
      const cookieHeader = `dsh_auth=${cookieVal}`

      expect((await send(h.port, { path: '/', headers: { host: remoteHost, cookie: cookieHeader } })).status).toBe(200)
      expect(await sendUpgrade(h.port, { host: remoteHost, cookie: cookieHeader })).toBe('HTTP/1.1 101 x-peer=remote-1')
      const activePeer = h.createdPeers[0]!

      const remoteEdit = await send(h.port, {
        method: 'POST',
        path: '/auth/api/hosts',
        headers: { host: remoteHost, cookie: cookieHeader, 'content-type': 'application/json' },
        body: JSON.stringify({ hosts: [] }),
      })
      expect(remoteEdit.status).toBe(403)

      // Removing host revokes active peer and blocks immediately.
      const removed = await send(h.port, {
        method: 'POST',
        path: '/auth/api/hosts',
        headers: { host: localHost, 'content-type': 'application/json', 'x-native-cookie': '1' },
        body: JSON.stringify({ hosts: [] }),
      })
      expect(removed.status).toBe(200)
      expect(activePeer.signal.aborted).toBe(true)
      expect((await send(h.port, { path: '/', headers: { host: remoteHost, cookie: cookieHeader } })).status).toBe(403)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('syncs WebUI-managed allowedHosts into connection.trustedHosts without monkey-patching admit() for sibling plugins', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'dsh-auth-plugins-'))
    const stateFile = join(dir, 'state.json')
    try {
      const h = await startHarness({ stateFile, trustedHosts: [] })
      const localHost = `127.0.0.1:${h.port}`
      const remoteDomain = 'dsh.gewei.fun'
      const remoteHost = `${remoteDomain}:8443`
      const remoteOrigin = `https://${remoteHost}`

      // Verify the Cordis Service proxy wraps the raw connection instance and dsh-auth never patches admit().
      const proxiedConnection = h.ctx.connection
      expect(Reflect.get(proxiedConnection, symbols.original)).toBe(h.connection)
      expect(Object.getOwnPropertyDescriptor(h.connection, 'admit')).toBeUndefined()

      // Sibling plugin route mirroring dsh-market (connection.admit + connection.trustedHosts sameOrigin check)
      // and dsh-remote (connection.admit inside route handler).
      h.webServer.register({
        kind: 'exact',
        path: '/dsh-market/status',
        handler(req, res) {
          const admission = proxiedConnection.admit({ headers: req.headers, method: req.method, url: `http://${req.headers.host}${req.url}`, socket: req.socket })
          if ('rejection' in admission) {
            res.writeHead(admission.rejection)
            res.end(`admit-denied:${admission.rejection}`)
            return
          }
          if (req.method === 'POST') {
            const trusted = proxiedConnection.trustedHosts ?? []
            if (!matchesAllowedHost(getHeader(req.headers, 'host'), trusted, 'http:')) {
              res.writeHead(403)
              res.end('untrusted-origin')
              return
            }
          }
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ ok: true, peer: admission.peer.id, trustedHosts: proxiedConnection.trustedHosts }))
        },
      })

      // 1. Add port-less domain before password setup: stays fail-closed and does NOT leak into connection.trustedHosts yet.
      expect((await send(h.port, {
        method: 'POST',
        path: '/auth/api/hosts',
        headers: { host: localHost, 'content-type': 'application/json', 'x-native-cookie': '1' },
        body: JSON.stringify({ hosts: [remoteDomain] }),
      })).status).toBe(200)
      expect(h.connection.trustedHosts).toEqual([])
      expect(h.connection.allowsRemoteAuthorities).toBe(false)
      expect(proxiedConnection.admit({ headers: { host: remoteHost, 'x-native-cookie': '1' } })).toEqual({ rejection: 403 })

      // 2. Set password locally -> connection.trustedHosts syncs live without mutating allowsRemoteAuthorities or admit().
      expect((await send(h.port, {
        method: 'POST',
        path: '/auth/api/password',
        headers: { host: localHost, 'content-type': 'application/json', 'x-native-cookie': '1' },
        body: JSON.stringify({ password: 'Pass1234' }),
      })).status).toBe(200)
      expect(h.connection.trustedHosts).toEqual([remoteDomain])
      expect(h.connection.allowsRemoteAuthorities).toBe(false)
      expect(Object.getOwnPropertyDescriptor(h.connection, 'admit')).toBeUndefined()

      const statusRes = await send(h.port, {
        path: '/auth/api/status',
        headers: { host: localHost, 'x-native-cookie': '1' },
      })
      expect(JSON.parse(statusRes.body).allowsRemoteAuthorities).toBe(false)

      // 3. Sign in remotely over HTTPS reverse proxy on custom port :8443.
      const login = await send(h.port, {
        method: 'POST',
        path: '/auth/login',
        headers: {
          host: remoteHost,
          origin: remoteOrigin,
          'x-forwarded-proto': 'https',
          'content-type': 'application/x-www-form-urlencoded',
        },
        body: 'password=Pass1234&next=%2F',
      })
      expect(login.status).toBe(302)
      expect(String(login.headers['set-cookie'])).toContain('; Secure')
      const cookieVal = parseCookie(String(login.headers['set-cookie']).split(';')[0], 'dsh_auth')
      const cookieHeader = `dsh_auth=${cookieVal}`

      // 4. Sibling plugin GET and POST work over https://dsh.gewei.fun:8443 through native admit() and synced trustedHosts.
      const pluginGet = await send(h.port, {
        path: '/dsh-market/status',
        headers: { host: remoteHost, 'sec-fetch-site': 'same-origin', cookie: cookieHeader },
      })
      expect(pluginGet.status).toBe(200)
      expect(JSON.parse(pluginGet.body)).toMatchObject({ ok: true, trustedHosts: [remoteDomain] })

      const pluginPost = await send(h.port, {
        method: 'POST',
        path: '/dsh-market/status',
        headers: { host: remoteHost, origin: remoteOrigin, 'sec-fetch-site': 'same-origin', cookie: cookieHeader },
      })
      expect(pluginPost.status).toBe(200)
      expect(JSON.parse(pluginPost.body).ok).toBe(true)

      // 5. Unauthenticated remote requests to sibling plugin (even with stale native cookie) are blocked before reaching handler.
      const stalePluginGet = await send(h.port, {
        path: '/dsh-market/status',
        headers: { host: remoteHost, 'x-native-cookie': '1' },
      })
      expect(stalePluginGet.status).toBe(401)
      expect(proxiedConnection.admit({ headers: { host: remoteHost, 'sec-fetch-site': 'cross-site', cookie: cookieHeader } })).toEqual({ rejection: 403 })
      expect(proxiedConnection.admit({ headers: { host: remoteHost, origin: 'https://evil.example', cookie: cookieHeader } })).toEqual({ rejection: 403 })
      expect(proxiedConnection.admit({ headers: { Host: remoteHost, Cookie: cookieHeader } })).toMatchObject({ peer: { id: 'remote-1' } })
      const aborted = new AbortController()
      aborted.abort()
      expect(proxiedConnection.admit({ headers: { host: remoteHost, cookie: cookieHeader }, signal: aborted.signal })).toEqual({ rejection: 401 })

      // 6. Clearing password removes managed hosts from connection.trustedHosts immediately.
      expect((await send(h.port, {
        method: 'DELETE',
        path: '/auth/api/password',
        headers: { host: localHost, 'x-native-cookie': '1' },
      })).status).toBe(200)
      expect(h.connection.trustedHosts).toEqual([])

      // 7. Re-set password, then unload dsh-auth -> cleanly restores trustedHosts.
      expect((await send(h.port, {
        method: 'POST',
        path: '/auth/api/password',
        headers: { host: localHost, 'content-type': 'application/json', 'x-native-cookie': '1' },
        body: JSON.stringify({ password: 'Pass1234' }),
      })).status).toBe(200)
      expect(h.connection.trustedHosts).toEqual([remoteDomain])

      await h.disposePlugin()
      expect(h.connection.trustedHosts).toEqual([])
      expect(h.connection.admit({ headers: { host: remoteHost, cookie: cookieHeader } })).toEqual({ rejection: 403 })
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('preserves externally configured trustedHosts and prepends request/upgrade gates ahead of earlier native listeners', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'dsh-auth-external-hosts-'))
    const stateFile = join(dir, 'state.json')
    try {
      const h = await startHarness({ stateFile, trustedHosts: ['external.example:3080'] })
      const localHost = `127.0.0.1:${h.port}`

      // Register a native token-exchange listener AFTER dsh-auth, then reload dsh-auth so it loads AFTER the native listener
      // (matching real DSH boot where dsh-web-app loads authentication-token before dsh-auth).
      let nativeExchangeHit = false
      let nativeUpgradeHit = false
      h.ctx.on('webserver/request', async (req, res, next) => {
        const url = new URL(req.url ?? '/', 'http://dsh.invalid')
        if (url.pathname === '/' && url.searchParams.has('token')) {
          nativeExchangeHit = true
          res.writeHead(303, { location: '/' })
          res.end()
          return
        }
        await next()
      })
      h.ctx.on('webserver/upgrade', async (_req, _socket, _head, _peer, next) => {
        nativeUpgradeHit = true
        await next()
      })

      await h.disposePlugin()
      const reloadedFiber = h.ctx.plugin(dshAuth, { stateFile })
      await reloadedFiber
      try {
        expect((await send(h.port, {
          method: 'POST',
          path: '/auth/api/hosts',
          headers: { host: localHost, 'content-type': 'application/json', 'x-native-cookie': '1' },
          body: JSON.stringify({ hosts: ['dsh.gewei.fun'] }),
        })).status).toBe(200)
        expect((await send(h.port, {
          method: 'POST',
          path: '/auth/api/password',
          headers: { host: localHost, 'content-type': 'application/json', 'x-native-cookie': '1' },
          body: JSON.stringify({ password: 'Pass1234' }),
        })).status).toBe(200)

        expect(h.connection.trustedHosts).toEqual(['external.example:3080', 'dsh.gewei.fun'])
        const statusRes = await send(h.port, {
          path: '/auth/api/status',
          headers: { host: localHost, 'x-native-cookie': '1' },
        })
        expect(JSON.parse(statusRes.body).allowsRemoteAuthorities).toBe(true)

        // Remote /?token=... must be intercepted by dsh-auth BEFORE the earlier native token-exchange listener runs.
        const tokenAttempt = await send(h.port, {
          path: '/?token=launch-secret',
          headers: { host: 'external.example:3080', accept: 'text/html' },
        })
        expect(tokenAttempt.status).toBe(302)
        expect(tokenAttempt.headers.location).toContain('/auth/login')
        expect(nativeExchangeHit).toBe(false)

        // Remote WebSocket upgrade with stale native cookie must be blocked BEFORE earlier native upgrade listeners run.
        const wsAttempt = await sendUpgrade(h.port, { host: 'external.example:3080', 'x-native-cookie': '1' })
        expect(wsAttempt).toContain('401')
        expect(nativeUpgradeHit).toBe(false)

        // Localhost /?token=... still bypasses dsh-auth and reaches the native token-exchange listener.
        const localToken = await send(h.port, {
          path: '/?token=launch-secret',
          headers: { host: localHost, accept: 'text/html' },
        })
        expect(localToken.status).toBe(303)
        expect(nativeExchangeHit).toBe(true)
      } finally {
        await reloadedFiber.dispose()
      }

      expect(h.connection.trustedHosts).toEqual(['external.example:3080'])
      expect(h.connection.allowsRemoteAuthorities).toBe(true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
