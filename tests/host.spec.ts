import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Context } from '@deepseek-ai/cordis'
import { afterEach, describe, expect, it } from 'vitest'
import * as dshAuth from '../src/index.ts'
import type { AuthenticationProvider, PeerScope, WebRoute } from '../src/host-types.ts'
import { isLoopbackRequest } from '../src/request-scope.ts'
import { parseCookie } from '../src/session.ts'

interface TestHarness {
  readonly port: number
  readonly nativePeer: PeerScope
  readonly createdPeers: PeerScope[]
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
  const trustedHosts = options.trustedHosts ?? ['81.70.96.146:3080']
  const routes = new Map<string, WebRoute>()
  const providers = new Set<AuthenticationProvider>()
  const createdPeers: PeerScope[] = []
  const nativePeer = makePeer('native-owner')

  const isTrustedHost = (headers: IncomingMessage['headers']): boolean => {
    if (isLoopbackRequest(headers)) return true
    const host = typeof headers.host === 'string' ? headers.host.toLowerCase() : ''
    return trustedHosts.includes(host)
  }

  const authenticate = (headers: IncomingMessage['headers']): PeerScope | undefined => {
    for (const provider of providers) {
      const peer = provider.authenticate({ headers })
      if (peer && !peer.signal.aborted) return peer
    }
    // Simulate DSH native local cookie when the test sends `x-native-cookie: 1`.
    if (headers['x-native-cookie'] === '1') return nativePeer
    return undefined
  }

  const webServer = {
    protocol: 'http:' as const,
    register(route: WebRoute) {
      routes.set(route.path, route)
      return () => { routes.delete(route.path) }
    },
  }

  const connection = {
    allowsRemoteAuthorities: trustedHosts.length > 0,
    admit(req: { headers: IncomingMessage['headers'] }) {
      if (!isTrustedHost(req.headers)) return { rejection: 403 as const }
      const peer = authenticate(req.headers)
      return peer ? { peer } : { rejection: 401 as const }
    },
    createPeer() {
      const peer = makePeer(`remote-${createdPeers.length + 1}`)
      createdPeers.push(peer)
      return peer
    },
  }

  const authRegistry = {
    register(provider: AuthenticationProvider) {
      providers.add(provider)
      return async () => { providers.delete(provider) }
    },
  }

  ctx.provide('webServer', webServer)
  ctx.provide('connection', connection)
  ctx.provide('connection.authentication', authRegistry)

  const fiber = ctx.plugin(dshAuth, {
    stateFile: options.stateFile,
    rateLimitMaxFailures: options.rateLimitMaxFailures ?? 3,
    rateLimitWindowSeconds: 60,
  })
  await fiber

  const dispatchRoute = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const url = new URL(req.url ?? '/', 'http://dsh.invalid')
    const route = routes.get(url.pathname)
    if (!route) {
      if (!isTrustedHost(req.headers)) {
        res.writeHead(403)
        res.end('forbidden')
        return
      }
      const peer = authenticate(req.headers)
      if (!peer) {
        res.writeHead(401)
        res.end('unauthorized')
        return
      }
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end(`ok:${peer.id}:${url.pathname}`)
      return
    }
    if (!isTrustedHost(req.headers)) {
      res.writeHead(403)
      res.end('forbidden')
      return
    }
    const peer = route.auth === 'anonymous' ? undefined : authenticate(req.headers)
    if (route.auth !== 'anonymous' && !peer) {
      res.writeHead(401)
      res.end('unauthorized')
      return
    }
    await route.handler(req, res, peer)
  }

  const server = createServer((req, res) => {
    void ctx.waterfall(webServer, 'webserver/request', req, res, () => dispatchRoute(req, res))
      .catch((error: unknown) => {
        if (!res.headersSent) res.writeHead(500)
        res.end(String(error))
      })
  })

  server.on('upgrade', (req, socket, head) => {
    if (!isTrustedHost(req.headers)) {
      socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 9\r\n\r\nforbidden')
      return
    }
    const peer = authenticate(req.headers)
    if (!peer) {
      socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 12\r\n\r\nunauthorized')
      return
    }
    void ctx.waterfall(webServer, 'webserver/upgrade', req, socket, head, peer, async () => {
      socket.end(`HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Peer: ${peer.id}\r\n\r\n`)
    })
  })

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as AddressInfo).port

  const stop = async (): Promise<void> => {
    await new Promise<void>((resolve) => server.close(() => resolve()))
    await fiber.dispose()
  }
  cleanups.push(stop)
  return { port, nativePeer, createdPeers, stop }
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
      const remoteHost = '81.70.96.146:3080'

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
      const remoteHost = '81.70.96.146:3080'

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
})
