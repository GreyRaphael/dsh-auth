import { createHmac, timingSafeEqual } from 'node:crypto'

/** Controls whether the `Secure` attribute is emitted on session cookies. */
export type CookieSecureMode = 'auto' | 'always' | 'never'

/** Header container accepted from both Fetch and node:http requests. */
export type HeaderBag = Headers | Readonly<Record<string, string | readonly string[] | undefined>>

interface SessionPayload {
  readonly v: number
  readonly exp: number
}

const TOKEN_SEPARATOR = '.'

/**
 * Read a single HTTP header value case-insensitively across Fetch and node:http headers.
 * @param headers - Request header collection.
 * @param name - Lowercase header name to read.
 * @returns Header string, or undefined when absent.
 */
export function getHeader(headers: HeaderBag, name: string): string | undefined {
  if (headers instanceof Headers) return headers.get(name) ?? undefined
  const direct = headers[name]
  if (typeof direct === 'string') return direct
  if (Array.isArray(direct)) return direct[0]
  return undefined
}

function hmacSign(secret: string, body: string): Buffer {
  return createHmac('sha256', secret).update(body).digest()
}

/**
 * Mint a stateless HMAC-SHA256 signed session token bound to a password version.
 * @param secret - Random server signing secret.
 * @param passwordVersion - Current password/session epoch.
 * @param ttlSeconds - Token lifetime in seconds.
 * @param nowMs - Current timestamp in milliseconds.
 * @returns Signed token formatted as `<base64url(payload)>.<base64url(signature)>`.
 */
export function signSessionToken(
  secret: string,
  passwordVersion: number,
  ttlSeconds: number,
  nowMs: number = Date.now(),
): string {
  const payload: SessionPayload = {
    v: passwordVersion,
    exp: nowMs + ttlSeconds * 1000,
  }
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url')
  const signature = hmacSign(secret, encoded).toString('base64url')
  return `${encoded}${TOKEN_SEPARATOR}${signature}`
}

/**
 * Verify a signed session token synchronously against secret, version, and expiry.
 * @param token - Raw token read from cookie.
 * @param secret - Current server signing secret.
 * @param expectedPasswordVersion - Active password/session epoch.
 * @param nowMs - Current timestamp in milliseconds.
 * @returns True when signature, version, and expiration are all valid.
 */
export function verifySessionToken(
  token: string | undefined,
  secret: string,
  expectedPasswordVersion: number,
  nowMs: number = Date.now(),
): boolean {
  if (!token) return false
  const separatorAt = token.indexOf(TOKEN_SEPARATOR)
  if (separatorAt <= 0 || separatorAt !== token.lastIndexOf(TOKEN_SEPARATOR)) return false
  const encoded = token.slice(0, separatorAt)
  const signaturePart = token.slice(separatorAt + 1)
  if (!signaturePart) return false
  const expectedSig = hmacSign(secret, encoded)
  const providedSig = Buffer.from(signaturePart, 'base64url')
  if (providedSig.length !== expectedSig.length || !timingSafeEqual(providedSig, expectedSig)) {
    return false
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'))
  } catch {
    return false
  }
  if (typeof parsed !== 'object' || parsed === null) return false
  const record = parsed as Record<string, unknown>
  return record.v === expectedPasswordVersion
    && typeof record.exp === 'number'
    && Number.isFinite(record.exp)
    && record.exp > nowMs
}

/**
 * Extract the first cookie matching `name` from a Cookie header.
 * @param cookieHeader - Raw `Cookie` header value.
 * @param name - Exact cookie name.
 * @returns Cookie value, or undefined when missing.
 */
export function parseCookie(cookieHeader: string | undefined, name: string): string | undefined {
  if (!cookieHeader) return undefined
  const prefix = `${name}=`
  for (const part of cookieHeader.split(';')) {
    const trimmed = part.trim()
    if (!trimmed.startsWith(prefix)) continue
    return trimmed.slice(prefix.length)
  }
  return undefined
}

/**
 * Format a Set-Cookie header value for an authenticated remote session.
 * @param name - Cookie name.
 * @param token - Signed session token value.
 * @param maxAgeSeconds - Cookie Max-Age in seconds.
 * @param secure - Whether to append the `Secure` attribute.
 * @returns Serialized Set-Cookie header string.
 */
export function buildSessionCookie(name: string, token: string, maxAgeSeconds: number, secure: boolean): string {
  const attrs = `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}; Path=/; HttpOnly; SameSite=Lax`
  return `${name}=${token}; ${attrs}${secure ? '; Secure' : ''}`
}

/**
 * Format a Set-Cookie header value that clears the session cookie immediately.
 * @param name - Cookie name.
 * @param secure - Whether to append the `Secure` attribute.
 * @returns Serialized clearing Set-Cookie header string.
 */
export function buildClearCookie(name: string, secure: boolean): string {
  return `${name}=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`
}

/**
 * Resolve whether cookies issued for the current request should carry `Secure`.
 * @param mode - Configured cookie security mode.
 * @param protocol - Listener protocol reported by WebServer.
 * @param headers - Request headers checked for `x-forwarded-proto` in `auto` mode.
 * @returns True when the `Secure` attribute should be emitted.
 */
export function shouldUseSecureCookie(
  mode: CookieSecureMode,
  protocol: 'http:' | 'https:',
  headers: HeaderBag,
): boolean {
  if (mode === 'always') return true
  if (mode === 'never') return false
  if (protocol === 'https:') return true
  const forwarded = getHeader(headers, 'x-forwarded-proto')
  if (!forwarded) return false
  const first = forwarded.split(',')[0]?.trim().toLowerCase()
  return first === 'https'
}
