import { getHeader, type HeaderBag } from './session.ts'

const STATIC_ASSET_EXT_RE = /\.(?:js|mjs|cjs|css|map|png|jpg|jpeg|gif|svg|ico|webp|woff2?|ttf|json|webmanifest|gz)$/i

/**
 * Determine whether a WHATWG URL hostname refers to the local loopback interface.
 * @param hostname - Normalized hostname (IPv6 literals retain brackets).
 * @returns True for `localhost`, `[::1]`, or any IPv4 address in `127.0.0.0/8`.
 */
export function isLoopbackHostname(hostname: string): boolean {
  if (hostname === 'localhost' || hostname === '[::1]') return true
  const parts = hostname.split('.')
  return parts.length === 4
    && parts[0] === '127'
    && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255)
}

function isLoopbackAuthority(authority: string): boolean {
  const trimmed = authority.trim()
  if (!trimmed) return false
  try {
    return isLoopbackHostname(new URL(`http://${trimmed}`).hostname)
  } catch {
    return false
  }
}

/**
 * Classify a request as local loopback only when `Host` and every `X-Forwarded-Host` entry are loopback.
 * Missing or malformed `Host` fails closed as remote.
 * @param headers - Request header collection.
 * @returns True only for loopback requests without a remote forwarded host.
 */
export function isLoopbackRequest(headers: HeaderBag): boolean {
  const host = getHeader(headers, 'host')
  if (!host || !isLoopbackAuthority(host)) return false
  const forwarded = getHeader(headers, 'x-forwarded-host')
  if (!forwarded) return true
  return forwarded.split(',').every(isLoopbackAuthority)
}

function parseAuthority(authority: string, scheme: 'http:' | 'https:' = 'http:'): URL | undefined {
  try {
    return new URL(`${scheme}//${authority}`)
  } catch {
    return undefined
  }
}

function canonicalAuthority(entry: string, entryUrl: URL): string {
  const otherScheme = entryUrl.protocol === 'http:' ? 'https:' : 'http:'
  const port = entryUrl.port !== '' ? entryUrl.port : parseAuthority(entry, otherScheme)?.port ?? ''
  return port === '' ? entryUrl.hostname : `${entryUrl.hostname}:${port}`
}

/**
 * Validate and normalize one remote `host` or `host:port` allowlist entry.
 * Rejects schemes, paths, userinfo, queries, fragments, whitespace, non-canonical spellings, and loopback hosts.
 * @param raw - Raw user-supplied authority string.
 * @returns Canonical lowercase authority, or undefined when invalid or loopback.
 */
export function normalizeAllowedHost(raw: string): string | undefined {
  const trimmed = raw.trim()
  if (!trimmed || /[\s/@?#]/.test(trimmed)) return undefined
  const parsed = parseAuthority(trimmed)
  if (parsed === undefined) return undefined
  const canonical = canonicalAuthority(trimmed, parsed)
  if (canonical !== trimmed.toLowerCase()) return undefined
  if (isLoopbackHostname(parsed.hostname)) return undefined
  return canonical
}

/**
 * Match a request `Host` header against normalized remote allowlist entries.
 * Port-less entries match any port on that hostname; entries with a port match exactly.
 * @param hostHeader - Verbatim HTTP `Host` header.
 * @param allowedHosts - Canonical remote authorities managed by dsh-auth.
 * @param protocol - Listener protocol used when normalizing default ports.
 * @returns True when `hostHeader` matches at least one allowlist entry.
 */
export function matchesAllowedHost(
  hostHeader: string | undefined,
  allowedHosts: readonly string[],
  protocol: 'http:' | 'https:' = 'http:',
): boolean {
  if (!hostHeader || allowedHosts.length === 0) return false
  const hostUrl = parseAuthority(hostHeader, protocol)
  if (hostUrl === undefined) return false
  return allowedHosts.some((entry) => {
    const entryUrl = parseAuthority(entry, protocol)
    if (entryUrl === undefined) return false
    return canonicalAuthority(entry, entryUrl) === entryUrl.hostname
      ? entryUrl.hostname === hostUrl.hostname
      : entryUrl.host === hostUrl.host
  })
}

/**
 * Verify that an HTTP(S) `Origin` header matches `host` under the Origin's own scheme.
 * Parsing `Host` under `Origin`'s scheme supports HTTPS reverse proxies forwarding to plain HTTP.
 * @param origin - Verbatim `Origin` header value.
 * @param host - Verbatim `Host` header value.
 * @returns True only for same-authority `http:` / `https:` origins.
 */
export function isSameAuthorityOrigin(origin: string, host: string): boolean {
  let originUrl: URL
  try {
    originUrl = new URL(origin)
  } catch {
    return false
  }
  const scheme = originUrl.protocol === 'https:' ? 'https:'
    : originUrl.protocol === 'http:' ? 'http:'
      : undefined
  if (scheme === undefined) return false
  const hostUrl = parseAuthority(host, scheme)
  return hostUrl !== undefined && originUrl.host === hostUrl.host
}

/** Source-trust verdict for requests checked against dsh-auth's managed remote allowlist. */
export type AllowedHostTrust = 'unmatched' | 'trusted' | 'forbidden'

/**
 * Evaluate whether a remote request matches `allowedHosts` and satisfies same-origin browser checks.
 * @param headers - Request headers containing `Host`, optional `Origin`, and optional `Sec-Fetch-Site`.
 * @param allowedHosts - Canonical remote authorities managed by dsh-auth.
 * @param protocol - Listener protocol used when normalizing default ports.
 * @returns `'unmatched'` to defer to DSH, `'forbidden'` on cross-site/origin mismatch, or `'trusted'`.
 */
export function evaluateAllowedHostTrust(
  headers: HeaderBag,
  allowedHosts: readonly string[],
  protocol: 'http:' | 'https:' = 'http:',
): AllowedHostTrust {
  const host = getHeader(headers, 'host')
  if (!matchesAllowedHost(host, allowedHosts, protocol)) return 'unmatched'
  if (getHeader(headers, 'sec-fetch-site')?.toLowerCase() === 'cross-site') return 'forbidden'
  const origin = getHeader(headers, 'origin')
  if (origin !== undefined && !isSameAuthorityOrigin(origin, host!)) return 'forbidden'
  return 'trusted'
}

/**
 * Return the display host label preferring the first `X-Forwarded-Host` entry.
 * @param headers - Request header collection.
 * @returns Host authority string, falling back to `'dsh'`.
 */
export function hostLabel(headers: HeaderBag): string {
  const forwarded = getHeader(headers, 'x-forwarded-host')?.split(',')[0]?.trim()
  return forwarded || getHeader(headers, 'host') || 'dsh'
}

/**
 * Restrict redirect targets to safe relative application paths outside `/auth`.
 * @param raw - Untrusted `next` parameter from query or form body.
 * @returns Safe relative path, falling back to `'/'`.
 */
export function sanitizeNext(raw: string | null | undefined): string {
  if (!raw || !raw.startsWith('/') || raw.startsWith('//') || raw.includes('\\')) return '/'
  if (raw === '/auth' || raw.startsWith('/auth/') || raw.startsWith('/auth?')) return '/'
  return raw
}

/**
 * Distinguish top-level browser HTML navigations from API calls and static asset requests.
 * @param method - HTTP request method.
 * @param pathname - Parsed URL pathname.
 * @param headers - Request headers containing `Accept`.
 * @returns True when unauthenticated callers should receive an HTML redirect or status page.
 */
export function isHtmlNavigation(method: string | undefined, pathname: string, headers: HeaderBag): boolean {
  if (method !== 'GET' && method !== 'HEAD') return false
  if (pathname === '/api' || pathname.startsWith('/api/')) return false
  if (pathname === '/plugins' || pathname.startsWith('/plugins/')) return false
  if (pathname === '/auth' || pathname.startsWith('/auth/')) return false
  if (pathname === '/') return true
  const accept = getHeader(headers, 'accept') ?? ''
  return accept.includes('text/html') && !STATIC_ASSET_EXT_RE.test(pathname)
}

/** Configuration for the sliding-window login failure limiter. */
export interface RateLimiterOptions {
  readonly maxFailures: number
  readonly windowSeconds: number
  readonly now?: () => number
}

/** Result of checking whether a client key may attempt password verification. */
export type RateLimitCheck =
  | { readonly allowed: true }
  | { readonly allowed: false; readonly retryAfterSeconds: number }

const PRUNE_THRESHOLD = 256

/** Sliding-window limiter keyed by client address to slow online password guessing. */
export class RateLimiter {
  private readonly maxFailures: number
  private readonly windowMs: number
  private readonly now: () => number
  private readonly buckets = new Map<string, number[]>()

  /** @param options - Maximum allowed failures, rolling window length, and optional clock. */
  constructor(options: RateLimiterOptions) {
    this.maxFailures = Math.max(1, options.maxFailures)
    this.windowMs = Math.max(1, options.windowSeconds) * 1000
    this.now = options.now ?? Date.now
  }

  /**
   * Check whether `key` is currently locked out.
   * @param key - Client key (typically socket remote address).
   * @returns Allowed flag, or remaining cooldown in whole seconds.
   */
  check(key: string): RateLimitCheck {
    const now = this.now()
    const timestamps = this.active(key, now)
    if (timestamps.length < this.maxFailures) return { allowed: true }
    const oldest = timestamps[0] ?? now
    const retryAfterSeconds = Math.max(1, Math.ceil((oldest + this.windowMs - now) / 1000))
    return { allowed: false, retryAfterSeconds }
  }

  /**
   * Record one failed password attempt for `key`.
   * @param key - Client key.
   */
  recordFailure(key: string): void {
    const now = this.now()
    const timestamps = this.active(key, now)
    timestamps.push(now)
    this.buckets.set(key, timestamps)
    if (this.buckets.size > PRUNE_THRESHOLD) this.prune(now)
  }

  /**
   * Clear recorded failures for `key` after a successful sign-in.
   * @param key - Client key.
   */
  reset(key: string): void {
    this.buckets.delete(key)
  }

  private active(key: string, now: number): number[] {
    const existing = this.buckets.get(key)
    if (!existing) return []
    const cutoff = now - this.windowMs
    const recent = existing.filter(ts => ts > cutoff)
    if (recent.length === 0) this.buckets.delete(key)
    else this.buckets.set(key, recent)
    return recent
  }

  private prune(now: number): void {
    const cutoff = now - this.windowMs
    for (const [key, timestamps] of this.buckets) {
      const recent = timestamps.filter(ts => ts > cutoff)
      if (recent.length === 0) this.buckets.delete(key)
      else this.buckets.set(key, recent)
    }
  }
}
