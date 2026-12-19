import { randomBytes, scrypt, scryptSync, timingSafeEqual } from 'node:crypto'

/** Maximum accepted password length in characters. */
export const PASSWORD_MAX_LENGTH = 128

const SCRYPT_N = 16_384
const SCRYPT_R = 8
const SCRYPT_P = 1
const SCRYPT_KEYLEN = 32
const SALT_BYTES = 16
const SCRYPT_MAXMEM = 64 * 1024 * 1024
const HASH_PREFIX = 'scrypt'

/** Rule names reported when a password fails validation. */
export type PasswordRule = 'minLength' | 'maxLength' | 'uppercase' | 'lowercase' | 'digit'

/** Outcome of checking a candidate password against policy. */
export type PasswordValidationResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly missing: readonly PasswordRule[] }

/** Precomputed hash used to equalize verification latency when no password is configured. */
export const DUMMY_HASH: string = encodeHash(
  randomBytes(SALT_BYTES),
  scryptSync('dsh-auth-dummy-password-0', randomBytes(SALT_BYTES), SCRYPT_KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM,
  }),
)

function encodeHash(salt: Buffer, derived: Buffer): string {
  return `${HASH_PREFIX}$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('base64url')}$${derived.toString('base64url')}`
}

function deriveKey(password: string, salt: Buffer, n: number, r: number, p: number, keylen: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, keylen, { N: n, r, p, maxmem: SCRYPT_MAXMEM }, (error, key) => {
      if (error) reject(error)
      else resolve(key)
    })
  })
}

/**
 * Validate a candidate password against length bounds and uppercase, lowercase, and digit rules.
 * @param password - Raw candidate password string (never trimmed).
 * @param minLength - Minimum allowed length configured by the plugin.
 * @returns Validation result listing every unmet rule in deterministic order.
 */
export function validatePassword(password: string, minLength: number): PasswordValidationResult {
  const missing: PasswordRule[] = []
  if (password.length < minLength) missing.push('minLength')
  if (password.length > PASSWORD_MAX_LENGTH) missing.push('maxLength')
  if (!/[A-Z]/.test(password)) missing.push('uppercase')
  if (!/[a-z]/.test(password)) missing.push('lowercase')
  if (!/[0-9]/.test(password)) missing.push('digit')
  return missing.length === 0 ? { ok: true } : { ok: false, missing }
}

/**
 * Hash a password using scrypt with a fresh 16-byte random salt.
 * @param password - Raw password to hash.
 * @returns Serialized `scrypt$N$r$p$salt$key` string.
 */
export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(SALT_BYTES)
  const derived = await deriveKey(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P, SCRYPT_KEYLEN)
  return encodeHash(salt, derived)
}

/**
 * Verify a candidate password against a serialized scrypt hash in constant time.
 * @param password - Raw password supplied by the caller.
 * @param storedHash - Serialized `scrypt$N$r$p$salt$key` hash.
 * @returns True only when the hash is valid and the derived key matches exactly.
 */
export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split('$')
  if (parts.length !== 6 || parts[0] !== HASH_PREFIX) return false
  const n = Number(parts[1])
  const r = Number(parts[2])
  const p = Number(parts[3])
  if (!Number.isSafeInteger(n) || n <= 1 || !Number.isSafeInteger(r) || r < 1 || !Number.isSafeInteger(p) || p < 1) {
    return false
  }
  const saltPart = parts[4]
  const keyPart = parts[5]
  if (!saltPart || !keyPart) return false
  const salt = Buffer.from(saltPart, 'base64url')
  const expected = Buffer.from(keyPart, 'base64url')
  if (salt.length === 0 || expected.length === 0) return false
  try {
    const actual = await deriveKey(password, salt, n, r, p, expected.length)
    return actual.length === expected.length && timingSafeEqual(actual, expected)
  } catch {
    return false
  }
}
