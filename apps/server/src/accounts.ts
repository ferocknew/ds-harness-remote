import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto'
import { readFileSync, statSync, type Stats } from 'node:fs'
import { TextDecoder } from 'node:util'

export type AccountsConfig = {
  accounts: { id: string; email: string; passwordHash: string }[]
  pairingStorageKey: string
  legacyAccountId?: string
}

export const ACCOUNT_PASSWORD_MIN_LENGTH = 12
export const ACCOUNT_PASSWORD_MAX_LENGTH = 1024
export const ACCOUNT_PASSWORD_HASH_PREFIX = 'scrypt-v1$'
export const ACCOUNT_PASSWORD_LENGTH_ERROR =
  `Password must be between ${ACCOUNT_PASSWORD_MIN_LENGTH} and ${ACCOUNT_PASSWORD_MAX_LENGTH} characters.`
export const PAIRING_STORAGE_KEY_BYTES = 32

export const ACCOUNT_SCRYPT_PARAMS = Object.freeze({
  N: 16384,
  r: 8,
  p: 1,
  maxmem: 64 * 1024 * 1024,
})

const PASSWORD_SALT_BYTES = 16
const PASSWORD_DERIVED_KEY_BYTES = 32
const ACCOUNT_ID_MAX_LENGTH = 64
const ACCOUNT_EMAIL_MAX_BYTES = 254
const MAX_ACCOUNTS = 256
const MAX_ACCOUNTS_FILE_BYTES = 1024 * 1024
const ACCOUNT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/u
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/u
const EMAIL_FORBIDDEN_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/u
const ACCOUNTS_TOP_LEVEL_KEYS = new Set(['accounts', 'pairingStorageKey', 'legacyAccountId'])
const ACCOUNT_KEYS = new Set(['id', 'email', 'passwordHash'])
const DUMMY_PASSWORD = 'invalid-password-placeholder'
const DUMMY_SALT = Buffer.alloc(PASSWORD_SALT_BYTES)
const DUMMY_DERIVED_KEY = Buffer.alloc(PASSWORD_DERIVED_KEY_BYTES)

export function normalizeLoginEmail(email: string): string {
  return email.trim().toLowerCase()
}

function invalidConfig(detail: string): never {
  throw new Error(`Invalid accounts configuration: ${detail}`)
}

function hasOwn(value: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(value, key)
}

function decodeCanonicalBase64Url(value: string, expectedBytes: number): Buffer | undefined {
  if (!BASE64URL_RE.test(value)) return undefined
  const decoded = Buffer.from(value, 'base64url')
  if (decoded.length !== expectedBytes) return undefined
  if (decoded.toString('base64url') !== value) return undefined
  return decoded
}

type DecodedPasswordHash = { salt: Buffer; derivedKey: Buffer }

function decodePasswordHash(value: string): DecodedPasswordHash | undefined {
  if (typeof value !== 'string' || !value.startsWith(ACCOUNT_PASSWORD_HASH_PREFIX)) return undefined
  const remainder = value.slice(ACCOUNT_PASSWORD_HASH_PREFIX.length)
  const separator = remainder.indexOf('$')
  if (separator <= 0 || separator !== remainder.lastIndexOf('$')) return undefined
  const salt = decodeCanonicalBase64Url(remainder.slice(0, separator), PASSWORD_SALT_BYTES)
  const derivedKey = decodeCanonicalBase64Url(remainder.slice(separator + 1), PASSWORD_DERIVED_KEY_BYTES)
  if (salt === undefined || derivedKey === undefined) return undefined
  return { salt, derivedKey }
}

function isValidAccountId(value: unknown): value is string {
  return typeof value === 'string' && value.length <= ACCOUNT_ID_MAX_LENGTH && ACCOUNT_ID_RE.test(value)
}

function normalizeDisplayEmail(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined
  const display = value.trim()
  if (display === '') return undefined
  if (EMAIL_FORBIDDEN_RE.test(display)) return undefined
  if (Buffer.byteLength(display, 'utf8') > ACCOUNT_EMAIL_MAX_BYTES) return undefined
  return display
}

export function parseAccountsConfig(input: unknown): AccountsConfig {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) {
    invalidConfig('root must be an object.')
  }
  const root = input as Record<string, unknown>
  if (Object.keys(root).some(key => !ACCOUNTS_TOP_LEVEL_KEYS.has(key))) {
    invalidConfig('root contains an unknown field.')
  }
  if (!hasOwn(root, 'accounts')) invalidConfig('"accounts" is required.')
  if (!hasOwn(root, 'pairingStorageKey')) invalidConfig('"pairingStorageKey" is required.')

  const rawAccounts = root.accounts
  if (!Array.isArray(rawAccounts)) invalidConfig('"accounts" must be an array.')
  if (rawAccounts.length === 0) invalidConfig('"accounts" must not be empty.')
  if (rawAccounts.length > MAX_ACCOUNTS) {
    invalidConfig(`"accounts" must contain at most ${MAX_ACCOUNTS} entries.`)
  }

  const accounts: AccountsConfig['accounts'] = []
  const ids = new Set<string>()
  const normalizedEmails = new Set<string>()
  for (let index = 0; index < rawAccounts.length; index += 1) {
    const rawAccount = rawAccounts[index]
    const location = `accounts[${index}]`
    if (typeof rawAccount !== 'object' || rawAccount === null || Array.isArray(rawAccount)) {
      invalidConfig(`${location} must be an object.`)
    }
    const entry = rawAccount as Record<string, unknown>
    if (Object.keys(entry).some(key => !ACCOUNT_KEYS.has(key))) {
      invalidConfig(`${location} contains an unknown field.`)
    }
    if (!hasOwn(entry, 'id')) invalidConfig(`${location}.id is required.`)
    if (!hasOwn(entry, 'email')) invalidConfig(`${location}.email is required.`)
    if (!hasOwn(entry, 'passwordHash')) invalidConfig(`${location}.passwordHash is required.`)

    const rawId = entry.id
    if (!isValidAccountId(rawId)) invalidConfig(`${location}.id is invalid.`)
    if (ids.has(rawId)) invalidConfig('account ids must be unique.')

    const displayEmail = normalizeDisplayEmail(entry.email)
    if (displayEmail === undefined) invalidConfig(`${location}.email is invalid.`)
    const normalizedEmail = normalizeLoginEmail(displayEmail)
    if (normalizedEmails.has(normalizedEmail)) invalidConfig('normalized account emails must be unique.')

    const passwordHash = entry.passwordHash
    if (typeof passwordHash !== 'string' || decodePasswordHash(passwordHash) === undefined) {
      invalidConfig(`${location}.passwordHash is invalid.`)
    }

    ids.add(rawId)
    normalizedEmails.add(normalizedEmail)
    accounts.push({ id: rawId, email: displayEmail, passwordHash })
  }

  const rawPairingStorageKey = root.pairingStorageKey
  if (
    typeof rawPairingStorageKey !== 'string' ||
    decodeCanonicalBase64Url(rawPairingStorageKey, PAIRING_STORAGE_KEY_BYTES) === undefined
  ) {
    invalidConfig('"pairingStorageKey" must be a canonical unpadded base64url 32-byte key.')
  }

  let legacyAccountId: string | undefined
  if (hasOwn(root, 'legacyAccountId') && root.legacyAccountId !== undefined) {
    const rawLegacyAccountId = root.legacyAccountId
    if (!isValidAccountId(rawLegacyAccountId)) invalidConfig('"legacyAccountId" is invalid.')
    if (!ids.has(rawLegacyAccountId)) {
      invalidConfig('"legacyAccountId" must reference an account in "accounts".')
    }
    legacyAccountId = rawLegacyAccountId
  }

  return legacyAccountId === undefined
    ? { accounts, pairingStorageKey: rawPairingStorageKey }
    : { accounts, pairingStorageKey: rawPairingStorageKey, legacyAccountId }
}

export function loadAccountsFile(path: string): AccountsConfig {
  if (typeof path !== 'string' || path.trim() === '') {
    throw new Error('Invalid accounts configuration file path.')
  }
  let stats: Stats
  try {
    stats = statSync(path)
  } catch {
    throw new Error('Unable to read accounts configuration file.')
  }
  if (!stats.isFile()) {
    throw new Error('Accounts configuration file is not a regular file.')
  }
  if (stats.size > MAX_ACCOUNTS_FILE_BYTES) {
    throw new Error('Accounts configuration file exceeds the size limit.')
  }
  let bytes: Buffer
  try {
    bytes = readFileSync(path)
  } catch {
    throw new Error('Unable to read accounts configuration file.')
  }
  if (bytes.length > MAX_ACCOUNTS_FILE_BYTES) {
    throw new Error('Accounts configuration file exceeds the size limit.')
  }
  let text: string
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  } catch {
    throw new Error('Invalid accounts configuration: file is not valid UTF-8.')
  }
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1)
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    throw new Error('Invalid accounts configuration: file is not valid JSON.')
  }
  return parseAccountsConfig(parsed)
}

function passwordCharacterCount(value: string): number {
  let count = 0
  for (const _character of value) {
    count += 1
    if (count > ACCOUNT_PASSWORD_MAX_LENGTH) return count
  }
  return count
}

function hasValidPasswordLength(value: unknown): value is string {
  if (typeof value !== 'string') return false
  const length = passwordCharacterCount(value)
  return length >= ACCOUNT_PASSWORD_MIN_LENGTH && length <= ACCOUNT_PASSWORD_MAX_LENGTH
}

function derivePasswordKey(password: string, salt: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, PASSWORD_DERIVED_KEY_BYTES, ACCOUNT_SCRYPT_PARAMS, (error, derivedKey) => {
      if (error) reject(error)
      else resolve(derivedKey)
    })
  })
}

export async function hashAccountPassword(password: string): Promise<string> {
  if (!hasValidPasswordLength(password)) {
    throw new Error(ACCOUNT_PASSWORD_LENGTH_ERROR)
  }
  const salt = randomBytes(PASSWORD_SALT_BYTES)
  const derivedKey = await derivePasswordKey(password, salt)
  return `${ACCOUNT_PASSWORD_HASH_PREFIX}${salt.toString('base64url')}$${derivedKey.toString('base64url')}`
}

export async function verifyAccountPassword(password: string, passwordHash?: string): Promise<boolean> {
  const validPassword = hasValidPasswordLength(password)
  const decoded = validPassword && typeof passwordHash === 'string'
    ? decodePasswordHash(passwordHash)
    : undefined
  if (!validPassword || decoded === undefined) {
    // Missing, malformed and out-of-policy credentials still pay for one scrypt
    // derivation so timing does not reveal whether the account or hash exists.
    const candidate = await derivePasswordKey(validPassword ? password : DUMMY_PASSWORD, DUMMY_SALT)
    timingSafeEqual(candidate, DUMMY_DERIVED_KEY)
    return false
  }
  const candidate = await derivePasswordKey(password, decoded.salt)
  return candidate.length === decoded.derivedKey.length && timingSafeEqual(candidate, decoded.derivedKey)
}
