import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterEach, describe, expect, it } from 'vitest'
import {
  ACCOUNT_PASSWORD_HASH_PREFIX,
  ACCOUNT_PASSWORD_LENGTH_ERROR,
  ACCOUNT_PASSWORD_MAX_LENGTH,
  ACCOUNT_PASSWORD_MIN_LENGTH,
  hashAccountPassword,
  loadAccountsFile,
  normalizeLoginEmail,
  parseAccountsConfig,
  verifyAccountPassword,
  type AccountsConfig,
} from '../src/accounts.js'

const pairingStorageKey = Buffer.alloc(32, 0x5a).toString('base64url')
const primaryId = 'acct-primary'
const primaryEmail = 'Owner@Example.com'
const saltOne = Buffer.alloc(16, 1).toString('base64url')
const saltTwo = Buffer.alloc(16, 2).toString('base64url')
const keyOne = Buffer.alloc(32, 3).toString('base64url')
const keyTwo = Buffer.alloc(32, 4).toString('base64url')
const hashOne = `${ACCOUNT_PASSWORD_HASH_PREFIX}${saltOne}$${keyOne}`
const hashTwo = `${ACCOUNT_PASSWORD_HASH_PREFIX}${saltTwo}$${keyTwo}`
const tempDirs: string[] = []

function validConfig(): AccountsConfig {
  return {
    accounts: [{ id: primaryId, email: primaryEmail, passwordHash: hashOne }],
    pairingStorageKey,
  }
}

function cloneConfig(config: AccountsConfig = validConfig()): AccountsConfig {
  return structuredClone(config)
}

function tempPath(name: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'accounts-test-'))
  tempDirs.push(dir)
  return join(dir, name)
}

function expectInvalid(input: unknown, forbidden: string[] = []): Error {
  let caught: unknown
  try {
    parseAccountsConfig(input)
  } catch (error) {
    caught = error
  }
  expect(caught).toBeInstanceOf(Error)
  const error = caught as Error
  expect(error.message).toMatch(/^Invalid accounts configuration: /u)
  for (const value of forbidden) expect(error.message).not.toContain(value)
  return error
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true })
})

describe('account configuration', () => {
  it('normalizes login emails by trimming and case-folding', () => {
    expect(normalizeLoginEmail('  Owner@Example.COM  ')).toBe('owner@example.com')
    expect(normalizeLoginEmail('Legacy-User')).toBe('legacy-user')
  })

  it('parses strict config, keeps trimmed email display and resolves legacy mapping', () => {
    const input: AccountsConfig = {
      accounts: [
        { id: 'acct-1', email: '  Alice@Example.COM  ', passwordHash: hashOne },
        { id: 'legacy_user.2', email: 'OldUserName', passwordHash: hashTwo },
      ],
      pairingStorageKey,
      legacyAccountId: 'legacy_user.2',
    }
    const parsed = parseAccountsConfig(input)
    expect(parsed).toEqual({
      accounts: [
        { id: 'acct-1', email: 'Alice@Example.COM', passwordHash: hashOne },
        { id: 'legacy_user.2', email: 'OldUserName', passwordHash: hashTwo },
      ],
      pairingStorageKey,
      legacyAccountId: 'legacy_user.2',
    })
    expect(parsed).not.toBe(input)
    expect(parsed.accounts).not.toBe(input.accounts)
    expect(parsed.accounts[0]).not.toBe(input.accounts[0])

    const minimal = validConfig()
    const parsedMinimal = parseAccountsConfig(minimal)
    expect(parsedMinimal).toEqual(minimal)
    expect('legacyAccountId' in parsedMinimal).toBe(false)
  })

  it('rejects malformed roots, empty accounts, unknown fields and size boundaries', () => {
    for (const root of [null, undefined, 'text', 42, [], true]) {
      expectInvalid(root)
    }
    expectInvalid({ pairingStorageKey })
    expectInvalid({ accounts: [] })
    expectInvalid({ ...validConfig(), note: 'unknown-secret-value' }, ['unknown-secret-value'])

    const tooMany = Array.from({ length: 257 }, (_, index) => ({
      id: `acct-${index}`,
      email: `user-${index}@example.com`,
      passwordHash: hashOne,
    }))
    expectInvalid({ accounts: tooMany, pairingStorageKey })

    const atLimit = tooMany.slice(0, 256)
    expect(parseAccountsConfig({ accounts: atLimit, pairingStorageKey }).accounts).toHaveLength(256)

    const unknownAccountField = cloneConfig()
    Object.assign(unknownAccountField.accounts[0]!, { extra: 'unknown-account-secret' })
    expectInvalid(unknownAccountField, ['unknown-account-secret'])
  })

  it('rejects invalid account shapes, ids, duplicate ids and normalized duplicate emails', () => {
    for (const value of [null, [], 'account', 7]) {
      expectInvalid({ accounts: [value], pairingStorageKey })
    }
    for (const field of ['id', 'email', 'passwordHash'] as const) {
      const missing = cloneConfig() as unknown as Record<string, unknown>
      delete (missing.accounts as Record<string, unknown>[])[0]![field]
      expectInvalid(missing)
    }
    const nonString = cloneConfig() as unknown as { accounts: Record<string, unknown>[] }
    nonString.accounts[0]!.id = 12
    expectInvalid(nonString)

    for (const id of ['', ' leading', 'trailing ', '_leading', '-dash', '.dot', 'has space', 'ümlaut', 'a'.repeat(65)]) {
      const config = cloneConfig()
      config.accounts[0]!.id = id
      expectInvalid(config, id === '' ? [] : [id])
    }
    const maxId = 'a'.repeat(64)
    const maxIdConfig = cloneConfig()
    maxIdConfig.accounts[0]!.id = maxId
    expect(parseAccountsConfig(maxIdConfig).accounts[0]!.id).toBe(maxId)

    const duplicateId = cloneConfig()
    duplicateId.accounts.push({ id: primaryId, email: 'second@example.com', passwordHash: hashTwo })
    expectInvalid(duplicateId)

    const duplicateEmail = cloneConfig()
    duplicateEmail.accounts.push({
      id: 'second-account',
      email: '  owner@EXAMPLE.com ',
      passwordHash: hashTwo,
    })
    expectInvalid(duplicateEmail, ['owner@EXAMPLE.com', 'Owner@Example.com'])
  })

  it('accepts legacy usernames and enforces email size and content bounds', () => {
    for (const email of ['', '   ', 'bad\nname', 'bad\u0000name', 'bad\u2028name', 'x'.repeat(255)]) {
      const config = cloneConfig()
      config.accounts[0]!.email = email
      expectInvalid(config, email.trim() === '' ? [] : [email.trim()])
    }
    const legacy = cloneConfig()
    legacy.accounts[0]!.email = 'legacy-admin'
    expect(parseAccountsConfig(legacy).accounts[0]!.email).toBe('legacy-admin')

    const maxEmail = 'a'.repeat(254)
    const maxEmailConfig = cloneConfig()
    maxEmailConfig.accounts[0]!.email = maxEmail
    expect(parseAccountsConfig(maxEmailConfig).accounts[0]!.email).toBe(maxEmail)

    const trimmed = cloneConfig()
    trimmed.accounts[0]!.email = '  Legacy-User  '
    expect(parseAccountsConfig(trimmed).accounts[0]!.email).toBe('Legacy-User')
  })

  it('validates password hash version prefix and canonical base64url parts', () => {
    const invalidHashes = [
      '',
      `${saltOne}$${keyOne}`,
      `${ACCOUNT_PASSWORD_HASH_PREFIX}scrypt-v2$${saltOne}$${keyOne}`,
      `${ACCOUNT_PASSWORD_HASH_PREFIX}${saltOne}$${keyOne}$extra`,
      `${ACCOUNT_PASSWORD_HASH_PREFIX}${Buffer.alloc(15, 1).toString('base64url')}$${keyOne}`,
      `${ACCOUNT_PASSWORD_HASH_PREFIX}${saltOne}$${Buffer.alloc(31, 2).toString('base64url')}`,
      `${ACCOUNT_PASSWORD_HASH_PREFIX}${saltOne}=$${keyOne}`,
      `${ACCOUNT_PASSWORD_HASH_PREFIX}${Buffer.alloc(16).toString('base64url').slice(0, -1)}B$${keyOne}`,
      `${ACCOUNT_PASSWORD_HASH_PREFIX}${saltOne}$${keyOne}!`,
    ]
    for (const passwordHash of invalidHashes) {
      const config = cloneConfig()
      config.accounts[0]!.passwordHash = passwordHash
      expectInvalid(config, passwordHash === '' ? [] : [passwordHash])
    }
  })

  it('validates canonical 32-byte pairing storage keys', () => {
    const nonCanonical = `${Buffer.alloc(32).toString('base64url').slice(0, -1)}B`
    const invalidKeys = [
      null,
      42,
      'short',
      Buffer.alloc(31).toString('base64url'),
      Buffer.alloc(33).toString('base64url'),
      `${pairingStorageKey}=`,
      nonCanonical,
      `${pairingStorageKey.slice(0, -1)}!`,
    ]
    for (const key of invalidKeys) {
      const config = cloneConfig() as unknown as Record<string, unknown>
      config.pairingStorageKey = key
      expectInvalid(config, typeof key === 'string' && key.length > 4 ? [key] : [])
    }
  })

  it('requires legacyAccountId to be a valid id present in accounts', () => {
    for (const legacyAccountId of [null, '', '_bad', 'missing-account', 5]) {
      expectInvalid({ ...validConfig(), legacyAccountId })
    }
    const config = validConfig()
    config.legacyAccountId = primaryId
    expect(parseAccountsConfig(config).legacyAccountId).toBe(primaryId)
  })

  it('loads accounts files and sanitizes read, decode and parse errors', () => {
    const validPath = tempPath('accounts.json')
    const stored: AccountsConfig = { ...validConfig(), legacyAccountId: primaryId }
    writeFileSync(validPath, JSON.stringify(stored))
    expect(loadAccountsFile(validPath)).toEqual(stored)

    const marker = 'TOP_SECRET_CONFIG_MARKER'
    const malformedPath = tempPath('malformed.json')
    writeFileSync(malformedPath, `{"accounts": "${marker}"`)
    const assertSanitized = (path: string, forbidden: string[], expected: RegExp) => {
      let caught: unknown
      try {
        loadAccountsFile(path)
      } catch (error) {
        caught = error
      }
      expect(caught).toBeInstanceOf(Error)
      const message = (caught as Error).message
      expect(message).toMatch(expected)
      expect(message).not.toContain(path)
      expect(message).not.toContain('accounts-test-')
      for (const value of forbidden) expect(message).not.toContain(value)
    }
    assertSanitized(malformedPath, [marker], /not valid JSON/u)

    const unknownPath = tempPath('unknown.json')
    writeFileSync(unknownPath, JSON.stringify({ ...validConfig(), note: marker }))
    assertSanitized(unknownPath, [marker, unknownPath], /Invalid accounts configuration/u)

    const invalidUtf8Path = tempPath('binary.json')
    writeFileSync(invalidUtf8Path, Buffer.from([0xff, 0xfe, 0xfd]))
    assertSanitized(invalidUtf8Path, [invalidUtf8Path], /not valid UTF-8/u)

    const oversizedPath = tempPath('oversized.json')
    writeFileSync(oversizedPath, Buffer.alloc(1024 * 1024 + 1, 0x20))
    assertSanitized(oversizedPath, [oversizedPath], /size limit/u)

    const missingPath = join(tempPath('placeholder'), 'missing.json')
    expect(() => loadAccountsFile(missingPath)).toThrow('Unable to read accounts configuration file.')
    assertSanitized(missingPath, [missingPath, 'placeholder'], /Unable to read/u)
  })
})

describe('account password hashing', () => {
  const password = 'correct-horse-battery'

  it('hashes with the versioned scrypt format and an independent random salt', async () => {
    const first = await hashAccountPassword(password)
    const second = await hashAccountPassword(password)
    expect(first.startsWith(ACCOUNT_PASSWORD_HASH_PREFIX)).toBe(true)
    expect(second.startsWith(ACCOUNT_PASSWORD_HASH_PREFIX)).toBe(true)
    const [firstSalt, firstKey] = first.slice(ACCOUNT_PASSWORD_HASH_PREFIX.length).split('$')
    const [secondSalt, secondKey] = second.slice(ACCOUNT_PASSWORD_HASH_PREFIX.length).split('$')
    expect(Buffer.from(firstSalt!, 'base64url')).toHaveLength(16)
    expect(Buffer.from(firstKey!, 'base64url')).toHaveLength(32)
    expect(Buffer.from(firstSalt!, 'base64url').toString('base64url')).toBe(firstSalt)
    expect(Buffer.from(firstKey!, 'base64url').toString('base64url')).toBe(firstKey)
    expect(firstSalt).not.toBe(secondSalt)
    expect(first).not.toBe(second)

    const config = cloneConfig()
    config.accounts[0]!.passwordHash = first
    expect(parseAccountsConfig(config).accounts[0]!.passwordHash).toBe(first)

    expect(await verifyAccountPassword(password, first)).toBe(true)
    expect(await verifyAccountPassword(password, second)).toBe(true)
    expect(await verifyAccountPassword(`${password}-wrong`, first)).toBe(false)
  })

  it('enforces the 12-1024 character password range without echoing passwords', async () => {
    const tooShort = 's3cret-shor'
    const tooLong = 'z'.repeat(ACCOUNT_PASSWORD_MAX_LENGTH + 1)
    for (const invalid of [tooShort, tooLong]) {
      let caught: unknown
      try {
        await hashAccountPassword(invalid)
      } catch (error) {
        caught = error
      }
      expect(caught).toBeInstanceOf(Error)
      expect((caught as Error).message).toBe(ACCOUNT_PASSWORD_LENGTH_ERROR)
      expect((caught as Error).message).not.toContain(invalid)
    }
    const minimum = 'a'.repeat(ACCOUNT_PASSWORD_MIN_LENGTH)
    const maximum = 'b'.repeat(ACCOUNT_PASSWORD_MAX_LENGTH)
    const minHash = await hashAccountPassword(minimum)
    const maxHash = await hashAccountPassword(maximum)
    expect(await verifyAccountPassword(minimum, minHash)).toBe(true)
    expect(await verifyAccountPassword(maximum, maxHash)).toBe(true)
    expect(await verifyAccountPassword('short', minHash)).toBe(false)
  })

  it('returns false for missing, malformed and tampered hashes', async () => {
    const valid = await hashAccountPassword(password)
    const keyStart = valid.lastIndexOf('$') + 1
    const replacement = valid[keyStart] === 'A' ? 'B' : 'A'
    const tampered = `${valid.slice(0, keyStart)}${replacement}${valid.slice(keyStart + 1)}`
    expect(await verifyAccountPassword(password, undefined)).toBe(false)
    expect(await verifyAccountPassword(password, '')).toBe(false)
    expect(await verifyAccountPassword(password, `scrypt-v2$${saltOne}$${keyOne}`)).toBe(false)
    expect(await verifyAccountPassword(password, tampered)).toBe(false)
  })

  it('rejects tampered or wrong-format hashes during config parsing', () => {
    const config = cloneConfig()
    config.accounts[0]!.passwordHash = `${hashOne.slice(0, -1)}B`
    expectInvalid(config)
  })
})

describe('accounts CLI', () => {
  const cliPath = fileURLToPath(new URL('../src/accounts-cli.ts', import.meta.url))
  const tsxCli = fileURLToPath(new URL('../node_modules/tsx/dist/cli.mjs', import.meta.url))

  function runCli(args: string[], input?: string) {
    return spawnSync(process.execPath, [tsxCli, cliPath, ...args], {
      input,
      encoding: 'utf8',
      timeout: 30_000,
    })
  }

  it('reads a password from piped stdin without echoing it and prints only the hash', async () => {
    const secret = 'cli-test-password-123'
    const result = runCli(['hash-password'], `${secret}\n`)
    expect(result.status).toBe(0)
    expect(result.stdout).toMatch(/^scrypt-v1\$[A-Za-z0-9_-]+\$[A-Za-z0-9_-]+\n$/u)
    expect(result.stdout).not.toContain(secret)
    expect(result.stderr).not.toContain(secret)
    expect(await verifyAccountPassword(secret, result.stdout.trim())).toBe(true)
  })

  it('accepts a repeated confirmation on stdin and rejects mismatches, short passwords and argv secrets', () => {
    const secret = 'cli-test-password-123'
    const confirmed = runCli(['hash-password'], `${secret}\n${secret}\n`)
    expect(confirmed.status).toBe(0)
    expect(confirmed.stdout.startsWith(ACCOUNT_PASSWORD_HASH_PREFIX)).toBe(true)

    const mismatch = runCli(['hash-password'], `${secret}\ndifferent-password-123\n`)
    expect(mismatch.status).toBe(1)
    expect(mismatch.stdout).toBe('')
    expect(mismatch.stderr).toContain('Passwords do not match.')
    expect(mismatch.stderr).not.toContain(secret)

    const shortSecret = 'short-pw'
    const short = runCli(['hash-password'], `${shortSecret}\n`)
    expect(short.status).toBe(1)
    expect(short.stdout).toBe('')
    expect(short.stderr).toContain('12 and 1024')
    expect(short.stderr).not.toContain(shortSecret)

    const argvSecret = 'argv-secret-password'
    const fromArgv = runCli(['hash-password', argvSecret])
    expect(fromArgv.status).toBe(1)
    expect(fromArgv.stdout).toBe('')
    expect(fromArgv.stderr).not.toContain(argvSecret)
    expect(fromArgv.stderr).toContain('command line')
  })

  it('generates canonical 32-byte pairing storage keys', () => {
    const result = runCli(['generate-pairing-key'])
    expect(result.status).toBe(0)
    const key = result.stdout.trim()
    expect(Buffer.from(key, 'base64url')).toHaveLength(32)
    expect(Buffer.from(key, 'base64url').toString('base64url')).toBe(key)
  })
})
