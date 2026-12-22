import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, it } from 'vitest'
import type { AccountDeviceDescriptor } from '@ds-harness-remote/protocol'
import { generateKeyPair } from '../../../packages/crypto/src/index.js'
import { computePairingProof, PairingService } from '../src/pairing.js'
import { ApiError, Store, hash, secret, type MultiAccountStoreOptions, type PairingSideCredentials } from '../src/store.js'

const EMAIL_A = 'alice@example.com'
const EMAIL_B = 'bob@example.com'
const PAIRING_KEY = Buffer.alloc(32, 0x5a)
let dir: string
let file: string
const stores: Store[] = []
const services: PairingService[] = []
const saved = () => JSON.parse(readFileSync(file, 'utf8')) as Record<string, any>

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'multi-account-store-'))
  file = join(dir, 'state.json')
})

afterEach(async () => {
  for (const service of services.splice(0)) await service.close().catch(() => {})
  for (const store of stores.splice(0)) await store.flush().catch(() => {})
  rmSync(dir, { recursive: true, force: true })
})

type AccountEntry = { email: string; passwordVersion: string }

function baseAccounts(): Map<string, AccountEntry> {
  return new Map([
    ['alpha', { email: EMAIL_A, passwordVersion: 'alpha-v1' }],
    ['beta', { email: EMAIL_B, passwordVersion: 'beta-v1' }],
  ])
}

function multiOptions(
  accounts: ReadonlyMap<string, AccountEntry> = baseAccounts(),
  options: { pairingKey?: Buffer; legacyAccountId?: string } = {},
): MultiAccountStoreOptions {
  return {
    accounts,
    pairingKey: Buffer.from(options.pairingKey ?? PAIRING_KEY),
    ...(options.legacyAccountId === undefined ? {} : { legacyAccountId: options.legacyAccountId }),
  }
}

function openMulti(
  accounts: ReadonlyMap<string, AccountEntry> = baseAccounts(),
  options: { pairingKey?: Buffer; legacyAccountId?: string; pairingEnabled?: boolean } = {},
): Store {
  const { pairingEnabled = true, ...rest } = options
  const store = new Store(file, multiOptions(accounts, rest), undefined, pairingEnabled)
  stores.push(store)
  return store
}

function openLegacy(account = 'legacy@example.com', password = 'local-test-password'): Store {
  const store = new Store(file, account, password)
  stores.push(store)
  return store
}

function device<R extends 'host' | 'client'>(role: R, overrides: Partial<AccountDeviceDescriptor> = {}) {
  const keys = generateKeyPair()
  const descriptor: AccountDeviceDescriptor = {
    deviceId: randomUUID(),
    name: role,
    role,
    platform: 'linux',
    clientVersion: 'test',
    identityKey: keys.publicKey,
    ...overrides,
  }
  return { ...descriptor, descriptor, keys }
}

function rewriteFile(change: (state: Record<string, any>) => void): void {
  const state = saved()
  change(state)
  writeFileSync(file, JSON.stringify(state))
}

function expectApiError(fn: () => unknown, code: string, status: number): void {
  let caught: unknown
  try {
    fn()
  } catch (error) {
    caught = error
  }
  expect(caught).toMatchObject({ code, status })
}

async function pairAndConfirm(service: PairingService, host: ReturnType<typeof device>, mobile: ReturnType<typeof device>) {
  const pair = await beginPairing(service, host, mobile)
  const status = await pair.confirm((await pair.claim()).verificationCode)
  expect(status.state).toBe('completed')
  return {
    pair,
    status,
    hostCredentials: status.credentials!,
    mobileCredentials: pair.status().credentials!,
  }
}

async function beginPairing(service: PairingService, host: ReturnType<typeof device>, mobile: ReturnType<typeof device>) {
  const created = await service.createSession({ v: 1, device: host.descriptor })
  const { sessionId: id, serverPublicKey, scanSecret } = created
  const request = (side: 'host' | 'mobile', action: string, body: object) => {
    const path = `/api/v1/device-pairing/sessions/${id}/${action}`
    const raw = JSON.stringify(body)
    const key = side === 'host' ? host.keys.privateKey : mobile.keys.privateKey
    return [path, raw, body, computePairingProof(key, serverPublicKey, id, path, raw, side)] as const
  }
  const submissionId = randomUUID()
  return {
    created,
    host,
    mobile,
    claim: () => service.claim(id, ...request('mobile', 'claim', { scanSecret, device: mobile.descriptor })),
    confirm: (verificationCode: string, submission = submissionId) =>
      service.confirm(id, ...request('host', 'host/confirm', { verificationCode, submissionId: submission })),
    status: () => service.status(id, 'mobile', ...request('mobile', 'mobile/status', {})),
    statusWith: (target: PairingService, side: 'host' | 'mobile' = 'mobile') =>
      target.status(id, side, ...request(side, `${side}/status`, {})),
  }
}

async function seedTwoAccounts() {
  const store = openMulti()
  const hostA = device('host')
  const clientA = device('client')
  const hostB = device('host')
  const clientB = device('client')
  await store.register(hostA.descriptor, { ownerAccount: 'alpha' })
  const clientATokens = await store.register(clientA.descriptor, { ownerAccount: 'alpha' })
  const rotatedA = await store.refresh(clientA.deviceId, clientATokens.refreshToken)
  await store.register(hostB.descriptor, { ownerAccount: 'beta' })
  const clientBTokens = await store.register(clientB.descriptor, { ownerAccount: 'beta' })
  const rotatedB = await store.refresh(clientB.deviceId, clientBTokens.refreshToken)
  const revokedA = device('client')
  await store.register(revokedA.descriptor, { ownerAccount: 'alpha' })
  await store.revoke(revokedA.deviceId)
  const service = new PairingService(store)
  services.push(service)
  const pairA = await pairAndConfirm(service, hostA, device('client'))
  const pairB = await pairAndConfirm(service, hostB, device('client'))
  return {
    store, hostA, clientA, hostB, clientB, revokedA,
    clientATokens, rotatedA, clientBTokens, rotatedB, service, pairA, pairB,
    pairAMembership: store.membershipFor(pairA.pair.mobile.deviceId, hostA.deviceId)!,
    pairBMembership: store.membershipFor(pairB.pair.mobile.deviceId, hostB.deviceId)!,
  }
}

it('writes v3 state without reversible credentials and requires explicit device ownership', async () => {
  const store = openMulti()
  const host = device('host')
  const client = device('client')
  const betaHost = device('host')
  await expect(store.register(host.descriptor)).rejects.toMatchObject({ code: 'DEVICE_OWNERSHIP_REQUIRED', status: 403 })
  await expect(store.register(host.descriptor, { ownerAccount: 'missing' })).rejects.toMatchObject({ code: 'DEVICE_OWNERSHIP_REQUIRED', status: 403 })

  const hostTokens = await store.register(host.descriptor, { ownerAccount: 'alpha' })
  await store.register(client.descriptor, { ownerAccount: 'alpha' })
  await store.register(betaHost.descriptor, { ownerAccount: 'beta' })

  expect(store.account).toBe('')
  expect(store.ownerOf(store.get(host.deviceId))).toBe('alpha')
  expect(store.listForAccount('alpha').map(item => item.descriptor.deviceId).sort())
    .toEqual([host.deviceId, client.deviceId].sort())
  expect(store.listForAccount('beta').map(item => item.descriptor.deviceId)).toEqual([betaHost.deviceId])
  expect(store.getForAccount(host.deviceId, 'alpha').descriptor.deviceId).toBe(host.deviceId)
  expectApiError(() => store.getForAccount(host.deviceId, 'beta'), 'DEVICE_NOT_FOUND', 404)
  expectApiError(() => store.getForAccount(host.deviceId, 'missing'), 'DEVICE_NOT_FOUND', 404)
  expect(store.authenticate(hostTokens.accessToken).descriptor.deviceId).toBe(host.deviceId)

  const raw = saved()
  expect(raw.version).toBe(3)
  expect(raw.accounts).toEqual({
    alpha: { passwordVersion: 'alpha-v1' },
    beta: { passwordVersion: 'beta-v1' },
  })
  for (const forbidden of ['account', 'salt', 'verifier', 'pairingKey', 'pairings']) {
    expect(Object.hasOwn(raw, forbidden)).toBe(false)
  }
  expect(raw.devices[host.deviceId]).toMatchObject({ ownerAccount: 'alpha', accountKind: 'standard' })
  expect(raw.devices[host.deviceId].descriptor).toEqual(host.descriptor)
  const disk = readFileSync(file, 'utf8')
  expect(disk).not.toContain(hostTokens.accessToken)
  expect(disk).not.toContain(hostTokens.refreshToken)
  expect(disk).not.toContain(EMAIL_A)
  expect(disk).not.toContain(EMAIL_B)

  const crossedDescriptor = device('client', { identityKey: host.descriptor.identityKey }).descriptor
  await expect(store.register({ ...host.descriptor, name: 'taken', identityKey: generateKeyPair().publicKey }, { ownerAccount: 'beta' }))
    .rejects.toMatchObject({ code: 'DEVICE_OWNERSHIP_REQUIRED', status: 403 })
  await expect(store.register(crossedDescriptor, { ownerAccount: 'beta' }))
    .rejects.toMatchObject({ code: 'PEER_IDENTITY_MISMATCH', status: 409 })
})

it('enforces same-account revoked and scope checks on reads and reauthorization', async () => {
  const store = openMulti()
  const host = device('host')
  const betaHost = device('host')
  const original = await store.register(host.descriptor, { ownerAccount: 'alpha' })
  const betaTokens = await store.register(betaHost.descriptor, { ownerAccount: 'beta' })

  const reissued = await store.reauthorize(host.descriptor, () => {}, 'alpha')
  expectApiError(() => store.authenticate(original.accessToken), 'AUTH_INVALID', 401)
  expect(store.authenticate(reissued.accessToken).descriptor.deviceId).toBe(host.deviceId)

  await expect(store.reauthorize(host.descriptor, () => {})).rejects.toMatchObject({ code: 'DEVICE_OWNERSHIP_REQUIRED', status: 403 })
  await expect(store.reauthorize(host.descriptor, () => {}, 'beta'))
    .rejects.toMatchObject({ code: 'DEVICE_NOT_FOUND', status: 404 })

  const before = readFileSync(file, 'utf8')
  await expect(store.reauthorize(host.descriptor, () => { throw new ApiError('AUTH_INVALID', 401) }, 'alpha'))
    .rejects.toMatchObject({ code: 'AUTH_INVALID', status: 401 })
  expect(readFileSync(file, 'utf8')).toBe(before)
  expect(store.authenticate(reissued.accessToken).descriptor.deviceId).toBe(host.deviceId)

  await expect(store.register({ ...host.descriptor, role: 'client', identityKey: generateKeyPair().publicKey }, { ownerAccount: 'beta' }))
    .rejects.toMatchObject({ code: 'DEVICE_OWNERSHIP_REQUIRED', status: 403 })

  await store.revoke(host.deviceId)
  expectApiError(() => store.getForAccount(host.deviceId, 'alpha'), 'DEVICE_REVOKED', 403)
  expectApiError(() => store.getForAccount(host.deviceId, 'beta'), 'DEVICE_NOT_FOUND', 404)
  await expect(store.reauthorize(host.descriptor, () => {}, 'alpha'))
    .rejects.toMatchObject({ code: 'DEVICE_REVOKED', status: 403 })
  expect(store.authenticate(betaTokens.accessToken).descriptor.deviceId).toBe(betaHost.deviceId)
})

it('serializes multi-account writes, reruns authorization after queued work, and rolls back failed saves', async () => {
  const store = openMulti()
  const first = device('client')
  const second = device('client')
  const third = device('client')
  let markStarted!: () => void
  const started = new Promise<void>(resolve => { markStarted = resolve })
  const registering = store.register(first.descriptor, { ownerAccount: 'alpha', authorize: markStarted })
  await started
  let loggedIn = true
  const queued = store.reauthorize(first.descriptor, () => {
    if (!loggedIn) throw new ApiError('AUTH_INVALID', 401)
  }, 'alpha')
  loggedIn = false
  const original = await registering
  await expect(queued).rejects.toMatchObject({ code: 'AUTH_INVALID', status: 401 })
  expect(store.authenticate(original.accessToken).descriptor.deviceId).toBe(first.deviceId)

  const [a, b] = await Promise.all([
    store.register(second.descriptor, { ownerAccount: 'alpha' }),
    store.register(third.descriptor, { ownerAccount: 'beta' }),
  ])
  expect(store.authenticate(a.accessToken).descriptor.deviceId).toBe(second.deviceId)
  expect(store.authenticate(b.accessToken).descriptor.deviceId).toBe(third.deviceId)

  const beforeFailure = readFileSync(file, 'utf8')
  const failing = device('client')
  mkdirSync(file + '.tmp')
  try {
    await expect(store.register(failing.descriptor, { ownerAccount: 'alpha' })).rejects.toThrow()
    expect(readFileSync(file, 'utf8')).toBe(beforeFailure)
    expect(store.listForAccount('alpha').map(item => item.descriptor.deviceId)).not.toContain(failing.deviceId)
  } finally {
    rmSync(file + '.tmp', { recursive: true, force: true })
  }
})

it('derives and revokes memberships only within one account', async () => {
  const store = openMulti()
  const hostA = device('host')
  const clientA = device('client')
  const hostB = device('host')
  const clientB = device('client')
  await store.register(hostA.descriptor, { ownerAccount: 'alpha' })
  await store.register(clientA.descriptor, { ownerAccount: 'alpha' })
  await store.register(hostB.descriptor, { ownerAccount: 'beta' })
  await store.register(clientB.descriptor, { ownerAccount: 'beta' })

  const derived = store.membershipFor(clientA.deviceId, hostA.deviceId)!
  expect(derived).toEqual({
    membershipId: `account:${hash(JSON.stringify(['alpha', hostA.deviceId, clientA.deviceId]))}`,
    authorizedAt: 0,
  })
  expect(store.membershipFor(clientA.deviceId, hostB.deviceId)).toBeUndefined()
  expect(store.membershipFor(clientB.deviceId, hostA.deviceId)).toBeUndefined()
  expect(store.listVisibleHosts(clientA.deviceId).map(item => item.device.descriptor.deviceId)).toEqual([hostA.deviceId])
  expect(store.listVisibleHosts(clientB.deviceId).map(item => item.device.descriptor.deviceId)).toEqual([hostB.deviceId])

  await store.revokeMembership(clientA.deviceId, hostA.deviceId)
  expect(store.membershipFor(clientA.deviceId, hostA.deviceId)).toBeUndefined()
  expect(store.listVisibleHosts(clientA.deviceId)).toEqual([])
  await expect(store.revokeMembership(clientA.deviceId, hostB.deviceId))
    .rejects.toMatchObject({ code: 'MEMBERSHIP_REQUIRED', status: 403 })

  await store.register(clientA.descriptor, { ownerAccount: 'alpha' })
  expect(store.membershipFor(clientA.deviceId, hostA.deviceId)).toBeUndefined()
  const revokedEdge = saved().memberships[`${hostA.deviceId}:${clientA.deviceId}`]
  expect(revokedEdge).toMatchObject({
    membershipId: derived.membershipId,
    hostDeviceId: hostA.deviceId,
    clientDeviceId: clientA.deviceId,
    ownerAccount: 'alpha',
    revoked: true,
  })
})

it('ignores stored membership edges that span two accounts', async () => {
  const store = openMulti()
  const hostA = device('host')
  const clientB = device('client')
  await store.register(hostA.descriptor, { ownerAccount: 'alpha' })
  await store.register(clientB.descriptor, { ownerAccount: 'beta' })
  await store.flush()
  rewriteFile(state => {
    state.memberships = {
      [`${hostA.deviceId}:${clientB.deviceId}`]: {
        membershipId: 'forged-edge',
        hostDeviceId: hostA.deviceId,
        clientDeviceId: clientB.deviceId,
        ownerAccount: 'alpha',
        authorizedAt: 123,
        revoked: false,
      },
    }
  })
  const reopened = openMulti()
  expect(reopened.membershipFor(clientB.deviceId, hostA.deviceId)).toBeUndefined()
  expect(reopened.listVisibleHosts(clientB.deviceId)).toEqual([])
  await expect(reopened.revokeMembership(clientB.deviceId, hostA.deviceId))
    .rejects.toMatchObject({ code: 'MEMBERSHIP_REQUIRED', status: 403 })
})

it('migrates legacy v2 state preserving identities, refresh recovery, memberships and namespace', async () => {
  const legacyAccount = 'Legacy.Owner@Example.com'
  const legacyPassword = 'local-test-password'
  const legacy = openLegacy(legacyAccount, legacyPassword)
  const hostPlain = device('host')
  const clientPlain = device('client')
  const plainTokens = await legacy.register(hostPlain.descriptor)
  const rotated = await legacy.refresh(hostPlain.deviceId, plainTokens.refreshToken)
  await legacy.register(clientPlain.descriptor)
  const derivedBefore = legacy.membershipFor(clientPlain.deviceId, hostPlain.deviceId)!
  expect(derivedBefore.authorizedAt).toBe(0)

  const revokedStandard = device('client')
  await legacy.register(revokedStandard.descriptor)
  await legacy.revoke(revokedStandard.deviceId)

  const hostPair = device('host')
  await legacy.register(hostPair.descriptor)
  const mobilePair = device('client')
  const legacyService = new PairingService(legacy)
  services.push(legacyService)
  const activePair = await pairAndConfirm(legacyService, hostPair, mobilePair)
  const activeEdge = legacy.membershipFor(mobilePair.deviceId, hostPair.deviceId)!
  expect(activeEdge.membershipId).toBeTruthy()

  const hostRevoked = device('host')
  await legacy.register(hostRevoked.descriptor)
  const mobileRevoked = device('client')
  await pairAndConfirm(legacyService, hostRevoked, mobileRevoked)
  const revokedEdge = legacy.membershipFor(mobileRevoked.deviceId, hostRevoked.deviceId)!
  await legacy.revokeMembership(hostRevoked.deviceId, mobileRevoked.deviceId)
  expect(legacy.membershipFor(mobileRevoked.deviceId, hostRevoked.deviceId)).toBeUndefined()

  await legacyService.close()
  await legacy.flush()
  const historicalOnly = device('client')
  const historicalExternal = device('host')
  rewriteFile(state => {
    state.devices[historicalOnly.deviceId] = {
      descriptor: historicalOnly.descriptor,
      revoked: false,
      lastSeenAt: 0,
      ownerAccount: 'dsh-device:historical',
      accountKind: 'device_only',
      pairingRestricted: true,
    }
    state.devices[historicalExternal.deviceId] = {
      descriptor: historicalExternal.descriptor,
      revoked: false,
      lastSeenAt: 0,
      ownerAccount: 'elsewhere@example.com',
      accountKind: 'standard',
    }
    state.tokens[hash('historical-device-only-token')] = {
      kind: 'access', deviceId: historicalOnly.deviceId, expires: Date.now() + 3_600_000, used: false,
    }
    state.tokens[hash('historical-external-token')] = {
      kind: 'access', deviceId: historicalExternal.deviceId, expires: Date.now() + 3_600_000, used: false,
    }
  })

  const migratedAccounts = new Map<string, AccountEntry>([
    ['legacy-owner', { email: '  legacy.owner@EXAMPLE.com ', passwordVersion: 'legacy-pv1' }],
    ['beta', { email: EMAIL_B, passwordVersion: 'beta-pv1' }],
  ])
  const migrated = openMulti(migratedAccounts, { legacyAccountId: 'legacy-owner' })
  const state = saved()
  expect(state.version).toBe(3)
  expect(state.membershipOwnerOverrides).toEqual({ 'legacy-owner': legacyAccount })
  expect(state.pairings).toBeUndefined()
  for (const forbidden of ['account', 'salt', 'verifier']) {
    expect(Object.hasOwn(state, forbidden)).toBe(false)
  }

  expect(state.devices[hostPlain.deviceId]).toMatchObject({ ownerAccount: 'legacy-owner', accountKind: 'standard' })
  expect(state.devices[hostPlain.deviceId].descriptor).toEqual(hostPlain.descriptor)
  expect(state.devices[revokedStandard.deviceId]).toMatchObject({
    ownerAccount: 'legacy-owner', accountKind: 'standard', revoked: true,
  })
  expect(state.devices[revokedStandard.deviceId].descriptor).toEqual(revokedStandard.descriptor)
  expect(state.devices[mobilePair.deviceId]).toMatchObject({ ownerAccount: 'legacy-owner', accountKind: 'standard' })
  expect(state.devices[mobilePair.deviceId].descriptor).toEqual(mobilePair.descriptor)

  expect(migrated.authenticate(rotated.accessToken).descriptor.deviceId).toBe(hostPlain.deviceId)
  expect(await migrated.refresh(hostPlain.deviceId, plainTokens.refreshToken)).toEqual(rotated)
  expect(migrated.membershipOwner('legacy-owner')).toBe(legacyAccount)
  expect(migrated.membershipFor(clientPlain.deviceId, hostPlain.deviceId)).toEqual(derivedBefore)
  expect(migrated.membershipFor(mobilePair.deviceId, hostPair.deviceId)).toEqual(activeEdge)
  const revokedKey = `${hostRevoked.deviceId}:${mobileRevoked.deviceId}`
  expect(state.memberships[revokedKey]).toMatchObject({
    membershipId: revokedEdge.membershipId,
    ownerAccount: 'legacy-owner',
    revoked: true,
  })
  expect(migrated.membershipFor(mobileRevoked.deviceId, hostRevoked.deviceId)).toBeUndefined()
  expect(migrated.getRaw(revokedStandard.deviceId)?.revoked).toBe(true)
  expectApiError(() => migrated.getForAccount(revokedStandard.deviceId, 'legacy-owner'), 'DEVICE_REVOKED', 403)

  expect(state.devices[historicalOnly.deviceId]).toMatchObject({
    ownerAccount: 'dsh-device:historical', accountKind: 'device_only',
  })
  expect(state.devices[historicalOnly.deviceId].descriptor).toEqual(historicalOnly.descriptor)
  expect(state.devices[historicalExternal.deviceId]).toMatchObject({
    ownerAccount: 'elsewhere@example.com', accountKind: 'device_only',
  })
  expect(state.devices[historicalExternal.deviceId].descriptor).toEqual(historicalExternal.descriptor)
  expect(state.tokens[hash('historical-device-only-token')]).toBeUndefined()
  expect(state.tokens[hash('historical-external-token')]).toBeUndefined()
  expect(migrated.list().map(item => item.descriptor.deviceId)).not.toContain(historicalOnly.deviceId)
  expect(migrated.list().map(item => item.descriptor.deviceId)).not.toContain(historicalExternal.deviceId)
  expectApiError(() => migrated.get(historicalOnly.deviceId), 'DEVICE_SCOPE_REQUIRED', 403)
  expect(migrated.accountKindOf(migrated.getRaw(historicalOnly.deviceId)!)).toBe('device_only')
  await expect(migrated.register(historicalOnly.descriptor, { ownerAccount: 'legacy-owner' }))
    .rejects.toMatchObject({ code: 'DEVICE_OWNERSHIP_REQUIRED', status: 403 })

  const migratedService = new PairingService(migrated)
  services.push(migratedService)
  expect(migrated.loadPairings()).toEqual([])
  expect(() => activePair.pair.statusWith(migratedService, 'host')).toThrow('PAIRING_NOT_FOUND')
  await expect(migratedService.createSession({ v: 1, device: historicalExternal.descriptor }))
    .rejects.toMatchObject({ code: 'PAIRING_ACCOUNT_CONFLICT', status: 409 })
  const tombstonePair = await beginPairing(migratedService, hostPair, historicalOnly)
  await expect(tombstonePair.claim()).rejects.toMatchObject({ code: 'PAIRING_ACCOUNT_CONFLICT', status: 409 })

  const newHost = device('host')
  await migrated.register(newHost.descriptor, { ownerAccount: 'legacy-owner' })
  const newPair = await pairAndConfirm(migratedService, newHost, device('client'))
  expect(newPair.status.state).toBe('completed')
  expect(newPair.hostCredentials.account).toBe('  legacy.owner@EXAMPLE.com ')
  await migratedService.close()
  await migrated.flush()

  const restarted = openMulti(migratedAccounts)
  const restartedService = new PairingService(restarted)
  services.push(restartedService)
  expect(restarted.membershipOwner('legacy-owner')).toBe(legacyAccount)
  expect(restarted.membershipFor(clientPlain.deviceId, hostPlain.deviceId)).toEqual(derivedBefore)
  const loadedPairingIds = restarted.loadPairings().map(session => session.sessionId)
  expect(loadedPairingIds).toContain(newPair.pair.created.sessionId)
  expect(loadedPairingIds).not.toContain(activePair.pair.created.sessionId)
  expect(newPair.pair.statusWith(restartedService, 'host')).toMatchObject({ state: 'completed' })
  expect(saved().devices[mobilePair.deviceId]).toMatchObject({ ownerAccount: 'legacy-owner', accountKind: 'standard' })
})

it('migrates legacy v1 state with normalized email matching and fails unmapped migration without writes', async () => {
  const legacyAccount = 'Old.Owner@Example.com'
  const legacy = openLegacy(legacyAccount, 'local-test-password')
  const host = device('host')
  const tokens = await legacy.register(host.descriptor)
  await legacy.flush()
  rewriteFile(state => { state.version = 1 })
  const original = readFileSync(file)
  const accounts = new Map<string, AccountEntry>([
    ['legacy', { email: '  old.owner@example.COM ', passwordVersion: 'legacy-v1' }],
  ])

  expect(() => new Store(file, multiOptions(accounts), undefined, true))
    .toThrow(/Legacy account mapping is required/)
  expect(readFileSync(file).equals(original)).toBe(true)
  expect(() => new Store(file, multiOptions(accounts, { legacyAccountId: 'missing' }), undefined, true))
    .toThrow(/does not reference a configured account/)
  expect(readFileSync(file).equals(original)).toBe(true)
  const wrongAccounts = new Map<string, AccountEntry>([
    ['legacy', { email: 'someone@example.com', passwordVersion: 'legacy-v1' }],
  ])
  expect(() => new Store(file, multiOptions(wrongAccounts, { legacyAccountId: 'legacy' }), undefined, true))
    .toThrow(/does not match the existing state account/)
  expect(readFileSync(file).equals(original)).toBe(true)

  const migrated = openMulti(accounts, { legacyAccountId: 'legacy' })
  expect(saved().version).toBe(3)
  expect(saved().membershipOwnerOverrides).toEqual({ legacy: legacyAccount })
  expect(migrated.authenticate(tokens.accessToken).descriptor.deviceId).toBe(host.deviceId)
  expect(migrated.getForAccount(host.deviceId, 'legacy').descriptor).toEqual(host.descriptor)
})

it('refuses to open version 3 state in single-account mode without changing the file', async () => {
  const store = openMulti()
  await store.register(device('host').descriptor, { ownerAccount: 'alpha' })
  await store.flush()
  const original = readFileSync(file)
  expect(() => new Store(file, 'owner@example.com', 'local-test-password'))
    .toThrow(/multi-account state file/)
  expect(readFileSync(file).equals(original)).toBe(true)
})

it('isolates one account credential update while preserving other accounts and device records', async () => {
  const seeded = await seedTwoAccounts()
  await seeded.service.close()
  await seeded.store.flush()
  const unchanged = openMulti()
  expect(unchanged.authenticate(seeded.rotatedA.accessToken).descriptor.deviceId).toBe(seeded.clientA.deviceId)
  expect(await unchanged.refresh(seeded.clientA.deviceId, seeded.clientATokens.refreshToken)).toEqual(seeded.rotatedA)
  expect(unchanged.authenticate(seeded.rotatedB.accessToken).descriptor.deviceId).toBe(seeded.clientB.deviceId)
  expect(await unchanged.refresh(seeded.clientB.deviceId, seeded.clientBTokens.refreshToken)).toEqual(seeded.rotatedB)
  const unchangedService = new PairingService(unchanged)
  services.push(unchangedService)
  expect(seeded.pairA.pair.statusWith(unchangedService, 'host')).toMatchObject({ state: 'completed' })
  expect(seeded.pairB.pair.statusWith(unchangedService, 'host')).toMatchObject({ state: 'completed' })
  await unchangedService.close()
  await unchanged.flush()

  const changed = baseAccounts()
  changed.set('alpha', { email: EMAIL_A, passwordVersion: 'alpha-v2' })
  const invalidated = openMulti(changed)
  const mobileAId = seeded.pairA.pair.mobile.descriptor.deviceId
  const alphaEdgeKey = `${seeded.hostA.deviceId}:${mobileAId}`
  const after = saved()
  expect(after.accounts).toEqual({
    alpha: { passwordVersion: 'alpha-v2' },
    beta: { passwordVersion: 'beta-v1' },
  })
  for (const token of [
    seeded.clientATokens.accessToken, seeded.clientATokens.refreshToken,
    seeded.rotatedA.accessToken, seeded.rotatedA.refreshToken,
    seeded.pairA.hostCredentials.tokens.accessToken,
  ]) expect(after.tokens[hash(token)]).toBeUndefined()
  expect(after.tokens[hash(seeded.rotatedB.accessToken)]).toBeDefined()
  expect(Object.keys(after.pairings)).toEqual([seeded.pairB.pair.created.sessionId])
  expect(after.devices[seeded.clientA.deviceId]).toMatchObject({
    ownerAccount: 'alpha', accountKind: 'standard', revoked: false,
  })
  expect(after.devices[seeded.clientA.deviceId].descriptor).toEqual(seeded.clientA.descriptor)
  expect(after.devices[seeded.revokedA.deviceId]).toMatchObject({
    ownerAccount: 'alpha', accountKind: 'standard', revoked: true,
  })
  expect(after.memberships[alphaEdgeKey]).toMatchObject({
    membershipId: seeded.pairAMembership.membershipId,
    ownerAccount: 'alpha',
    revoked: false,
  })

  expect(() => invalidated.authenticate(seeded.rotatedA.accessToken)).toThrow('AUTH_INVALID')
  await expect(invalidated.refresh(seeded.clientA.deviceId, seeded.rotatedA.refreshToken)).rejects.toThrow('AUTH_INVALID')
  await expect(invalidated.refresh(seeded.clientA.deviceId, seeded.clientATokens.refreshToken)).rejects.toThrow('AUTH_INVALID')
  expect(invalidated.getForAccount(seeded.clientA.deviceId, 'alpha').descriptor).toEqual(seeded.clientA.descriptor)
  expect(invalidated.listForAccount('alpha').map(item => item.descriptor.deviceId)).not.toContain(seeded.revokedA.deviceId)
  expect(invalidated.membershipFor(mobileAId, seeded.hostA.deviceId)?.membershipId).toBe(seeded.pairAMembership.membershipId)
  expect(invalidated.authenticate(seeded.rotatedB.accessToken).descriptor.deviceId).toBe(seeded.clientB.deviceId)
  expect(await invalidated.refresh(seeded.clientB.deviceId, seeded.clientBTokens.refreshToken)).toEqual(seeded.rotatedB)

  const recoveredService = new PairingService(invalidated)
  services.push(recoveredService)
  expect(() => seeded.pairA.pair.statusWith(recoveredService, 'host')).toThrow('PAIRING_NOT_FOUND')
  expect(seeded.pairB.pair.statusWith(recoveredService, 'host')).toMatchObject({ state: 'completed' })

  const fresh = await invalidated.register(seeded.clientA.descriptor, { ownerAccount: 'alpha' })
  expect(invalidated.authenticate(fresh.accessToken).descriptor.deviceId).toBe(seeded.clientA.deviceId)
  expect(() => invalidated.authenticate(seeded.rotatedA.accessToken)).toThrow('AUTH_INVALID')
  expect(invalidated.authenticate(seeded.rotatedB.accessToken).descriptor.deviceId).toBe(seeded.clientB.deviceId)
})

it('deletes account credentials, blocks reusing IDs with standard devices, and allows unused IDs', async () => {
  const seeded = await seedTwoAccounts()
  await seeded.service.close()
  await seeded.store.flush()
  const betaOnly = new Map([['beta', { email: EMAIL_B, passwordVersion: 'beta-v1' }]])
  const deleted = openMulti(betaOnly)
  expect(saved().accounts).toEqual({ beta: { passwordVersion: 'beta-v1' } })
  expect(saved().devices[seeded.clientA.deviceId]).toMatchObject({
    ownerAccount: 'alpha', accountKind: 'standard', revoked: false,
  })
  expect(Object.keys(saved().pairings)).toEqual([seeded.pairB.pair.created.sessionId])
  expect(() => deleted.authenticate(seeded.rotatedA.accessToken)).toThrow('AUTH_INVALID')
  expectApiError(() => deleted.get(seeded.clientA.deviceId), 'DEVICE_SCOPE_REQUIRED', 403)
  expect(deleted.authenticate(seeded.rotatedB.accessToken).descriptor.deviceId).toBe(seeded.clientB.deviceId)
  await deleted.flush()

  const afterDelete = readFileSync(file)
  const reAddAlpha = new Map(betaOnly)
  reAddAlpha.set('alpha', { email: 'new-owner@example.com', passwordVersion: 'alpha-new' })
  let error: unknown
  try {
    new Store(file, multiOptions(reAddAlpha), undefined, true)
  } catch (caught) {
    error = caught
  }
  expect(error).toBeInstanceOf(Error)
  expect((error as Error).message).not.toContain('alpha')
  expect((error as Error).message).not.toContain('new-owner')
  expect(readFileSync(file).equals(afterDelete)).toBe(true)

  const withGamma = new Map(betaOnly)
  withGamma.set('gamma', { email: 'gamma@example.com', passwordVersion: 'gamma-v1' })
  const reused = openMulti(withGamma)
  expect(saved().accounts).toEqual({
    beta: { passwordVersion: 'beta-v1' },
    gamma: { passwordVersion: 'gamma-v1' },
  })
  expect(Object.keys(saved().pairings)).toEqual([seeded.pairB.pair.created.sessionId])
  expect(reused.listForAccount('gamma')).toEqual([])
  const gammaDevice = device('host')
  await reused.register(gammaDevice.descriptor, { ownerAccount: 'gamma' })
  expect(reused.listForAccount('gamma').map(item => item.descriptor.deviceId)).toEqual([gammaDevice.deviceId])
})

it('allows reusing an ID whose records are only historical device-only tombstones', async () => {
  const alphaOnly = new Map([['alpha', { email: EMAIL_A, passwordVersion: 'alpha-v1' }]])
  const initial = openMulti(alphaOnly)
  const tombstone = device('client')
  const tokens = await initial.register(tombstone.descriptor, { ownerAccount: 'alpha' })
  await initial.flush()
  rewriteFile(state => {
    state.devices[tombstone.deviceId].ownerAccount = 'reused'
    state.devices[tombstone.deviceId].accountKind = 'device_only'
  })
  const accounts = new Map<string, AccountEntry>([
    ['alpha', { email: EMAIL_A, passwordVersion: 'alpha-v1' }],
    ['reused', { email: 'reused@example.com', passwordVersion: 'reused-v1' }],
  ])
  const reused = openMulti(accounts)
  expect(reused.getRaw(tombstone.deviceId)).toMatchObject({
    ownerAccount: 'reused', accountKind: 'device_only',
  })
  expect(reused.listForAccount('reused')).toEqual([])
  expect(saved().tokens[hash(tokens.accessToken)]).toBeUndefined()
  expectApiError(() => reused.getForAccount(tombstone.deviceId, 'reused'), 'DEVICE_SCOPE_REQUIRED', 403)
  await expect(reused.register(tombstone.descriptor, { ownerAccount: 'reused' }))
    .rejects.toMatchObject({ code: 'DEVICE_SCOPE_REQUIRED', status: 403 })
  const fresh = device('host')
  await reused.register(fresh.descriptor, { ownerAccount: 'reused' })
  expect(reused.listForAccount('reused').map(item => item.descriptor.deviceId)).toEqual([fresh.deviceId])
})

it('fails closed without writes when the pairing key cannot open version 3 recovery records', async () => {
  const seeded = await seedTwoAccounts()
  await seeded.service.close()
  await seeded.store.flush()
  const original = readFileSync(file)
  const changed = baseAccounts()
  changed.set('alpha', { email: EMAIL_A, passwordVersion: 'alpha-v2' })
  expect(() => new Store(file, multiOptions(changed, { pairingKey: Buffer.alloc(32, 0x11) }), undefined, true))
    .toThrow()
  expect(readFileSync(file).equals(original)).toBe(true)
  expect(() => new Store(file, multiOptions(baseAccounts(), { pairingKey: Buffer.alloc(32, 0x11) }), undefined, true))
    .toThrow()
  expect(readFileSync(file).equals(original)).toBe(true)
})

it('keeps credentials through email updates and when another account is added', async () => {
  const seeded = await seedTwoAccounts()
  await seeded.service.close()
  await seeded.store.flush()
  const updated = baseAccounts()
  updated.set('alpha', { email: 'alice-new@example.com', passwordVersion: 'alpha-v1' })
  updated.set('gamma', { email: 'gamma@example.com', passwordVersion: 'gamma-v1' })
  const restarted = openMulti(updated)
  expect(restarted.authenticate(seeded.rotatedA.accessToken).descriptor.deviceId).toBe(seeded.clientA.deviceId)
  expect(restarted.authenticate(seeded.rotatedB.accessToken).descriptor.deviceId).toBe(seeded.clientB.deviceId)
  expect(await restarted.refresh(seeded.clientA.deviceId, seeded.clientATokens.refreshToken)).toEqual(seeded.rotatedA)
  expect(Object.keys(saved().pairings).sort())
    .toEqual([seeded.pairA.pair.created.sessionId, seeded.pairB.pair.created.sessionId].sort())

  const service = new PairingService(restarted)
  services.push(service)
  const alphaHost = seeded.pairA.pair.statusWith(service, 'host')
  const alphaMobile = seeded.pairA.pair.statusWith(service, 'mobile')
  expect(alphaHost).toMatchObject({ state: 'completed' })
  expect(alphaHost.credentials?.account).toBe('alice-new@example.com')
  expect(alphaMobile.credentials?.account).toBe('alice-new@example.com')
  expect(seeded.pairB.pair.statusWith(service, 'mobile').credentials?.account).toBe(EMAIL_B)

  const newHost = device('host')
  await restarted.register(newHost.descriptor, { ownerAccount: 'alpha' })
  const newPair = await beginPairing(service, newHost, device('client'))
  const confirmed = await newPair.confirm((await newPair.claim()).verificationCode)
  expect(confirmed).toMatchObject({ state: 'completed' })
  expect(confirmed.credentials?.account).toBe('alice-new@example.com')
  expect(newPair.status().credentials?.account).toBe('alice-new@example.com')
})

it('inherits pairing owner from either registered endpoint and rejects unregistered or cross-account pairs', async () => {
  const store = openMulti()
  const service = new PairingService(store)
  services.push(service)

  const bothNewHost = device('host')
  const bothNewMobile = device('client')
  const bothNew = await beginPairing(service, bothNewHost, bothNewMobile)
  await expect(bothNew.claim()).rejects.toMatchObject({ code: 'PAIRING_REQUIRED', status: 403 })

  const hostA = device('host')
  await store.register(hostA.descriptor, { ownerAccount: 'alpha' })
  const mobileA = device('client')
  const viaHost = await pairAndConfirm(service, hostA, mobileA)
  expect(viaHost.hostCredentials.account).toBe(EMAIL_A)
  expect(viaHost.mobileCredentials.account).toBe(EMAIL_A)
  expect(store.getRaw(mobileA.deviceId)).toMatchObject({ ownerAccount: 'alpha', accountKind: 'standard' })
  expect(store.membershipFor(mobileA.deviceId, hostA.deviceId)).toBeDefined()

  const mobileB = device('client')
  await store.register(mobileB.descriptor, { ownerAccount: 'beta' })
  const hostNew = device('host')
  const viaMobile = await pairAndConfirm(service, hostNew, mobileB)
  expect(viaMobile.hostCredentials.account).toBe(EMAIL_B)
  expect(store.getRaw(hostNew.deviceId)).toMatchObject({ ownerAccount: 'beta', accountKind: 'standard' })
  expect(store.membershipFor(mobileB.deviceId, hostNew.deviceId)).toBeDefined()

  const crossHost = device('host')
  const crossMobile = device('client')
  await store.register(crossHost.descriptor, { ownerAccount: 'alpha' })
  await store.register(crossMobile.descriptor, { ownerAccount: 'beta' })
  const cross = await beginPairing(service, crossHost, crossMobile)
  await expect(cross.claim()).rejects.toMatchObject({ code: 'PAIRING_ACCOUNT_CONFLICT', status: 409 })
  expect(store.membershipFor(crossMobile.deviceId, crossHost.deviceId)).toBeUndefined()

  const raceHost = device('host')
  await store.register(raceHost.descriptor, { ownerAccount: 'alpha' })
  const raceMobile = device('client')
  const race = await beginPairing(service, raceHost, raceMobile)
  const claim = await race.claim()
  await store.register(raceMobile.descriptor, { ownerAccount: 'beta' })
  const failed = await race.confirm(claim.verificationCode)
  expect(failed).toMatchObject({
    state: 'failed', failureReason: 'PAIRING_ACCOUNT_CONFLICT', credentials: null,
  })
  expect(store.membershipFor(raceMobile.deviceId, raceHost.deviceId)).toBeUndefined()
  expect(store.getRaw(raceMobile.deviceId)).toMatchObject({ ownerAccount: 'beta', accountKind: 'standard' })
})

it('validates pairing recovery against actual ownership and tokens and never revives revoked links', async () => {
  const store = openMulti()
  const service = new PairingService(store)
  services.push(service)
  const host = device('host')
  await store.register(host.descriptor, { ownerAccount: 'alpha' })
  const mobile = device('client')
  const pair = await pairAndConfirm(service, host, mobile)
  const { hostCredentials, mobileCredentials } = pair
  const membershipId = store.membershipFor(mobile.deviceId, host.deviceId)!.membershipId

  const spoofed = { ...hostCredentials, account: 'someone-else@example.com' }
  expect(store.canRecoverPairing(spoofed)).toBe(true)
  expect(spoofed.account).toBe(EMAIL_A)
  expect(store.canRecoverPairing({ ...hostCredentials, tokens: { ...hostCredentials.tokens, refreshToken: secret() } })).toBe(false)
  expect(store.canRecoverPairing({
    ...hostCredentials,
    device: { ...hostCredentials.device, identityKey: generateKeyPair().publicKey },
  })).toBe(false)

  const betaDevice = device('client')
  await store.register(betaDevice.descriptor, { ownerAccount: 'beta' })
  const betaTokens = await store.register(betaDevice.descriptor, { ownerAccount: 'beta' })
  const actualOwner: PairingSideCredentials = {
    ...mobileCredentials,
    account: EMAIL_A,
    device: {
      ...mobileCredentials.device,
      ...betaDevice.descriptor,
      role: 'client',
      clientVersion: betaDevice.descriptor.clientVersion ?? null,
      harnessVersion: null,
    },
    tokens: betaTokens,
  }
  expect(store.canRecoverPairing(actualOwner)).toBe(true)
  expect(actualOwner.account).toBe(EMAIL_B)

  await expect(store.reauthorize(mobile.descriptor, () => {}, 'alpha'))
    .rejects.toMatchObject({ code: 'DEVICE_SCOPE_REQUIRED', status: 403 })
  await store.revokeMembership(host.deviceId, mobile.deviceId)
  expect(store.membershipFor(mobile.deviceId, host.deviceId)).toBeUndefined()
  expect(() => pair.pair.status()).toThrow('PAIRING_CLOSED')
  await store.register(host.descriptor, { ownerAccount: 'alpha' })
  expect(store.membershipFor(mobile.deviceId, host.deviceId)).toBeUndefined()
  expect(() => pair.pair.status()).toThrow('PAIRING_CLOSED')

  const replacement = await pairAndConfirm(service, host, mobile)
  const replacementMembership = store.membershipFor(mobile.deviceId, host.deviceId)!
  expect(replacementMembership.membershipId).not.toBe(membershipId)
  expect(replacement.status).toMatchObject({ state: 'completed' })

  const freshHost = device('host')
  await store.register(freshHost.descriptor, { ownerAccount: 'alpha' })
  const freshPair = await pairAndConfirm(service, freshHost, device('client'))
  await store.revoke(freshHost.deviceId)
  expect(store.canRecoverPairing(freshPair.hostCredentials)).toBe(false)
  expect(() => freshPair.pair.status()).toThrow('PAIRING_CLOSED')
})
