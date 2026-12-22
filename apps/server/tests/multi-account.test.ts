import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { WebSocket } from 'ws'
import { createControlFrame } from '@ds-harness-remote/protocol'
import { generateKeyPair, type KeyPair } from '../../../packages/crypto/src/index.js'
import { createRemoteServer, type Config } from '../src/server.js'
import { computePairingProof } from '../src/pairing.js'
import { ACCOUNT_PASSWORD_MAX_LENGTH, hashAccountPassword, type AccountsConfig } from '../src/accounts.js'

const ALPHA = { id: 'alpha', email: 'Alice@Example.com', password: 'alpha-local-password' } as const
const BETA = { id: 'beta', email: 'Bob@Example.com', password: 'beta-local-password' } as const
const PAIRING_STORAGE_KEY = Buffer.alloc(32, 0x5a).toString('base64url')
const CAPABILITIES = ['transport.relay', 'transport.relay.attach', 'transport.lan', 'transport.p2p']

let dir: string
let app: ReturnType<typeof createRemoteServer> | undefined
let base = ''
let accountsConfig: AccountsConfig
const sockets: WebSocket[] = []

beforeAll(async () => {
  accountsConfig = {
    accounts: [
      { id: ALPHA.id, email: ALPHA.email, passwordHash: await hashAccountPassword(ALPHA.password) },
      { id: BETA.id, email: BETA.email, passwordHash: await hashAccountPassword(BETA.password) },
    ],
    pairingStorageKey: PAIRING_STORAGE_KEY,
  }
})

async function start(overrides: Partial<Config> = {}): Promise<void> {
  if (app) {
    await app.close()
    app = undefined
  }
  app = createRemoteServer({
    accounts: accountsConfig,
    dataFile: join(dir, 'state.json'),
    publicUrl: 'http://localhost:8080',
    logLevel: 'silent',
    devicePairing: { enabled: true, createRateLimit: 100, resolveRateLimit: 100, requestRateLimit: 500 },
    ...overrides,
  })
  app.server.listen(0, '127.0.0.1')
  await once(app.server, 'listening')
  base = `http://127.0.0.1:${(app.server.address() as { port: number }).port}`
}

beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), 'dsh-server-multi-account-'))
  await start()
})

afterEach(async () => {
  for (const ws of sockets.splice(0)) ws.terminate()
  if (app) {
    await app.close()
    app = undefined
  }
  rmSync(dir, { recursive: true, force: true })
})

type JsonResponse = { status: number; data: Record<string, any>; headers: Headers }

async function api(
  path: string,
  method = 'GET',
  body?: unknown,
  token?: string,
  headers: Record<string, string> = {},
): Promise<JsonResponse> {
  const rawBody = typeof body === 'string' ? body : body === undefined ? undefined : JSON.stringify(body)
  const response = await fetch(`${base}/api/v1${path}`, {
    method,
    headers: {
      ...(rawBody === undefined ? {} : { 'Content-Type': 'application/json' }),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...headers,
    },
    ...(rawBody === undefined ? {} : { body: rawBody }),
  })
  return { status: response.status, data: await response.json() as Record<string, any>, headers: response.headers }
}

async function login(email: string, password: string) {
  const response = await api('/auth/login', 'POST', { email, password })
  expect(response.status).toBe(200)
  const setCookie = response.headers.get('set-cookie') ?? ''
  return {
    token: response.data.token as string,
    cookie: setCookie.split(';')[0]!,
    setCookie,
    data: response.data,
  }
}

interface RegisteredDevice {
  deviceId: string
  identityKey: string
  name: string
  role: 'host' | 'client'
  platform: string
  clientVersion: string
  keys: KeyPair
  accessToken: string
  refreshToken: string
  accessTokenExpiresAt: number
  refreshTokenExpiresAt: number
}

async function registerDevice(
  token: string,
  role: 'host' | 'client',
  overrides: Record<string, unknown> = {},
  keys: KeyPair = generateKeyPair(),
): Promise<RegisteredDevice> {
  const descriptor = {
    deviceId: randomUUID(),
    identityKey: keys.publicKey,
    name: `multi-${role}`,
    role,
    platform: 'linux',
    clientVersion: '0.6.12',
    ...overrides,
  }
  const response = await api('/devices/register', 'POST', { v: 1, device: descriptor }, token)
  expect(response.status).toBe(200)
  return {
    deviceId: String(descriptor.deviceId),
    identityKey: String(descriptor.identityKey),
    name: String(descriptor.name),
    role,
    platform: String(descriptor.platform),
    clientVersion: String(descriptor.clientVersion),
    keys,
    accessToken: response.data.accessToken as string,
    refreshToken: response.data.refreshToken as string,
    accessTokenExpiresAt: response.data.accessTokenExpiresAt as number,
    refreshTokenExpiresAt: response.data.refreshTokenExpiresAt as number,
  }
}

function descriptorOf(device: Pick<RegisteredDevice, 'deviceId' | 'identityKey' | 'name' | 'role' | 'platform' | 'clientVersion'>) {
  return {
    deviceId: device.deviceId,
    identityKey: device.identityKey,
    name: device.name,
    role: device.role,
    platform: device.platform,
    clientVersion: device.clientVersion,
  }
}

interface WireFrame {
  type: string
  payload: Record<string, any>
}

class Wire {
  readonly messages: WireFrame[] = []
  private readonly waiters: Array<() => void> = []

  constructor(readonly ws: WebSocket) {
    ws.on('message', raw => {
      this.messages.push(JSON.parse(raw.toString()) as WireFrame)
      for (const notify of this.waiters.splice(0)) notify()
    })
  }

  send(type: Parameters<typeof createControlFrame>[0], payload: unknown): void {
    this.ws.send(JSON.stringify(createControlFrame(type, payload)))
  }

  async next(type: string, timeoutMs = 3000): Promise<Record<string, any>> {
    const until = Date.now() + timeoutMs
    while (Date.now() < until) {
      const index = this.messages.findIndex(message => message.type === type)
      if (index >= 0) return this.messages.splice(index, 1)[0]!.payload
      await new Promise<void>(resolve => {
        const timer = setTimeout(resolve, 25)
        this.waiters.push(() => { clearTimeout(timer); resolve() })
      })
    }
    throw new Error(`Missing frame ${type}`)
  }
}

async function openSocket(
  device: Pick<RegisteredDevice, 'deviceId' | 'role' | 'accessToken' | 'clientVersion'>,
): Promise<Wire> {
  const ws = new WebSocket(`${base.replace('http:', 'ws:')}/ws/v1/connect`)
  sockets.push(ws)
  const wire = new Wire(ws)
  await once(ws, 'open')
  wire.send('hello', {
    role: device.role,
    deviceId: device.deviceId,
    accessToken: device.accessToken,
    protocols: [1],
    capabilities: CAPABILITIES,
    clientVersion: device.clientVersion,
  })
  await wire.next('hello.ack')
  return wire
}

type PairIdentity = {
  deviceId: string
  keys: KeyPair
  name?: string
  platform?: string
  clientVersion?: string
}

function identityOf(device: RegisteredDevice): PairIdentity {
  return {
    deviceId: device.deviceId,
    keys: device.keys,
    name: device.name,
    platform: device.platform,
    clientVersion: device.clientVersion,
  }
}

function pairingHostDevice(identity: PairIdentity) {
  return {
    deviceId: identity.deviceId,
    name: identity.name ?? 'pair-host',
    role: 'host' as const,
    platform: identity.platform ?? 'linux',
    identityKey: identity.keys.publicKey,
    ...(identity.clientVersion === undefined ? {} : { clientVersion: identity.clientVersion }),
  }
}

function pairingMobileDevice(identity: PairIdentity) {
  return {
    deviceId: identity.deviceId,
    name: identity.name ?? 'pair-mobile',
    role: 'client' as const,
    platform: identity.platform ?? 'android',
    identityKey: identity.keys.publicKey,
  }
}

async function beginPairing(hostIdentity: PairIdentity) {
  const created = await api('/device-pairing/sessions', 'POST', { v: 1, device: pairingHostDevice(hostIdentity) })
  expect(created.status).toBe(200)
  const session = created.data
  const submissionId = randomUUID()
  const request = (side: 'host' | 'mobile', identity: PairIdentity, action: string, body: object) => {
    const path = `/api/v1/device-pairing/sessions/${session.sessionId}/${action}`
    const raw = JSON.stringify(body)
    const proof = computePairingProof(identity.keys.privateKey, session.serverPublicKey, session.sessionId, path, raw, side)
    return api(path.slice('/api/v1'.length), 'POST', raw, undefined, { 'X-DSH-Pairing-Proof': proof })
  }
  return {
    session,
    claim: (mobileIdentity: PairIdentity) => request('mobile', mobileIdentity, 'claim', {
      scanSecret: session.scanSecret,
      device: pairingMobileDevice(mobileIdentity),
    }),
    confirm: (verificationCode: string, submission = submissionId) => request('host', hostIdentity, 'host/confirm', {
      submissionId: submission,
      verificationCode,
    }),
    hostStatus: () => request('host', hostIdentity, 'host/status', {}),
    mobileStatus: (mobileIdentity: PairIdentity) => request('mobile', mobileIdentity, 'mobile/status', {}),
  }
}

async function completePairing(hostIdentity: PairIdentity, mobileIdentity: PairIdentity) {
  const flow = await beginPairing(hostIdentity)
  const claimed = await flow.claim(mobileIdentity)
  expect(claimed.status).toBe(200)
  expect(claimed.data.state).toBe('claimed')
  const confirmed = await flow.confirm(claimed.data.verificationCode as string)
  expect(confirmed.status).toBe(200)
  expect(confirmed.data.state).toBe('completed')
  const mobile = await flow.mobileStatus(mobileIdentity)
  expect(mobile.status).toBe(200)
  expect(mobile.data.state).toBe('completed')
  return { flow, claimed, confirmed, mobile }
}

describe('multi-account server isolation', () => {
  it('attributes Bearer and cookie sessions to the matching account and isolates logout', async () => {
    const alphaLogin = await api('/auth/login', 'POST', { email: '  alice@example.COM  ', password: ALPHA.password })
    expect(alphaLogin.status).toBe(200)
    expect(alphaLogin.data).toMatchObject({
      account: ALPHA.email,
      profile: { displayName: ALPHA.email },
      isAdmin: false,
      token: expect.any(String),
      expiresAt: expect.any(Number),
    })
    expect(alphaLogin.data.expiresAt).toBeGreaterThan(Date.now())
    const alphaSetCookie = alphaLogin.headers.get('set-cookie') ?? ''
    expect(alphaSetCookie).toContain('dsh_session=')
    expect(alphaSetCookie).toContain('HttpOnly')
    expect(alphaSetCookie).toContain('SameSite=Strict')
    expect(alphaSetCookie).toContain('Path=/')
    const alphaCookie = alphaSetCookie.split(';')[0]!
    const alphaToken = alphaLogin.data.token as string

    const betaLogin = await api('/auth/login', 'POST', { email: 'BOB@EXAMPLE.COM', password: BETA.password })
    expect(betaLogin.status).toBe(200)
    expect(betaLogin.data).toMatchObject({
      account: BETA.email,
      profile: { displayName: BETA.email },
      isAdmin: false,
      token: expect.any(String),
      expiresAt: expect.any(Number),
    })
    const betaCookie = (betaLogin.headers.get('set-cookie') ?? '').split(';')[0]!
    const betaToken = betaLogin.data.token as string

    const expectedAlphaProfile = { account: ALPHA.email, profile: { displayName: ALPHA.email }, isAdmin: false }
    expect((await api('/auth/me', 'GET', undefined, alphaToken)).data).toEqual(expectedAlphaProfile)
    expect((await api('/auth/me', 'GET', undefined, undefined, { Cookie: alphaCookie })).data).toEqual(expectedAlphaProfile)
    expect((await api('/auth/me', 'GET', undefined, betaToken)).data).toMatchObject({ account: BETA.email })
    expect((await api('/auth/me', 'GET', undefined, undefined, { Cookie: betaCookie })).data).toMatchObject({ account: BETA.email })
    // A presented Bearer token takes precedence over a cookie from the other account.
    expect((await api('/auth/me', 'GET', undefined, betaToken, { Cookie: alphaCookie })).data).toMatchObject({ account: BETA.email })
    expect((await api('/auth/me', 'GET', undefined, alphaToken, { Cookie: betaCookie })).data).toMatchObject({ account: ALPHA.email })

    expect((await api('/account/devices', 'GET', undefined, alphaToken)).status).toBe(200)
    expect((await api('/account/devices', 'GET', undefined, undefined, { Cookie: alphaCookie })).status).toBe(200)
    expect((await api('/account/devices', 'GET', undefined, betaToken)).status).toBe(200)

    for (const [email, password] of [
      [ALPHA.email, BETA.password],
      [BETA.email, ALPHA.password],
      [ALPHA.email, 'not-the-right-password'],
      ['missing@example.com', ALPHA.password],
    ] as const) {
      const denied = await api('/auth/login', 'POST', { email, password })
      expect(denied.status).toBe(401)
      expect(denied.data.error).toMatchObject({ code: 'AUTH_INVALID', message: 'AUTH_INVALID' })
      expect(denied.headers.get('set-cookie')).toBeNull()
    }

    const alphaHost = await registerDevice(alphaToken, 'host')
    expect((await api('/auth/me', 'GET', undefined, alphaHost.accessToken)).data.error.code).toBe('ACCOUNT_AUTH_REQUIRED')
    expect((await api('/account/devices', 'GET', undefined, alphaHost.accessToken)).data.error.code).toBe('ACCOUNT_AUTH_REQUIRED')

    expect((await api('/auth/logout', 'POST', {}, undefined, { Cookie: alphaCookie })).status).toBe(200)
    expect((await api('/auth/me', 'GET', undefined, alphaToken)).status).toBe(401)
    expect((await api('/account/devices', 'GET', undefined, undefined, { Cookie: alphaCookie })).status).toBe(401)
    expect((await api('/auth/me', 'GET', undefined, betaToken)).status).toBe(200)
    expect((await api('/account/devices', 'GET', undefined, undefined, { Cookie: betaCookie })).status).toBe(200)
  })

  it('accepts a maximum-length supplementary-plane Unicode password in multi-account mode and keeps the single-account baseline', async () => {
    const maxPassword = '🔑'.repeat(ACCOUNT_PASSWORD_MAX_LENGTH)
    await start({
      accounts: {
        accounts: [{
          id: 'unicode-owner',
          email: 'unicode@example.com',
          passwordHash: await hashAccountPassword(maxPassword),
        }],
        pairingStorageKey: PAIRING_STORAGE_KEY,
      },
    })
    const accepted = await api('/auth/login', 'POST', { email: 'unicode@example.com', password: maxPassword })
    expect(accepted.status).toBe(200)
    expect(accepted.data.account).toBe('unicode@example.com')
    expect((await api('/auth/me', 'GET', undefined, accepted.data.token)).status).toBe(200)
    const wrongSameWidth = await api('/auth/login', 'POST', {
      email: 'unicode@example.com',
      password: '🔐'.repeat(ACCOUNT_PASSWORD_MAX_LENGTH),
    })
    expect(wrongSameWidth.status).toBe(401)
    expect(wrongSameWidth.data.error.code).toBe('AUTH_INVALID')
    const overCodePointLimit = await api('/auth/login', 'POST', {
      email: 'unicode@example.com',
      password: 'x'.repeat(ACCOUNT_PASSWORD_MAX_LENGTH + 1),
    })
    expect(overCodePointLimit.status).toBe(401)
    expect(overCodePointLimit.data.error.code).toBe('AUTH_INVALID')
    const overSupplementaryLimit = await api('/auth/login', 'POST', {
      email: 'unicode@example.com',
      password: '🔑'.repeat(ACCOUNT_PASSWORD_MAX_LENGTH + 1),
    })
    expect(overSupplementaryLimit.status).toBe(401)
    expect(overSupplementaryLimit.data.error.code).toBe('AUTH_INVALID')

    // Single-account baseline: the legacy login input path stays case-sensitive
    // and rejects over-limit passwords at request validation, unlike multi-account.
    const legacyPassword = '本地测试密码'.repeat(3)
    await start({
      accounts: undefined,
      account: 'legacy-owner@example.com',
      password: legacyPassword,
      dataFile: join(dir, 'legacy-baseline-state.json'),
    })
    const baseline = await api('/auth/login', 'POST', { email: 'legacy-owner@example.com', password: legacyPassword })
    expect(baseline.status).toBe(200)
    expect(baseline.data.account).toBe('legacy-owner@example.com')
    expect((await api('/auth/me', 'GET', undefined, baseline.data.token)).data.account).toBe('legacy-owner@example.com')
    const baselineWrong = await api('/auth/login', 'POST', {
      email: 'legacy-owner@example.com',
      password: `${legacyPassword}-wrong`,
    })
    expect(baselineWrong.status).toBe(401)
    expect(baselineWrong.data.error.code).toBe('AUTH_INVALID')
    const baselineEmailCase = await api('/auth/login', 'POST', {
      email: 'LEGACY-OWNER@EXAMPLE.COM',
      password: legacyPassword,
    })
    expect(baselineEmailCase.status).toBe(401)
    expect(baselineEmailCase.data.error.code).toBe('AUTH_INVALID')
    const baselineOverLimit = await api('/auth/login', 'POST', {
      email: 'legacy-owner@example.com',
      password: 'x'.repeat(ACCOUNT_PASSWORD_MAX_LENGTH + 1),
    })
    expect(baselineOverLimit.status).toBe(400)
    expect(baselineOverLimit.data.error.code).toBe('INVALID_MESSAGE')

    await start({
      accounts: undefined,
      account: 'legacy-owner@example.com',
      password: maxPassword,
      dataFile: join(dir, 'legacy-unicode-state.json'),
    })
    const legacyUnicode = await api('/auth/login', 'POST', { email: 'legacy-owner@example.com', password: maxPassword })
    expect(legacyUnicode.status).toBe(200)
    expect((await api('/auth/me', 'GET', undefined, legacyUnicode.data.token)).status).toBe(200)
    const legacyUnicodeWrong = await api('/auth/login', 'POST', {
      email: 'legacy-owner@example.com',
      password: '🔐'.repeat(ACCOUNT_PASSWORD_MAX_LENGTH),
    })
    expect(legacyUnicodeWrong.status).toBe(401)
    expect(legacyUnicodeWrong.data.error.code).toBe('AUTH_INVALID')
  })

  it('isolates account device lists, device detail, presence, rename and registration across accounts', async () => {
    const alphaLogin = await login(ALPHA.email, ALPHA.password)
    const betaLogin = await login(BETA.email, BETA.password)
    const hostAlpha = await registerDevice(alphaLogin.token, 'host', { name: 'alpha-host' })
    const hostAlpha2 = await registerDevice(alphaLogin.token, 'host', { name: 'alpha-host-2' })
    const clientAlpha = await registerDevice(alphaLogin.token, 'client', { name: 'alpha-client' })
    const hostBeta = await registerDevice(betaLogin.token, 'host', { name: 'beta-host' })
    const clientBeta = await registerDevice(betaLogin.token, 'client', { name: 'beta-client' })
    const alphaIds = [hostAlpha.deviceId, hostAlpha2.deviceId, clientAlpha.deviceId].sort()
    const betaIds = [hostBeta.deviceId, clientBeta.deviceId].sort()

    const alphaAccountDevices = await api('/account/devices', 'GET', undefined, alphaLogin.token)
    expect(alphaAccountDevices.status).toBe(200)
    expect(alphaAccountDevices.data.items.map((item: any) => item.deviceId).sort()).toEqual(alphaIds)
    expect((await api('/account/devices', 'GET', undefined, undefined, { Cookie: alphaLogin.cookie })).data.items.map((item: any) => item.deviceId).sort()).toEqual(alphaIds)
    const betaAccountDevices = await api('/account/devices', 'GET', undefined, betaLogin.token)
    expect(betaAccountDevices.status).toBe(200)
    expect(betaAccountDevices.data.items.map((item: any) => item.deviceId).sort()).toEqual(betaIds)
    expect(alphaAccountDevices.data.items[0].membershipId).not.toBe(betaAccountDevices.data.items[0].membershipId)

    const alphaVisible = await api('/devices', 'GET', undefined, clientAlpha.accessToken)
    expect(alphaVisible.status).toBe(200)
    expect(alphaVisible.data.items.map((item: any) => item.deviceId).sort()).toEqual([hostAlpha.deviceId, hostAlpha2.deviceId].sort())
    expect(alphaVisible.data.items.every((item: any) => item.identityKey === undefined)).toBe(true)
    const betaVisible = await api('/devices', 'GET', undefined, clientBeta.accessToken)
    expect(betaVisible.status).toBe(200)
    expect(betaVisible.data.items.map((item: any) => item.deviceId)).toEqual([hostBeta.deviceId])

    const ownDetail = await api(`/devices/${hostAlpha.deviceId}`, 'GET', undefined, clientAlpha.accessToken)
    expect(ownDetail.status).toBe(200)
    expect(ownDetail.data).toMatchObject({
      deviceId: hostAlpha.deviceId,
      name: 'alpha-host',
      role: 'host',
      identityKey: hostAlpha.identityKey,
      membershipId: expect.any(String),
    })
    const ownPresence = await api(`/devices/${hostAlpha.deviceId}/presence`, 'GET', undefined, clientAlpha.accessToken)
    expect(ownPresence.status).toBe(200)
    expect(ownPresence.data).toEqual({ deviceId: hostAlpha.deviceId, online: false, lastSeenAt: expect.any(Number) })

    const unknownId = randomUUID()
    const crossDetail = await api(`/devices/${hostBeta.deviceId}`, 'GET', undefined, clientAlpha.accessToken)
    const unknownDetail = await api(`/devices/${unknownId}`, 'GET', undefined, clientAlpha.accessToken)
    expect(crossDetail.status).toBe(404)
    expect(crossDetail.data.error.code).toBe('DEVICE_NOT_FOUND')
    expect(unknownDetail.status).toBe(404)
    expect(unknownDetail.data.error.code).toBe('DEVICE_NOT_FOUND')
    expect(crossDetail.data.error.message).toBe(unknownDetail.data.error.message)
    const crossPresence = await api(`/devices/${hostBeta.deviceId}/presence`, 'GET', undefined, clientAlpha.accessToken)
    const unknownPresence = await api(`/devices/${unknownId}/presence`, 'GET', undefined, clientAlpha.accessToken)
    expect(crossPresence.status).toBe(404)
    expect(crossPresence.data.error.code).toBe('DEVICE_NOT_FOUND')
    expect(unknownPresence.status).toBe(404)
    expect(unknownPresence.data.error.code).toBe('DEVICE_NOT_FOUND')
    expect(crossPresence.data.error.message).toBe(unknownPresence.data.error.message)

    const crossAccountRename = await api(`/account/devices/${hostBeta.deviceId}`, 'PATCH', { name: 'hijacked' }, alphaLogin.token)
    expect(crossAccountRename.status).toBe(404)
    expect(crossAccountRename.data.error.code).toBe('DEVICE_NOT_FOUND')
    const crossCookieRename = await api(`/account/devices/${hostBeta.deviceId}`, 'PATCH', { name: 'hijacked' }, undefined, { Cookie: alphaLogin.cookie })
    expect(crossCookieRename.status).toBe(404)
    expect(crossCookieRename.data.error.code).toBe('DEVICE_NOT_FOUND')
    const crossDeviceRename = await api(`/devices/${hostBeta.deviceId}/name`, 'POST', { name: 'hijacked' }, alphaLogin.token)
    expect(crossDeviceRename.status).toBe(404)
    expect(crossDeviceRename.data.error.code).toBe('DEVICE_NOT_FOUND')
    const unknownDeviceRename = await api(`/devices/${unknownId}/name`, 'POST', { name: 'hijacked' }, alphaLogin.token)
    expect(unknownDeviceRename.status).toBe(404)
    expect(unknownDeviceRename.data.error.code).toBe('DEVICE_NOT_FOUND')
    expect((await api('/account/devices', 'GET', undefined, betaLogin.token)).data.items.find((item: any) => item.deviceId === hostBeta.deviceId))
      .toMatchObject({ name: 'beta-host' })

    const renamed = await api(`/account/devices/${hostAlpha2.deviceId}`, 'PATCH', { name: '  alpha-host-renamed  ' }, alphaLogin.token)
    expect(renamed.status).toBe(200)
    expect(renamed.data).toEqual({ name: 'alpha-host-renamed' })
    expect((await api('/account/devices', 'GET', undefined, alphaLogin.token)).data.items.find((item: any) => item.deviceId === hostAlpha2.deviceId))
      .toMatchObject({ name: 'alpha-host-renamed' })
    const deviceRenamed = await api(`/devices/${hostAlpha2.deviceId}/name`, 'POST', { name: 'alpha-host-final' }, alphaLogin.token)
    expect(deviceRenamed.status).toBe(200)
    expect(deviceRenamed.data).toMatchObject({ deviceId: hostAlpha2.deviceId, name: 'alpha-host-final' })
    expect((await api('/account/devices', 'GET', undefined, betaLogin.token)).data.items.find((item: any) => item.deviceId === hostBeta.deviceId))
      .toMatchObject({ name: 'beta-host' })

    const hijack = await api('/devices/register', 'POST', { v: 1, device: descriptorOf(hostBeta) }, alphaLogin.token)
    expect(hijack.status).toBe(403)
    expect(hijack.data.error.code).toBe('DEVICE_OWNERSHIP_REQUIRED')
    const reusedKey = await api('/devices/register', 'POST', {
      v: 1,
      device: { ...descriptorOf(hostBeta), deviceId: randomUUID(), name: 'alpha-reuse-key' },
    }, alphaLogin.token)
    expect(reusedKey.status).toBe(409)
    expect(reusedKey.data.error.code).toBe('PEER_IDENTITY_MISMATCH')
    expect((await api('/me', 'GET', undefined, hostBeta.accessToken)).status).toBe(200)
    expect((await api('/account/devices', 'GET', undefined, betaLogin.token)).data.items.map((item: any) => item.deviceId).sort()).toEqual(betaIds)
  })

  it('isolates device memberships and rejects cross-account membership revocation', async () => {
    const alphaLogin = await login(ALPHA.email, ALPHA.password)
    const betaLogin = await login(BETA.email, BETA.password)
    const hostAlpha = await registerDevice(alphaLogin.token, 'host', { name: 'alpha-host' })
    const clientAlpha = await registerDevice(alphaLogin.token, 'client', { name: 'alpha-client' })
    const hostBeta = await registerDevice(betaLogin.token, 'host', { name: 'beta-host' })
    const clientBeta = await registerDevice(betaLogin.token, 'client', { name: 'beta-client' })

    const alphaMemberships = await api('/device-memberships', 'GET', undefined, clientAlpha.accessToken)
    expect(alphaMemberships.status).toBe(200)
    expect(alphaMemberships.data.items.map((item: any) => item.peer.deviceId)).toEqual([hostAlpha.deviceId])
    expect(alphaMemberships.data.items[0].peer).toMatchObject({
      deviceId: hostAlpha.deviceId,
      role: 'host',
      name: 'alpha-host',
      identityKey: hostAlpha.identityKey,
    })
    const betaMemberships = await api('/device-memberships', 'GET', undefined, clientBeta.accessToken)
    expect(betaMemberships.status).toBe(200)
    expect(betaMemberships.data.items.map((item: any) => item.peer.deviceId)).toEqual([hostBeta.deviceId])

    const crossMembership = await api(`/device-memberships/${hostBeta.deviceId}`, 'DELETE', undefined, clientAlpha.accessToken)
    expect(crossMembership.status).toBe(403)
    expect(crossMembership.data.error.code).toBe('MEMBERSHIP_REQUIRED')
    const crossHostMembership = await api(`/device-memberships/${clientBeta.deviceId}`, 'DELETE', undefined, hostAlpha.accessToken)
    expect(crossHostMembership.status).toBe(403)
    expect(crossHostMembership.data.error.code).toBe('MEMBERSHIP_REQUIRED')
    expect((await api('/device-memberships', 'GET', undefined, clientBeta.accessToken)).data.items.map((item: any) => item.peer.deviceId)).toEqual([hostBeta.deviceId])
    expect((await api('/devices', 'GET', undefined, clientBeta.accessToken)).data.items.map((item: any) => item.deviceId)).toEqual([hostBeta.deviceId])

    const ownRevoke = await api(`/device-memberships/${hostAlpha.deviceId}`, 'DELETE', undefined, clientAlpha.accessToken)
    expect(ownRevoke.status).toBe(200)
    expect(ownRevoke.data).toEqual({ status: 'revoked' })
    expect((await api('/device-memberships', 'GET', undefined, clientAlpha.accessToken)).data.items).toEqual([])
    expect((await api('/devices', 'GET', undefined, clientAlpha.accessToken)).data.items).toEqual([])
    const revokedDetail = await api(`/devices/${hostAlpha.deviceId}`, 'GET', undefined, clientAlpha.accessToken)
    expect(revokedDetail.status).toBe(403)
    expect(revokedDetail.data.error.code).toBe('MEMBERSHIP_REQUIRED')
    expect((await api('/device-memberships', 'GET', undefined, clientBeta.accessToken)).data.items.map((item: any) => item.peer.deviceId)).toEqual([hostBeta.deviceId])
    expect((await api('/devices', 'GET', undefined, clientBeta.accessToken)).data.items.map((item: any) => item.deviceId)).toEqual([hostBeta.deviceId])
  })

  it('routes revocation and reauthorization only to devices in the caller account', async () => {
    const alphaLogin = await login(ALPHA.email, ALPHA.password)
    const betaLogin = await login(BETA.email, BETA.password)
    const hostAlpha = await registerDevice(alphaLogin.token, 'host', { name: 'alpha-host' })
    const clientAlpha = await registerDevice(alphaLogin.token, 'client', { name: 'alpha-client' })
    const hostBeta = await registerDevice(betaLogin.token, 'host', { name: 'beta-host' })
    const clientBeta = await registerDevice(betaLogin.token, 'client', { name: 'beta-client' })
    const betaIds = [hostBeta.deviceId, clientBeta.deviceId].sort()

    const crossRevoke = await api(`/account/devices/${hostBeta.deviceId}`, 'DELETE', undefined, alphaLogin.token)
    expect(crossRevoke.status).toBe(404)
    expect(crossRevoke.data.error.code).toBe('DEVICE_NOT_FOUND')
    const crossCookieRevoke = await api(`/account/devices/${hostBeta.deviceId}`, 'DELETE', undefined, undefined, { Cookie: alphaLogin.cookie })
    expect(crossCookieRevoke.status).toBe(404)
    expect(crossCookieRevoke.data.error.code).toBe('DEVICE_NOT_FOUND')
    const crossReauthorize = await api('/devices/reauthorize', 'POST', { v: 1, device: descriptorOf(hostBeta) }, alphaLogin.token)
    expect(crossReauthorize.status).toBe(404)
    expect(crossReauthorize.data.error.code).toBe('DEVICE_NOT_FOUND')
    const missingReauthorize = await api('/devices/reauthorize', 'POST', {
      v: 1,
      device: { ...descriptorOf(hostBeta), deviceId: randomUUID(), identityKey: generateKeyPair().publicKey },
    }, alphaLogin.token)
    expect(missingReauthorize.status).toBe(404)
    expect(missingReauthorize.data.error.code).toBe('DEVICE_NOT_FOUND')
    expect((await api('/me', 'GET', undefined, hostBeta.accessToken)).status).toBe(200)

    const reauthorized = await api('/devices/reauthorize', 'POST', {
      v: 1,
      device: { ...descriptorOf(hostAlpha), name: 'stale-name' },
    }, alphaLogin.token)
    expect(reauthorized.status).toBe(200)
    expect(reauthorized.data).toMatchObject({
      accessToken: expect.any(String),
      refreshToken: expect.any(String),
      accessTokenExpiresAt: expect.any(Number),
      refreshTokenExpiresAt: expect.any(Number),
    })
    expect(reauthorized.data.accessToken).not.toBe(hostAlpha.accessToken)
    expect(reauthorized.data.refreshToken).not.toBe(hostAlpha.refreshToken)
    expect((await api('/me', 'GET', undefined, hostAlpha.accessToken)).status).toBe(401)
    const renewedMe = await api('/me', 'GET', undefined, reauthorized.data.accessToken)
    expect(renewedMe.status).toBe(200)
    expect(renewedMe.data).toMatchObject({ deviceId: hostAlpha.deviceId, name: 'alpha-host', role: 'host' })
    expect((await api('/me', 'GET', undefined, hostBeta.accessToken)).status).toBe(200)
    expect((await api('/me', 'GET', undefined, clientAlpha.accessToken)).status).toBe(200)
    expect((await api('/account/devices', 'GET', undefined, betaLogin.token)).data.items.map((item: any) => item.deviceId).sort()).toEqual(betaIds)

    const selfRevoke = await api(`/account/devices/${hostAlpha.deviceId}`, 'DELETE', undefined, alphaLogin.token)
    expect(selfRevoke.status).toBe(200)
    expect(selfRevoke.data).toEqual({ status: 'revoked' })
    expect((await api('/me', 'GET', undefined, reauthorized.data.accessToken)).status).toBe(401)
    const revokedRefresh = await api('/auth/refresh', 'POST', { deviceId: hostAlpha.deviceId, refreshToken: reauthorized.data.refreshToken })
    expect(revokedRefresh.status).toBe(403)
    expect(revokedRefresh.data.error.code).toBe('DEVICE_REVOKED')
    expect((await api('/account/devices', 'GET', undefined, alphaLogin.token)).data.items.map((item: any) => item.deviceId))
      .toEqual([clientAlpha.deviceId])
    expect((await api('/me', 'GET', undefined, hostBeta.accessToken)).status).toBe(200)
    expect((await api('/me', 'GET', undefined, clientBeta.accessToken)).status).toBe(200)
    expect((await api('/account/devices', 'GET', undefined, betaLogin.token)).data.items.map((item: any) => item.deviceId).sort()).toEqual(betaIds)
    expect((await api(`/devices/${hostBeta.deviceId}`, 'GET', undefined, clientBeta.accessToken)).status).toBe(200)
  })

  it('enrolls owned-role devices within the caller account and rejects cross-account identity reuse', async () => {
    const alphaLogin = await login(ALPHA.email, ALPHA.password)
    const betaLogin = await login(BETA.email, BETA.password)
    const clientAlpha = await registerDevice(alphaLogin.token, 'client', { name: 'alpha-client' })
    const hostBeta = await registerDevice(betaLogin.token, 'host', { name: 'beta-host' })
    const clientBeta = await registerDevice(betaLogin.token, 'client', { name: 'beta-client' })

    const ownedDescriptor = {
      deviceId: randomUUID(),
      identityKey: generateKeyPair().publicKey,
      name: 'alpha-owned-host',
      role: 'host',
      platform: 'linux',
      clientVersion: '0.6.12',
    }
    const owned = await api('/devices/register-owned-role', 'POST', { v: 1, device: ownedDescriptor }, clientAlpha.accessToken)
    expect(owned.status).toBe(200)
    expect(owned.data).toMatchObject({
      accessToken: expect.any(String),
      refreshToken: expect.any(String),
      accessTokenExpiresAt: expect.any(Number),
      refreshTokenExpiresAt: expect.any(Number),
    })
    const ownedMe = await api('/me', 'GET', undefined, owned.data.accessToken)
    expect(ownedMe.status).toBe(200)
    expect(ownedMe.data).toMatchObject({
      deviceId: ownedDescriptor.deviceId,
      name: 'alpha-owned-host',
      role: 'host',
      identityKey: ownedDescriptor.identityKey,
    })
    expect((await api('/account/devices', 'GET', undefined, alphaLogin.token)).data.items.map((item: any) => item.deviceId).sort())
      .toEqual([clientAlpha.deviceId, ownedDescriptor.deviceId].sort())
    expect((await api('/account/devices', 'GET', undefined, betaLogin.token)).data.items.map((item: any) => item.deviceId).sort())
      .toEqual([hostBeta.deviceId, clientBeta.deviceId].sort())

    const crossDetail = await api(`/devices/${ownedDescriptor.deviceId}`, 'GET', undefined, clientBeta.accessToken)
    expect(crossDetail.status).toBe(404)
    expect(crossDetail.data.error.code).toBe('DEVICE_NOT_FOUND')
    const hijack = await api('/devices/register-owned-role', 'POST', { v: 1, device: ownedDescriptor }, clientBeta.accessToken)
    expect(hijack.status).toBe(403)
    expect(hijack.data.error.code).toBe('DEVICE_OWNERSHIP_REQUIRED')
    const reusedKey = await api('/devices/register-owned-role', 'POST', {
      v: 1,
      device: { ...ownedDescriptor, deviceId: randomUUID(), name: 'beta-reused-key' },
    }, clientBeta.accessToken)
    expect(reusedKey.status).toBe(409)
    expect(reusedKey.data.error.code).toBe('INVALID_MESSAGE')
    expect((await api('/me', 'GET', undefined, owned.data.accessToken)).status).toBe(200)

    const betaOwnedDescriptor = {
      deviceId: randomUUID(),
      identityKey: generateKeyPair().publicKey,
      name: 'beta-owned-host',
      role: 'host',
      platform: 'linux',
      clientVersion: '0.6.12',
    }
    const betaOwned = await api('/devices/register-owned-role', 'POST', { v: 1, device: betaOwnedDescriptor }, clientBeta.accessToken)
    expect(betaOwned.status).toBe(200)
    expect((await api('/me', 'GET', undefined, betaOwned.data.accessToken)).data)
      .toMatchObject({ deviceId: betaOwnedDescriptor.deviceId, name: 'beta-owned-host', role: 'host' })
    expect((await api('/account/devices', 'GET', undefined, betaLogin.token)).data.items.map((item: any) => item.deviceId).sort())
      .toEqual([hostBeta.deviceId, clientBeta.deviceId, betaOwnedDescriptor.deviceId].sort())
    expect((await api('/account/devices', 'GET', undefined, alphaLogin.token)).data.items.map((item: any) => item.deviceId).sort())
      .toEqual([clientAlpha.deviceId, ownedDescriptor.deviceId].sort())
  })

  it('routes in-account connections and answers other-account and unknown hosts with the same HOST_OFFLINE', async () => {
    const alphaLogin = await login(ALPHA.email, ALPHA.password)
    const betaLogin = await login(BETA.email, BETA.password)
    const hostAlpha = await registerDevice(alphaLogin.token, 'host', { name: 'alpha-host' })
    const clientAlpha = await registerDevice(alphaLogin.token, 'client', { name: 'alpha-client' })
    const hostBeta = await registerDevice(betaLogin.token, 'host', { name: 'beta-host' })
    const clientBeta = await registerDevice(betaLogin.token, 'client', { name: 'beta-client' })

    const hostAlphaWire = await openSocket(hostAlpha)
    const hostBetaWire = await openSocket(hostBeta)
    const clientAlphaWire = await openSocket(clientAlpha)
    const clientBetaWire = await openSocket(clientBeta)

    async function connect(clientWire: Wire, hostWire: Wire, clientDevice: RegisteredDevice, hostDevice: RegisteredDevice) {
      clientWire.send('connect.request', { hostDeviceId: hostDevice.deviceId, preferredTransports: ['relay'] })
      const incoming = await hostWire.next('connect.incoming')
      expect(incoming).toMatchObject({
        clientDeviceId: clientDevice.deviceId,
        clientIdentityKey: clientDevice.identityKey,
        authorization: 'account',
        preferredTransports: ['relay'],
      })
      hostWire.send('connect.accepted', { connectionId: incoming.connectionId })
      const accepted = await clientWire.next('connect.accepted')
      expect(accepted).toMatchObject({ connectionId: incoming.connectionId, parallelConnections: true })
      return incoming.connectionId as string
    }

    const alphaConnection = await connect(clientAlphaWire, hostAlphaWire, clientAlpha, hostAlpha)
    const betaConnection = await connect(clientBetaWire, hostBetaWire, clientBeta, hostBeta)

    const unknownHostId = randomUUID()
    clientAlphaWire.send('connect.request', { hostDeviceId: hostBeta.deviceId, preferredTransports: ['relay'] })
    const crossAlphaError = await clientAlphaWire.next('error')
    clientAlphaWire.send('connect.request', { hostDeviceId: unknownHostId, preferredTransports: ['relay'] })
    const unknownAlphaError = await clientAlphaWire.next('error')
    expect(crossAlphaError).toEqual({ code: 'HOST_OFFLINE', message: 'Host is offline.', retryable: true })
    expect(crossAlphaError).toEqual(unknownAlphaError)

    clientBetaWire.send('connect.request', { hostDeviceId: hostAlpha.deviceId, preferredTransports: ['relay'] })
    const crossBetaError = await clientBetaWire.next('error')
    clientBetaWire.send('connect.request', { hostDeviceId: unknownHostId, preferredTransports: ['relay'] })
    const unknownBetaError = await clientBetaWire.next('error')
    expect(crossBetaError).toEqual({ code: 'HOST_OFFLINE', message: 'Host is offline.', retryable: true })
    expect(crossBetaError).toEqual(unknownBetaError)

    // Synchronize every socket to prove no connect.incoming reached the other
    // account's host and no error frame disturbed the original peers.
    for (const [wire, nonce] of [
      [hostAlphaWire, 'alpha-host-sync'],
      [hostBetaWire, 'beta-host-sync'],
      [clientAlphaWire, 'alpha-client-sync'],
      [clientBetaWire, 'beta-client-sync'],
    ] as const) {
      wire.send('ping', { nonce })
      expect(await wire.next('pong')).toEqual({ nonce })
    }
    expect(hostAlphaWire.messages.filter(message => message.type === 'connect.incoming')).toEqual([])
    expect(hostBetaWire.messages.filter(message => message.type === 'connect.incoming')).toEqual([])
    expect(hostAlphaWire.messages.filter(message => message.type === 'error')).toEqual([])
    expect(hostBetaWire.messages.filter(message => message.type === 'error')).toEqual([])
    expect(clientAlphaWire.messages.filter(message => message.type === 'error')).toEqual([])
    expect(clientBetaWire.messages.filter(message => message.type === 'error')).toEqual([])

    clientAlphaWire.send('transport.selected', { connectionId: alphaConnection, targetDeviceId: hostAlpha.deviceId, transport: 'relay' })
    expect(await hostAlphaWire.next('transport.selected')).toMatchObject({ connectionId: alphaConnection, transport: 'relay' })
    clientBetaWire.send('transport.selected', { connectionId: betaConnection, targetDeviceId: hostBeta.deviceId, transport: 'relay' })
    expect(await hostBetaWire.next('transport.selected')).toMatchObject({ connectionId: betaConnection, transport: 'relay' })
  })

  it('rejects cross-account pairing with PAIRING_ACCOUNT_CONFLICT and grants a registered endpoint only the confirmed relation', async () => {
    const alphaLogin = await login(ALPHA.email, ALPHA.password)
    const betaLogin = await login(BETA.email, BETA.password)
    const hostAlpha = await registerDevice(alphaLogin.token, 'host', { name: 'alpha-host' })
    const hostAlpha2 = await registerDevice(alphaLogin.token, 'host', { name: 'alpha-second-host' })
    const hostBeta = await registerDevice(betaLogin.token, 'host', { name: 'beta-host' })
    const clientBeta = await registerDevice(betaLogin.token, 'client', { name: 'beta-client' })

    const crossPair = await beginPairing(identityOf(hostAlpha))
    const crossClaim = await crossPair.claim(identityOf(clientBeta))
    expect(crossClaim.status).toBe(409)
    expect(crossClaim.data.error.code).toBe('PAIRING_ACCOUNT_CONFLICT')
    const crossStatus = await crossPair.hostStatus()
    expect(crossStatus.status).toBe(200)
    expect(crossStatus.data).toMatchObject({ state: 'created', mobile: null, credentials: null })
    expect((await api('/devices', 'GET', undefined, clientBeta.accessToken)).data.items.map((item: any) => item.deviceId))
      .not.toContain(hostAlpha.deviceId)
    expect((await api('/device-memberships', 'GET', undefined, clientBeta.accessToken)).data.items.map((item: any) => item.peer.deviceId))
      .not.toContain(hostAlpha.deviceId)

    const newPhoneIdentity: PairIdentity = {
      deviceId: randomUUID(),
      keys: generateKeyPair(),
      name: 'alpha-new-phone',
    }
    const alphaPair = await completePairing(identityOf(hostAlpha), newPhoneIdentity)
    expect(alphaPair.confirmed.data.credentials).toMatchObject({
      account: ALPHA.email,
      accountKind: 'standard',
      inboundOnly: false,
      pairingRestricted: false,
      device: { deviceId: hostAlpha.deviceId, role: 'host', identityKey: hostAlpha.identityKey },
    })
    expect(alphaPair.mobile.data.credentials).toMatchObject({
      account: ALPHA.email,
      accountKind: 'standard',
      inboundOnly: false,
      pairingRestricted: true,
      device: { deviceId: newPhoneIdentity.deviceId, role: 'client', identityKey: newPhoneIdentity.keys.publicKey },
    })
    const newPhoneToken = alphaPair.mobile.data.credentials.tokens.accessToken as string
    const newPhoneVisible = await api('/devices', 'GET', undefined, newPhoneToken)
    expect(newPhoneVisible.status).toBe(200)
    expect(newPhoneVisible.data.items.map((item: any) => item.deviceId)).toEqual([hostAlpha.deviceId])
    const newPhoneMemberships = await api('/device-memberships', 'GET', undefined, newPhoneToken)
    expect(newPhoneMemberships.status).toBe(200)
    expect(newPhoneMemberships.data.items.map((item: any) => item.peer.deviceId)).toEqual([hostAlpha.deviceId])
    const scopedOtherHost = await api(`/devices/${hostAlpha2.deviceId}`, 'GET', undefined, newPhoneToken)
    expect(scopedOtherHost.status).toBe(403)
    expect(scopedOtherHost.data.error.code).toBe('MEMBERSHIP_REQUIRED')
    const scopedCrossAccount = await api(`/devices/${hostBeta.deviceId}`, 'GET', undefined, newPhoneToken)
    expect(scopedCrossAccount.status).toBe(404)
    expect(scopedCrossAccount.data.error.code).toBe('DEVICE_NOT_FOUND')
    expect((await api('/account/devices', 'GET', undefined, newPhoneToken)).status).toBe(401)
    const scopedOwnedRole = await api('/devices/register-owned-role', 'POST', {
      v: 1,
      device: { deviceId: randomUUID(), identityKey: generateKeyPair().publicKey, name: 'scope-escalation', role: 'host', platform: 'linux', clientVersion: '0.6.12' },
    }, newPhoneToken)
    expect(scopedOwnedRole.status).toBe(403)
    expect(scopedOwnedRole.data.error.code).toBe('DEVICE_SCOPE_REQUIRED')
    expect((await api('/me', 'GET', undefined, hostAlpha.accessToken)).status).toBe(200)

    const newHostKeys = generateKeyPair()
    const newHostIdentity: PairIdentity = {
      deviceId: randomUUID(),
      keys: newHostKeys,
      name: 'beta-new-host',
      platform: 'linux',
      clientVersion: '0.6.12',
    }
    const betaPair = await completePairing(newHostIdentity, identityOf(clientBeta))
    expect(betaPair.confirmed.data.credentials).toMatchObject({
      account: BETA.email,
      accountKind: 'standard',
      inboundOnly: true,
      pairingRestricted: true,
      device: { deviceId: newHostIdentity.deviceId, role: 'host', identityKey: newHostKeys.publicKey },
    })
    expect(betaPair.mobile.data.credentials).toMatchObject({
      account: BETA.email,
      accountKind: 'standard',
      inboundOnly: false,
      pairingRestricted: false,
      device: { deviceId: clientBeta.deviceId, role: 'client', identityKey: clientBeta.identityKey },
    })
    const newHostToken = betaPair.confirmed.data.credentials.tokens.accessToken as string
    expect((await api('/me', 'GET', undefined, newHostToken)).data).toMatchObject({
      deviceId: newHostIdentity.deviceId,
      name: 'beta-new-host',
      role: 'host',
    })
    expect((await api('/account/devices', 'GET', undefined, betaLogin.token)).data.items.map((item: any) => item.deviceId).sort())
      .toEqual([hostBeta.deviceId, clientBeta.deviceId, newHostIdentity.deviceId].sort())
    expect((await api('/account/devices', 'GET', undefined, alphaLogin.token)).data.items.map((item: any) => item.deviceId).sort())
      .toEqual([hostAlpha.deviceId, hostAlpha2.deviceId, newPhoneIdentity.deviceId].sort())
    const newHostOwnedRole = await api('/devices/register-owned-role', 'POST', {
      v: 1,
      device: { deviceId: randomUUID(), identityKey: generateKeyPair().publicKey, name: 'new-host-escalation', role: 'client', platform: 'linux', clientVersion: '0.6.12' },
    }, newHostToken)
    expect(newHostOwnedRole.status).toBe(403)
    expect(newHostOwnedRole.data.error.code).toBe('DEVICE_SCOPE_REQUIRED')
    const betaVisible = (await api('/devices', 'GET', undefined, clientBeta.accessToken)).data.items.map((item: any) => item.deviceId).sort()
    expect(betaVisible).toEqual([hostBeta.deviceId, newHostIdentity.deviceId].sort())
    expect(betaVisible).not.toContain(hostAlpha.deviceId)
  })
})
