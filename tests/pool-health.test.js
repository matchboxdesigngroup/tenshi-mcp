import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest'
import { NodeSSH } from 'node-ssh'
import {
  startFakeSftpServer,
  startTcpForwarder,
  loadFakeRegistry,
  nonSftpRequests,
  NO_NON_SFTP_REQUESTS
} from './helpers/fake-sftp-server.js'
import { withSftpSession } from '../src/ssh/sftp.js'
import {
  closeAll,
  channelsInUse,
  MAX_CHANNELS_PER_SERVER,
  MAX_CONSECUTIVE_TIMEOUTS,
  KEEPALIVE_INTERVAL_MS,
  KEEPALIVE_COUNT_MAX
} from '../src/ssh/client.js'
import { ERROR_CODES } from '../src/errors.js'

// Health of pooled connections against the SFTP fake: a connection that
// keeps timing out, drops or fails its keepalive is replaced, the
// replacement is host-key verified like the first connection, and pending
// channel requests per connection stay bounded.

const ROOT = '/var/www/example.com/public'
const LOG_DIR = '/var/log/example'
const FILES = {
  [`${ROOT}/wp-content/notes.txt`]: { content: 'plain line\n' },
  [`${ROOT}/wp-content/slow.txt`]: { content: 'never served\n', hangRead: true }
}
const SHORT_MS = 250

let fake
let other
let forwarder
let restoreRegistry
/** NodeSSH instances and connect configs the pool created, in order. */
let connects
const originalConnect = NodeSSH.prototype.connect
/** Keepalive interval the tests pass to ssh2 instead of the production one, or null. */
let keepaliveOverride = null

beforeAll(async () => {
  fake = await startFakeSftpServer({ files: FILES })
  // A second server with its own host key, put behind the same registry
  // entry by retargeting the forwarder.
  other = await startFakeSftpServer({ files: FILES })
  forwarder = await startTcpForwarder(fake.port)
  restoreRegistry = await loadFakeRegistry(
    fake,
    { 'example.com': { wordpressRoot: ROOT, logDir: LOG_DIR } },
    'fake-server',
    [],
    { host: forwarder.host, port: forwarder.port }
  )
})

beforeEachConnectSpy()

function beforeEachConnectSpy() {
  // Record every connect the pool makes; optionally shorten the keepalive.
  connects = []
  vi.spyOn(NodeSSH.prototype, 'connect').mockImplementation(function (config) {
    connects.push({ ssh: this, config })
    const effective = keepaliveOverride === null ? config : { ...config, keepaliveInterval: keepaliveOverride }
    return originalConnect.call(this, effective)
  })
}

afterEach(async () => {
  fake.hangSftpSessions(0)
  keepaliveOverride = null
  forwarder.retarget(fake.port)
  const seen = nonSftpRequests(fake)
  fake.resetEvents()
  expect(seen).toEqual(NO_NON_SFTP_REQUESTS)
  closeAll()
  await fake.waitFor(() => fake.openConnections() === 0 && other.openConnections() === 0)
  connects.length = 0
})

afterAll(async () => {
  vi.restoreAllMocks()
  closeAll()
  restoreRegistry?.()
  await forwarder?.close()
  await fake?.close()
  await other?.close()
})

const realpath = (timeoutMs) => withSftpSession('fake-server', session => session.realpath(ROOT), timeoutMs ? { timeoutMs } : {})
const codeOf = promise => promise.then(() => 'ok', err => err.code)

describe('connection health settings', () => {
  it('has the designed thresholds', () => {
    expect(MAX_CONSECUTIVE_TIMEOUTS).toBe(3)
    expect(KEEPALIVE_INTERVAL_MS).toBe(15000)
    expect(KEEPALIVE_COUNT_MAX).toBe(3)
    expect(MAX_CONSECUTIVE_TIMEOUTS).toBeLessThan(MAX_CHANNELS_PER_SERVER)
  })

  it('connects with keepalive settings, the SHA-256 host hash and a host verifier', async () => {
    expect(await realpath()).toBe(ROOT)
    expect(connects).toHaveLength(1)
    const { config } = connects[0]
    expect(config.keepaliveInterval).toBe(KEEPALIVE_INTERVAL_MS)
    expect(config.keepaliveCountMax).toBe(KEEPALIVE_COUNT_MAX)
    expect(config.hostHash).toBe('sha256')
    expect(typeof config.hostVerifier).toBe('function')
  })
})

describe('hung SFTP subsystem', () => {
  it(`replaces the connection after ${MAX_CONSECUTIVE_TIMEOUTS} timed-out calls and the next call succeeds`, async () => {
    expect(await realpath()).toBe(ROOT)
    const connectionsBefore = fake.events.connections
    fake.hangSftpSessions(Number.MAX_SAFE_INTEGER)

    for (let i = 1; i < MAX_CONSECUTIVE_TIMEOUTS; i++) {
      expect(await codeOf(realpath(SHORT_MS))).toBe(ERROR_CODES.TIMEOUT)
      // Below the threshold the connection is kept.
      expect(fake.openConnections()).toBe(1)
      expect(channelsInUse('fake-server')).toBe(i)
    }
    expect(await codeOf(realpath(SHORT_MS))).toBe(ERROR_CODES.TIMEOUT)
    // At the threshold it is destroyed, and its stuck requests give their slots back.
    await fake.waitFor(() => fake.openConnections() === 0)
    expect(channelsInUse('fake-server')).toBe(0)
    expect(fake.events.sftpHung).toBeGreaterThanOrEqual(MAX_CONSECUTIVE_TIMEOUTS)

    fake.hangSftpSessions(0)
    expect(await realpath()).toBe(ROOT)
    expect(fake.events.connections).toBe(connectionsBefore + 1)
    expect(connects).toHaveLength(2)
  })

  it('replaces a connection whose every channel slot is held by an unanswered request', async () => {
    fake.hangSftpSessions(Number.MAX_SAFE_INTEGER)
    const codes = await Promise.all(Array.from({ length: MAX_CHANNELS_PER_SERVER }, () => codeOf(realpath(SHORT_MS))))
    // Once the threshold is reached the connection is destroyed; a call whose
    // deadline had not fired yet fails at once with E_REMOTE.
    expect(codes.filter(c => c === ERROR_CODES.TIMEOUT).length).toBeGreaterThanOrEqual(MAX_CONSECUTIVE_TIMEOUTS)
    expect(codes.every(c => c === ERROR_CODES.TIMEOUT || c === ERROR_CODES.REMOTE)).toBe(true)
    await fake.waitFor(() => fake.openConnections() === 0)
    fake.hangSftpSessions(0)
    // Not refused for the channel cap: the new connection has every slot free.
    expect(await realpath()).toBe(ROOT)
    expect(channelsInUse('fake-server')).toBe(0)
  })

  it('replaces the connection when unanswered requests pile up between successful calls', async () => {
    expect(await realpath()).toBe(ROOT)
    const connectionsBefore = fake.events.connections
    for (let i = 1; i <= MAX_CONSECUTIVE_TIMEOUTS; i++) {
      fake.hangSftpSessions(1)
      expect(await codeOf(realpath(SHORT_MS))).toBe(ERROR_CODES.TIMEOUT)
      if (i < MAX_CONSECUTIVE_TIMEOUTS) {
        // A successful call resets the run of timeouts, not the stuck requests.
        expect(await realpath()).toBe(ROOT)
        expect(fake.events.connections).toBe(connectionsBefore)
      }
    }
    await fake.waitFor(() => fake.openConnections() === 0)
    expect(await realpath()).toBe(ROOT)
    expect(fake.events.connections).toBe(connectionsBefore + 1)
  })

  it('keeps the connection when timeouts are not consecutive and no request is stuck', async () => {
    const slowRead = () => withSftpSession('fake-server', async session => {
      const handle = await session.openRead(`${ROOT}/wp-content/slow.txt`)
      return handle.read(0, 10)
    }, { timeoutMs: SHORT_MS })
    expect(await realpath()).toBe(ROOT)
    const connectionsBefore = fake.events.connections
    for (let round = 0; round < 3; round++) {
      for (let i = 1; i < MAX_CONSECUTIVE_TIMEOUTS; i++) expect(await codeOf(slowRead())).toBe(ERROR_CODES.TIMEOUT)
      expect(await realpath()).toBe(ROOT)
    }
    expect(fake.events.connections).toBe(connectionsBefore)
    expect(fake.openConnections()).toBe(1)
  })

  it('replaces the connection after consecutive timeouts while reading', async () => {
    const slowRead = () => withSftpSession('fake-server', async session => {
      const handle = await session.openRead(`${ROOT}/wp-content/slow.txt`)
      return handle.read(0, 10)
    }, { timeoutMs: SHORT_MS })
    expect(await realpath()).toBe(ROOT)
    const connectionsBefore = fake.events.connections
    for (let i = 0; i < MAX_CONSECUTIVE_TIMEOUTS; i++) expect(await codeOf(slowRead())).toBe(ERROR_CODES.TIMEOUT)
    await fake.waitFor(() => fake.openConnections() === 0)
    expect(await realpath()).toBe(ROOT)
    expect(fake.events.connections).toBe(connectionsBefore + 1)
  })
})

describe('deadline expired during the handshake', () => {
  it('holds no slot against a hung subsystem, and a later call succeeds once the subsystem answers', async () => {
    const hungBefore = fake.events.sftpHung
    fake.hangSftpSessions(Number.MAX_SAFE_INTEGER)
    const releaseAuth = fake.holdAuthentication()
    let codes
    try {
      codes = await Promise.all(Array.from({ length: MAX_CHANNELS_PER_SERVER }, () => codeOf(realpath(SHORT_MS))))
    } finally {
      releaseAuth()
    }
    expect(codes).toEqual(Array(MAX_CHANNELS_PER_SERVER).fill(ERROR_CODES.TIMEOUT))
    await fake.waitFor(() => fake.openConnections() === 1)
    // Let the abandoned calls see the ready connection: none requests a channel.
    await new Promise(resolve => setTimeout(resolve, 100))
    expect(channelsInUse('fake-server')).toBe(0)
    expect(fake.events.sftpHung).toBe(hungBefore)

    // The subsystem recovers: the next call is not refused for the channel cap.
    fake.hangSftpSessions(0)
    expect(await realpath()).toBe(ROOT)
    expect(channelsInUse('fake-server')).toBe(0)
  })
})

describe('dropped connection', () => {
  it('is replaced, and the next call succeeds', async () => {
    expect(await realpath()).toBe(ROOT)
    const connectionsBefore = fake.events.connections
    fake.disconnectClients()
    await fake.waitFor(() => fake.openConnections() === 0)
    expect(await realpath()).toBe(ROOT)
    expect(fake.events.connections).toBe(connectionsBefore + 1)
  })

  it('fails a pending channel request at once and gives its slot back', async () => {
    expect(await realpath()).toBe(ROOT)
    const hungBefore = fake.events.sftpHung
    fake.hangSftpSessions(1)
    const started = Date.now()
    const pending = codeOf(realpath(5000))
    await fake.waitFor(() => fake.events.sftpHung === hungBefore + 1)
    expect(channelsInUse('fake-server')).toBe(1)
    fake.disconnectClients()
    expect(await pending).toBe(ERROR_CODES.REMOTE)
    expect(Date.now() - started).toBeLessThan(4000)
    expect(channelsInUse('fake-server')).toBe(0)
    expect(await realpath()).toBe(ROOT)
  })
})

describe('closing the pool', () => {
  it('fails a pending channel request at once even when the socket never closes', async () => {
    expect(await realpath()).toBe(ROOT)
    const hungBefore = fake.events.sftpHung
    fake.hangSftpSessions(1)
    const started = Date.now()
    const pending = codeOf(realpath(5000))
    await fake.waitFor(() => fake.events.sftpHung === hungBefore + 1)
    // The peer goes away without a trace: the client's end is never answered.
    forwarder.stall({ holdOpen: true })
    try {
      closeAll()
      expect(await pending).toBe(ERROR_CODES.REMOTE)
      expect(Date.now() - started).toBeLessThan(4000)
      expect(channelsInUse('fake-server')).toBe(0)
    } finally {
      forwarder.disconnect()
    }
    expect(await realpath()).toBe(ROOT)
  })
})

describe('keepalive', () => {
  it('replaces a connection whose keepalives go unanswered', async () => {
    keepaliveOverride = 50
    expect(await realpath()).toBe(ROOT)
    const connectionsBefore = fake.events.connections
    // Answered keepalives keep an idle connection open.
    await new Promise(resolve => setTimeout(resolve, 50 * (KEEPALIVE_COUNT_MAX + 4)))
    expect(fake.openConnections()).toBe(1)
    expect(fake.events.connections).toBe(connectionsBefore)

    // The connection goes silent: keepalives are no longer answered.
    forwarder.stall()
    await fake.waitFor(() => fake.openConnections() === 0)
    expect(await realpath()).toBe(ROOT)
    expect(fake.events.connections).toBe(connectionsBefore + 1)
    expect(connects).toHaveLength(2)
  })
})

describe('replacement connection', () => {
  it('goes through the host-key verifier', async () => {
    expect(await realpath()).toBe(ROOT)
    fake.hangSftpSessions(Number.MAX_SAFE_INTEGER)
    for (let i = 0; i < MAX_CONSECUTIVE_TIMEOUTS; i++) expect(await codeOf(realpath(SHORT_MS))).toBe(ERROR_CODES.TIMEOUT)
    await fake.waitFor(() => fake.openConnections() === 0)

    // The same registry entry now reaches a server with another host key.
    forwarder.retarget(other.port)
    const authBefore = other.events.authAttempts
    const sessionsBefore = other.events.sftpSessionsOpened
    const err = await realpath().catch(e => e)
    expect(err.code).toBe(ERROR_CODES.HOST_KEY)
    expect(err.message).toBe('E_HOST_KEY: The server host key did not match the registry; the connection was refused.')
    expect(other.events.authAttempts).toBe(authBefore)
    expect(other.events.sftpSessionsOpened).toBe(sessionsBefore)

    forwarder.retarget(fake.port)
    fake.hangSftpSessions(0)
    expect(await realpath()).toBe(ROOT)
    for (const { config } of connects) {
      expect(config.hostHash).toBe('sha256')
      expect(typeof config.hostVerifier).toBe('function')
    }
    expect(connects).toHaveLength(3)
  })
})

describe('50 concurrent calls', () => {
  /** Run `fn` and return the process warnings emitted meanwhile. */
  async function warningsDuring(fn) {
    const warnings = []
    const onWarning = w => warnings.push(w)
    process.on('warning', onWarning)
    try {
      await fn()
      // Warnings are emitted on the next tick.
      await new Promise(resolve => setImmediate(resolve))
    } finally {
      process.off('warning', onWarning)
    }
    return warnings
  }

  it('against a hung SFTP subsystem: no listener warning, at most the channel cap pending', async () => {
    expect(await realpath()).toBe(ROOT)
    const ssh = connects.at(-1).ssh
    const errorListenersBefore = ssh.connection.listenerCount('error')
    const hungBefore = fake.events.sftpHung
    fake.hangSftpSessions(Number.MAX_SAFE_INTEGER)
    let codes
    let peakListeners = 0
    const warnings = await warningsDuring(async () => {
      const calls = Array.from({ length: 50 }, () => codeOf(realpath(SHORT_MS)))
      await fake.waitFor(() => fake.events.sftpHung - hungBefore >= MAX_CHANNELS_PER_SERVER)
      peakListeners = ssh.connection.listenerCount('error')
      expect(channelsInUse('fake-server')).toBe(MAX_CHANNELS_PER_SERVER)
      codes = await Promise.all(calls)
    })
    expect(warnings.filter(w => w.name === 'MaxListenersExceededWarning')).toEqual([])
    expect(peakListeners).toBeLessThanOrEqual(errorListenersBefore + MAX_CHANNELS_PER_SERVER)
    expect(fake.events.sftpHung - hungBefore).toBe(MAX_CHANNELS_PER_SERVER)
    expect(codes.filter(c => c === ERROR_CODES.LIMIT)).toHaveLength(50 - MAX_CHANNELS_PER_SERVER)
    expect(codes.filter(c => c === ERROR_CODES.TIMEOUT).length).toBeGreaterThanOrEqual(MAX_CONSECUTIVE_TIMEOUTS)
    expect(codes.every(c => [ERROR_CODES.LIMIT, ERROR_CODES.TIMEOUT, ERROR_CODES.REMOTE].includes(c))).toBe(true)
    // The wedged connection was replaced; the next call succeeds.
    await fake.waitFor(() => fake.openConnections() === 0)
    fake.hangSftpSessions(0)
    expect(await realpath()).toBe(ROOT)
  })

  it('against a healthy server: no listener warning and every slot given back', async () => {
    let codes
    const warnings = await warningsDuring(async () => {
      codes = await Promise.all(Array.from({ length: 50 }, () => codeOf(realpath())))
    })
    expect(warnings.filter(w => w.name === 'MaxListenersExceededWarning')).toEqual([])
    expect(codes.every(c => c === 'ok' || c === ERROR_CODES.LIMIT)).toBe(true)
    expect(codes).toContain('ok')
    expect(channelsInUse('fake-server')).toBe(0)
    expect(fake.events.sftpSessionsOpened).toBeLessThanOrEqual(50)
  })
})
