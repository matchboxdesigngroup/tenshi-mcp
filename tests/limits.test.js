import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import {
  startFakeSftpServer,
  loadFakeRegistry,
  fakeServerEntry,
  networkCounters,
  nonSftpRequests,
  NO_NON_SFTP_REQUESTS
} from './helpers/fake-sftp-server.js'
import { createAuditLog } from '../src/audit/log.js'
import { createServer, AUDITED_TOOLS, resolveSiteIds } from '../src/server.js'
import {
  createLimits,
  resultTextBytes,
  MAX_CONCURRENT_CALLS,
  MAX_CALLS_PER_JOB,
  MAX_BYTES_PER_JOB,
  MAX_TRACKED_JOBS
} from '../src/limits.js'
import { withSftpSession } from '../src/ssh/sftp.js'
import { closeAll, channelsInUse, IDLE_MS, MAX_CHANNELS_PER_SERVER } from '../src/ssh/client.js'
import { ERROR_CODES, ERROR_RESULT_TEXTS, ToolError } from '../src/errors.js'

// Caps on calls, bytes and channels (tenshi#25), against the SFTP fake and
// over a raw in-memory JSON-RPC transport, so the bytes checked are the
// bytes a caller receives.

const ROOT = '/var/www/example.com/public'
const OTHER_ROOT = '/var/www/other.example/public'
const LOG_DIR = '/var/log/example'
const BIG_BYTES = 51200

const FILES = {
  [`${ROOT}/wp-content/notes.txt`]: { content: 'plain line\n' },
  [`${ROOT}/wp-content/big.txt`]: { content: 'a'.repeat(BIG_BYTES) },
  [`${ROOT}/wp-content/slow.txt`]: { content: 'never served\n', hangRead: true },
  [`${OTHER_ROOT}/wp-content/notes.txt`]: { content: 'other line\n' }
}

const LIMIT_TEXT = 'Error: E_LIMIT: A tool usage limit was reached.'
const LIMIT_RESULT = Object.freeze({ content: [{ type: 'text', text: LIMIT_TEXT }], isError: true })
const NOTES = Object.freeze({ name: 'read_file', arguments: { site: 'example.com', path: 'wp-content/notes.txt' } })
const OTHER_NOTES = Object.freeze({ name: 'read_file', arguments: { site: 'other.example', path: 'wp-content/notes.txt' } })
const BIG = Object.freeze({ name: 'read_file', arguments: { site: 'example.com', path: 'wp-content/big.txt', maxBytes: BIG_BYTES } })
const SLOW = Object.freeze({ name: 'read_file', arguments: { site: 'example.com', path: 'wp-content/slow.txt' } })
/** Answered by the SDK inside the dispatcher: no network, still a call. */
const UNKNOWN_TOOL = Object.freeze({ name: 'no_such_tool', arguments: {} })

let fake
let restoreRegistry

beforeAll(async () => {
  fake = await startFakeSftpServer({ files: FILES })
  restoreRegistry = await loadFakeRegistry(
    fake,
    { 'example.com': { wordpressRoot: ROOT, logDir: LOG_DIR } },
    'fake-server',
    [fakeServerEntry(fake, { 'other.example': { wordpressRoot: OTHER_ROOT, logDir: LOG_DIR } }, 'fake-server-2')]
  )
})

afterEach(async () => {
  const seen = nonSftpRequests(fake)
  fake.resetEvents()
  expect(seen).toEqual(NO_NON_SFTP_REQUESTS)
  // Every test leaves every channel slot free.
  await fake.waitFor(() => channelsInUse('fake-server') === 0 && channelsInUse('fake-server-2') === 0)
})

afterAll(async () => {
  closeAll()
  restoreRegistry?.()
  await fake?.close()
})

/** A raw session: replies as sent, audit records, and the server's limits view. */
async function rawSession({ timeoutMs } = {}) {
  const lines = []
  const sink = { lines, dropped: 0, write(line) { lines.push(line); return true } }
  const audit = createAuditLog({ sink, tools: AUDITED_TOOLS, resolveSite: resolveSiteIds })
  const server = createServer({ audit, timeoutMs })
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair()
  await server.connect(serverTransport)
  const replies = new Map()
  const waiting = new Map()
  clientTransport.onmessage = message => {
    if (!('id' in message)) return
    replies.set(message.id, message)
    waiting.get(message.id)?.(message)
  }
  await clientTransport.start()
  let id = 0
  /** Send a request and return a promise of its answer. */
  function send(method, params) {
    const requestId = ++id
    const answer = new Promise(resolve => waiting.set(requestId, resolve))
    clientTransport.send({ jsonrpc: '2.0', id: requestId, method, params })
    return answer
  }
  await send('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'raw', version: '0' } })
  await clientTransport.send({ jsonrpc: '2.0', method: 'notifications/initialized' })
  return {
    server,
    /** tools/call with an optional job id; resolves to the whole JSON-RPC answer. */
    call(params, jobId) {
      return send('tools/call', jobId === undefined ? params : { ...params, _meta: { 'tenshi/jobId': jobId } })
    },
    records: () => lines.map(line => JSON.parse(line)),
    close: () => clientTransport.close()
  }
}

function expectLimitReply(reply) {
  expect(reply).toEqual({ jsonrpc: '2.0', id: reply.id, result: LIMIT_RESULT })
}

function expectLimitRecord(record, reason, jobId = null) {
  expect(record).toMatchObject({
    outcome: 'refused',
    code: 'E_LIMIT',
    reason,
    jobId,
    bytesReturned: Buffer.byteLength(LIMIT_TEXT, 'utf8'),
    redactedLines: null,
    truncated: null
  })
}

const limitRecords = records => records.filter(r => r.code === 'E_LIMIT')

describe('E_LIMIT', () => {
  it('is a fixed error text', () => {
    expect(new ToolError(ERROR_CODES.LIMIT).message).toBe('E_LIMIT: A tool usage limit was reached.')
    expect(ERROR_RESULT_TEXTS).toContain(LIMIT_TEXT)
  })

  it('has the designed caps', () => {
    expect(MAX_CONCURRENT_CALLS).toBe(6)
    expect(MAX_CHANNELS_PER_SERVER).toBe(4)
    expect(MAX_CALLS_PER_JOB).toBe(50)
    expect(MAX_BYTES_PER_JOB).toBe(2 * 1024 * 1024)
    expect(MAX_TRACKED_JOBS).toBe(1024)
  })
})

describe('global cap on concurrent calls', () => {
  it(`refuses a call over ${MAX_CONCURRENT_CALLS} running at once, with no network activity, and releases the slots`, async () => {
    closeAll()
    await fake.waitFor(() => fake.openConnections() === 0)
    const s = await rawSession()
    const connectionsBefore = fake.events.connections
    const releaseAuth = fake.holdAuthentication()
    try {
      // Three calls per server: within the channel cap of each.
      const running = []
      for (let i = 0; i < MAX_CONCURRENT_CALLS / 2; i++) running.push(s.call(NOTES), s.call(OTHER_NOTES))
      await fake.waitFor(() => s.server.limits.running === MAX_CONCURRENT_CALLS)
      // Both connections are waiting for authentication.
      await fake.waitFor(() => fake.events.connections === connectionsBefore + 2)

      const before = { ...networkCounters(fake), ops: fake.events.ops.length }
      const over = await s.call(NOTES)
      expectLimitReply(over)
      // A job id does not lift the global cap.
      expectLimitReply(await s.call(NOTES, 'job-global'))
      await new Promise(resolve => setTimeout(resolve, 50))
      expect({ ...networkCounters(fake), ops: fake.events.ops.length }).toEqual(before)
      const refused = limitRecords(s.records())
      expect(refused).toHaveLength(2)
      expectLimitRecord(refused[0], 'limit_concurrency')
      expectLimitRecord(refused[1], 'limit_concurrency', 'job-global')
      // The refused call with a job id is not counted, nor is its job tracked.
      expect(s.server.limits.usage('job-global')).toBeNull()

      releaseAuth()
      const answers = await Promise.all(running)
      for (const a of answers) expect(a.result.isError).toBeUndefined()
      expect(s.server.limits.running).toBe(0)
      const after = await s.call(NOTES)
      expect(after.result.isError).toBeUndefined()
      expect(s.records()).toHaveLength(MAX_CONCURRENT_CALLS + 3)
    } finally {
      releaseAuth()
      await s.close()
    }
  })

  it('releases the slots of calls that failed and of calls the SDK refused', async () => {
    const s = await rawSession()
    try {
      // Half of the missing-file calls per server: within its channel cap.
      const missing = i => ({ name: 'read_file', arguments: { site: i % 2 ? 'example.com' : 'other.example', path: 'wp-content/missing.txt' } })
      for (const params of [() => UNKNOWN_TOOL, missing, () => UNKNOWN_TOOL]) {
        const answers = await Promise.all(Array.from({ length: MAX_CONCURRENT_CALLS }, (_, i) => s.call(params(i))))
        for (const a of answers) expect(a.result.content[0].text).not.toBe(LIMIT_TEXT)
        expect(s.server.limits.running).toBe(0)
      }
      expect(limitRecords(s.records())).toEqual([])
    } finally {
      await s.close()
    }
  })
})

describe('cap on SFTP channels per server connection', () => {
  it(`refuses a call over ${MAX_CHANNELS_PER_SERVER} open channels with E_LIMIT, and releases them after a timeout`, async () => {
    const s = await rawSession({ timeoutMs: 400 })
    try {
      const slow = Array.from({ length: MAX_CHANNELS_PER_SERVER }, () => s.call(SLOW))
      await fake.waitFor(() => fake.events.pendingReads === MAX_CHANNELS_PER_SERVER)
      expect(channelsInUse('fake-server')).toBe(MAX_CHANNELS_PER_SERVER)
      const opened = fake.events.sftpSessionsOpened

      expectLimitReply(await s.call(NOTES, 'job-channels'))
      expect(fake.events.sftpSessionsOpened).toBe(opened)
      // Another server's connection has its own slots.
      expect((await s.call(OTHER_NOTES)).result.isError).toBeUndefined()

      for (const a of await Promise.all(slow)) expect(a.result).toEqual({ content: [{ type: 'text', text: 'Error: E_TIMEOUT: The operation timed out.' }], isError: true })
      expect(channelsInUse('fake-server')).toBe(0)
      expect((await s.call(NOTES)).result.isError).toBeUndefined()

      const refused = limitRecords(s.records())
      expect(refused).toHaveLength(1)
      expectLimitRecord(refused[0], 'limit_channels', 'job-channels')
      expect(refused[0]).toMatchObject({ site: 'example.com', server: 'fake-server' })
    } finally {
      await s.close()
    }
  })

  function gate() {
    let open
    const opened = new Promise(resolve => { open = resolve })
    return { opened, open }
  }

  it('holds at the facade and releases every slot when the work succeeds', async () => {
    const g = gate()
    const held = Array.from({ length: MAX_CHANNELS_PER_SERVER }, () =>
      withSftpSession('fake-server', async session => { await session.realpath(ROOT); await g.opened; return 'done' }))
    await fake.waitFor(() => channelsInUse('fake-server') === MAX_CHANNELS_PER_SERVER)
    const opened = fake.events.sftpSessionsOpened
    // A refused call does not extend the connection's idle time: no idle
    // timer is set while it runs.
    const timers = vi.spyOn(globalThis, 'setTimeout')
    try {
      const err = await withSftpSession('fake-server', session => session.realpath(ROOT)).catch(e => e)
      const idleTimers = timers.mock.calls.filter(([, ms]) => ms === IDLE_MS).length
      expect(idleTimers).toBe(0)
      expect(err).toBeInstanceOf(ToolError)
      expect(err.code).toBe(ERROR_CODES.LIMIT)
      expect(err.reason).toBe('limit_channels')
      expect(err.message).toBe('E_LIMIT: A tool usage limit was reached.')
      expect(fake.events.sftpSessionsOpened).toBe(opened)
    } finally {
      // Whatever failed above, the held calls finish and the spy goes.
      timers.mockRestore()
      g.open()
    }
    expect(await Promise.all(held)).toEqual(Array(MAX_CHANNELS_PER_SERVER).fill('done'))
    expect(channelsInUse('fake-server')).toBe(0)
    // All slots are usable again at once.
    const again = await Promise.all(Array.from({ length: MAX_CHANNELS_PER_SERVER }, () =>
      withSftpSession('fake-server', session => session.realpath(ROOT))))
    expect(again).toEqual(Array(MAX_CHANNELS_PER_SERVER).fill(ROOT))
  })

  it('releases every slot when the work fails', async () => {
    const failures = await Promise.all([
      withSftpSession('fake-server', session => session.realpath(`${ROOT}/missing.txt`)).catch(e => e),
      withSftpSession('fake-server', session => session.lstat(`${ROOT}/missing.txt`)).catch(e => e),
      withSftpSession('fake-server', async () => { throw new Error('bug') }).catch(e => e),
      withSftpSession('fake-server', async () => { throw new ToolError(ERROR_CODES.NOT_AVAILABLE, { reason: 'denied' }) }).catch(e => e)
    ])
    expect(failures.map(e => e.code)).toEqual([ERROR_CODES.NOT_AVAILABLE, ERROR_CODES.NOT_AVAILABLE, ERROR_CODES.INTERNAL, ERROR_CODES.NOT_AVAILABLE])
    expect(channelsInUse('fake-server')).toBe(0)
  })

  it('releases every slot when the call times out on a request', async () => {
    const timedOut = await Promise.all(Array.from({ length: MAX_CHANNELS_PER_SERVER }, () =>
      withSftpSession('fake-server', async session => {
        const handle = await session.openRead(`${ROOT}/wp-content/slow.txt`)
        return handle.read(0, 10)
      }, { timeoutMs: 300 }).catch(e => e)))
    expect(timedOut.map(e => e.code)).toEqual(Array(MAX_CHANNELS_PER_SERVER).fill(ERROR_CODES.TIMEOUT))
    expect(channelsInUse('fake-server')).toBe(0)
  })

  it('releases every slot when the channel request fails', async () => {
    const refusedBefore = fake.events.sftpRefused
    fake.refuseSftpSessions(MAX_CHANNELS_PER_SERVER + 1)
    try {
      const failed = await Promise.all(Array.from({ length: MAX_CHANNELS_PER_SERVER }, () =>
        withSftpSession('fake-server', session => session.realpath(ROOT)).catch(e => e)))
      expect(failed.map(e => e.code)).toEqual(Array(MAX_CHANNELS_PER_SERVER).fill(ERROR_CODES.REMOTE))
      expect(fake.events.sftpRefused - refusedBefore).toBe(MAX_CHANNELS_PER_SERVER)
      expect(channelsInUse('fake-server')).toBe(0)
      // The next request is refused by the server too, not by the cap.
      const next = await withSftpSession('fake-server', session => session.realpath(ROOT)).catch(e => e)
      expect(next.code).toBe(ERROR_CODES.REMOTE)
      expect(fake.events.sftpRefused - refusedBefore).toBe(MAX_CHANNELS_PER_SERVER + 1)
    } finally {
      fake.refuseSftpSessions(0)
    }
    expect(await withSftpSession('fake-server', session => session.realpath(ROOT))).toBe(ROOT)
  })

  it('releases the slot of a channel that arrives after the call timed out', async () => {
    expect(await withSftpSession('fake-server', session => session.realpath(ROOT))).toBe(ROOT)
    const sessionsBefore = fake.events.sftpSessionsOpened
    const releaseSftp = fake.holdSftpSessions()
    let timedOut
    try {
      timedOut = await withSftpSession('fake-server', session => session.realpath(ROOT), { timeoutMs: 200 }).catch(e => e)
      expect(channelsInUse('fake-server')).toBe(1)
    } finally {
      releaseSftp()
    }
    expect(timedOut.code).toBe(ERROR_CODES.TIMEOUT)
    // The channel still opens late; it is closed and its slot given back.
    await fake.waitFor(() => fake.events.sftpSessionsOpened === sessionsBefore + 1)
    await fake.waitFor(() => channelsInUse('fake-server') === 0)
    await fake.waitFor(() => fake.openSftpSessions() === 0)
    expect(await withSftpSession('fake-server', session => session.realpath(ROOT))).toBe(ROOT)
  })

  it('takes no slot and requests no channel for a call that timed out while connecting', async () => {
    closeAll()
    await fake.waitFor(() => fake.openConnections() === 0)
    const sessionsBefore = fake.events.sftpSessionsOpened
    const connectionsBefore = fake.events.connections
    const releaseAuth = fake.holdAuthentication()
    let timedOut
    try {
      timedOut = await Promise.all(Array.from({ length: MAX_CHANNELS_PER_SERVER }, () =>
        withSftpSession('fake-server', session => session.realpath(ROOT), { timeoutMs: 200 }).catch(e => e)))
    } finally {
      releaseAuth()
    }
    expect(timedOut.map(e => e.code)).toEqual(Array(MAX_CHANNELS_PER_SERVER).fill(ERROR_CODES.TIMEOUT))
    await fake.waitFor(() => fake.events.connections === connectionsBefore + 1 && fake.openConnections() === 1)
    // Let the abandoned calls see the ready connection.
    await new Promise(resolve => setTimeout(resolve, 100))
    expect(channelsInUse('fake-server')).toBe(0)
    expect(fake.events.sftpSessionsOpened).toBe(sessionsBefore)
    expect(await withSftpSession('fake-server', session => session.realpath(ROOT))).toBe(ROOT)
  })
})

describe('per-job cap on calls', () => {
  it(`refuses call ${MAX_CALLS_PER_JOB + 1} of a job, only for that job, with no network activity`, async () => {
    const s = await rawSession()
    try {
      for (let i = 0; i < MAX_CALLS_PER_JOB; i++) {
        const reply = await s.call(i % 2 === 0 ? NOTES : UNKNOWN_TOOL, 'job-a')
        expect(reply.result.content[0].text).not.toBe(LIMIT_TEXT)
      }
      expect(s.server.limits.usage('job-a').calls).toBe(MAX_CALLS_PER_JOB)

      const ops = fake.events.ops.length
      const opened = fake.events.sftpSessionsOpened
      expectLimitReply(await s.call(NOTES, 'job-a'))
      expectLimitReply(await s.call(UNKNOWN_TOOL, 'job-a'))
      expect(fake.events.ops.length).toBe(ops)
      expect(fake.events.sftpSessionsOpened).toBe(opened)
      expect(s.server.limits.usage('job-a').calls).toBe(MAX_CALLS_PER_JOB)

      // Another job and calls without a job id are not affected.
      expect((await s.call(NOTES, 'job-b')).result.isError).toBeUndefined()
      expect((await s.call(NOTES)).result.isError).toBeUndefined()
      expect(s.server.limits.usage('job-b')).toMatchObject({ calls: 1 })

      const refused = limitRecords(s.records())
      expect(refused).toHaveLength(2)
      for (const r of refused) expectLimitRecord(r, 'limit_calls', 'job-a')
      expect(refused[0]).toMatchObject({ tool: 'read_file', site: 'example.com', server: 'fake-server' })
      expect(s.records()).toHaveLength(MAX_CALLS_PER_JOB + 4)
    } finally {
      await s.close()
    }
  })

  it('applies no per-job cap to calls without a valid job id', async () => {
    const s = await rawSession()
    try {
      for (let i = 0; i < MAX_CALLS_PER_JOB + 10; i++) {
        const meta = i % 3 === 0 ? undefined : i % 3 === 1 ? 'not a valid id!' : 42
        const params = meta === undefined ? UNKNOWN_TOOL : { ...UNKNOWN_TOOL, _meta: { 'tenshi/jobId': meta } }
        const reply = await s.call(params)
        expect(reply.result.content[0].text).toBe('Error: E_INVALID_INPUT: The tool arguments are invalid.')
      }
      expect(s.server.limits.trackedJobs).toBe(0)
      expect(limitRecords(s.records())).toEqual([])
    } finally {
      await s.close()
    }
  })
})

describe('per-job cap on bytes', () => {
  it(`never returns more than ${MAX_BYTES_PER_JOB} bytes of result text to one job`, async () => {
    const s = await rawSession()
    try {
      const first = await s.call(BIG, 'job-c')
      const size = resultTextBytes(first.result)
      expect(size).toBeGreaterThan(BIG_BYTES)
      const fits = Math.floor(MAX_BYTES_PER_JOB / size)
      for (let i = 1; i < fits; i++) {
        const reply = await s.call(BIG, 'job-c')
        expect(resultTextBytes(reply.result)).toBe(size)
      }
      expect(s.server.limits.usage('job-c').bytes).toBe(fits * size)

      // The next big result would pass the cap: replaced, not counted.
      expectLimitReply(await s.call(BIG, 'job-c'))
      expect(s.server.limits.usage('job-c').bytes).toBe(fits * size)
      // A small result still fits under the cap and is served.
      const small = await s.call(NOTES, 'job-c')
      expect(small.result.isError).toBeUndefined()
      const used = fits * size + resultTextBytes(small.result)
      expect(used).toBeLessThanOrEqual(MAX_BYTES_PER_JOB)
      expect(s.server.limits.usage('job-c').bytes).toBe(used)

      // Another job is not affected.
      expect(resultTextBytes((await s.call(BIG, 'job-d')).result)).toBe(size)

      const records = s.records()
      const refused = limitRecords(records)
      expect(refused).toHaveLength(1)
      expectLimitRecord(refused[0], 'limit_bytes', 'job-c')
      // Bytes returned to the job, as the audit counts them.
      const toJob = records.filter(r => r.jobId === 'job-c' && r.code === null).reduce((n, r) => n + r.bytesReturned, 0)
      expect(toJob).toBe(used)
    } finally {
      await s.close()
    }
  })
})

describe('tracked job ids', () => {
  it(`tracks at most ${MAX_TRACKED_JOBS} job ids; an evicted job starts from zero`, async () => {
    const s = await rawSession()
    try {
      for (let i = 0; i < MAX_CALLS_PER_JOB; i++) await s.call(UNKNOWN_TOOL, 'job-old')
      expectLimitReply(await s.call(UNKNOWN_TOOL, 'job-old'))
      for (let i = 0; i < MAX_TRACKED_JOBS - 1; i++) await s.call(UNKNOWN_TOOL, `job-${i}`)
      expect(s.server.limits.trackedJobs).toBe(MAX_TRACKED_JOBS)
      // Still tracked: refused again. A refused call does not make it the
      // most recent, so it is still the least recently used.
      expectLimitReply(await s.call(UNKNOWN_TOOL, 'job-old'))
      expect(s.server.limits.usage('job-old')).toMatchObject({ calls: MAX_CALLS_PER_JOB })
      // One more admitted job id pushes it out.
      await s.call(UNKNOWN_TOOL, 'job-new-1')
      expect(s.server.limits.usage('job-old')).toBeNull()
      expect(s.server.limits.usage('job-0')).toMatchObject({ calls: 1 })
      expect(s.server.limits.trackedJobs).toBe(MAX_TRACKED_JOBS)
      const reply = await s.call(UNKNOWN_TOOL, 'job-old')
      expect(reply.result.content[0].text).toBe('Error: E_INVALID_INPUT: The tool arguments are invalid.')
      expect(s.server.limits.usage('job-old')).toEqual({ calls: 1, bytes: Buffer.byteLength(reply.result.content[0].text, 'utf8') })
    } finally {
      await s.close()
    }
  })
})

describe('createLimits', () => {
  const textResult = text => ({ content: [{ type: 'text', text }] })
  const request = jobId => ({ method: 'tools/call', params: { name: 'read_file', arguments: {}, ...(jobId === undefined ? {} : { _meta: { 'tenshi/jobId': jobId } }) } })

  function setup(caps) {
    const report = vi.fn()
    const limits = createLimits({ report, ...caps })
    return { report, limits }
  }

  function expectReported(report, extra, reason) {
    expect(report).toHaveBeenCalledTimes(1)
    const [seenExtra, info] = report.mock.calls[0]
    expect(seenExtra).toBe(extra)
    expect(info.error).toBeInstanceOf(ToolError)
    expect(info.error.code).toBe(ERROR_CODES.LIMIT)
    expect(info.error.reason).toBe(reason)
    report.mockClear()
  }

  it('refuses a call over the concurrency cap without running it, and frees the slot on success and on a throw', async () => {
    const { report, limits } = setup({ maxConcurrentCalls: 2 })
    let open
    const opened = new Promise(resolve => { open = resolve })
    const inner = vi.fn(async () => { await opened; return textResult('ok') })
    const wrapped = limits.wrapCallHandler(inner)
    const a = wrapped(request(), {})
    const b = wrapped(request('job-1'), {})
    expect(limits.running).toBe(2)
    const extra = {}
    expect(await wrapped(request(), extra)).toEqual(LIMIT_RESULT)
    expectReported(report, extra, 'limit_concurrency')
    expect(inner).toHaveBeenCalledTimes(2)
    open()
    await Promise.all([a, b])
    expect(limits.running).toBe(0)

    const throwing = limits.wrapCallHandler(async () => { throw new Error('boom') })
    await expect(throwing(request(), {})).rejects.toThrow('boom')
    expect(limits.running).toBe(0)
    expect(report).not.toHaveBeenCalled()
  })

  it('refuses calls past the per-job call cap', async () => {
    const { report, limits } = setup({ maxCallsPerJob: 2 })
    const inner = vi.fn(async () => textResult('x'))
    const wrapped = limits.wrapCallHandler(inner)
    await wrapped(request('job-1'), {})
    await wrapped(request('job-1'), {})
    const extra = {}
    expect(await wrapped(request('job-1'), extra)).toEqual(LIMIT_RESULT)
    expectReported(report, extra, 'limit_calls')
    expect(inner).toHaveBeenCalledTimes(2)
    expect(await wrapped(request('job-2'), {})).toEqual(textResult('x'))
    expect(await wrapped(request(), {})).toEqual(textResult('x'))
    expect(limits.usage('job-1')).toEqual({ calls: 2, bytes: 2 })
  })

  it('holds the byte cap exactly, counting UTF-8 bytes of text items', async () => {
    const { report, limits } = setup({ maxBytesPerJob: 10 })
    const results = [textResult('abéde'), textResult('123456'), textResult('1234'), textResult('x')]
    const inner = vi.fn(async () => results.shift())
    const wrapped = limits.wrapCallHandler(inner)
    // 6 bytes: e-acute is two.
    expect(await wrapped(request('job-1'), {})).toEqual(textResult('abéde'))
    expect(limits.usage('job-1').bytes).toBe(6)
    // 6 more would make 12: replaced, not counted.
    const extra = {}
    expect(await wrapped(request('job-1'), extra)).toEqual(LIMIT_RESULT)
    expectReported(report, extra, 'limit_bytes')
    expect(limits.usage('job-1').bytes).toBe(6)
    // 4 more make exactly 10: served.
    expect(await wrapped(request('job-1'), {})).toEqual(textResult('1234'))
    expect(limits.usage('job-1').bytes).toBe(10)
    // At the cap: refused before the call runs.
    const extra2 = {}
    expect(await wrapped(request('job-1'), extra2)).toEqual(LIMIT_RESULT)
    expectReported(report, extra2, 'limit_bytes')
    expect(inner).toHaveBeenCalledTimes(3)
    expect(limits.usage('job-1')).toEqual({ calls: 3, bytes: 10 })
  })

  it('evicts the least recently used job id', async () => {
    const { limits } = setup({ maxTrackedJobs: 2 })
    const wrapped = limits.wrapCallHandler(async () => textResult('x'))
    await wrapped(request('a'), {})
    await wrapped(request('b'), {})
    await wrapped(request('a'), {})
    await wrapped(request('c'), {})
    expect(limits.trackedJobs).toBe(2)
    expect(limits.usage('b')).toBeNull()
    expect(limits.usage('a')).toEqual({ calls: 2, bytes: 2 })
    expect(limits.usage('c')).toEqual({ calls: 1, bytes: 1 })
  })

  it('refused calls neither track nor promote a job id', async () => {
    const { limits } = setup({ maxTrackedJobs: 2, maxConcurrentCalls: 1, maxCallsPerJob: 1 })
    let open
    const opened = new Promise(resolve => { open = resolve })
    let hold = false
    const wrapped = limits.wrapCallHandler(async () => { if (hold) await opened; return textResult('x') })
    await wrapped(request('a'), {})
    await wrapped(request('b'), {})
    // Refused for the per-job cap: 'a' is not promoted, so 'a' is still dropped first.
    expect(await wrapped(request('a'), {})).toEqual(LIMIT_RESULT)
    // Refused for concurrency: a fresh id is not tracked and evicts nothing.
    hold = true
    const running = wrapped(request(), {})
    expect(await wrapped(request('fresh'), {})).toEqual(LIMIT_RESULT)
    expect(limits.usage('fresh')).toBeNull()
    expect(limits.usage('a')).toEqual({ calls: 1, bytes: 1 })
    open()
    await running
    hold = false
    await wrapped(request('c'), {})
    expect(limits.usage('a')).toBeNull()
    expect(limits.usage('b')).toEqual({ calls: 1, bytes: 1 })
  })

  it('counts only text items', () => {
    expect(resultTextBytes({ content: [{ type: 'text', text: 'é' }, { type: 'image', data: 'xxxx' }, null, { type: 'text', text: 3 }] })).toBe(2)
    expect(resultTextBytes(null)).toBe(0)
    expect(resultTextBytes({ content: 'x' })).toBe(0)
  })

  it('requires a report function', () => {
    expect(() => createLimits({})).toThrow('createLimits requires an audit report function')
  })
})
