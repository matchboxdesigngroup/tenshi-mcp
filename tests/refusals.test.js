import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import {
  startFakeSftpServer,
  loadFakeRegistry,
  nonSftpRequests,
  NO_NON_SFTP_REQUESTS
} from './helpers/fake-sftp-server.js'
import { createAuditLog } from '../src/audit/log.js'
import { createServer, AUDITED_TOOLS, resolveSiteIds, REFUSED_CALL_MESSAGE, RefusalTransport, MAX_TRACKED_IDS, isFixedErrorResult, normalizeRefusals } from '../src/server.js'
import { ERROR_RESULT_TEXTS } from '../src/errors.js'
import { closeAll } from '../src/ssh/client.js'

// Exact responses for every refusal class (tenshi#22). Driven over a raw
// in-memory JSON-RPC transport, so the bytes checked are the bytes a caller
// receives, including requests the SDK client would refuse to send. Every
// caller string carries MARKER; no reply may contain it, and no reply may
// contain a server path.

const ROOT = '/var/www/example.com/public'
const LOG_DIR = '/var/log/example'
const MARKER = 'zqmarker'

const FILES = {
  [`${ROOT}/wp-content/notes.txt`]: { content: 'plain line\n' },
  [`${ROOT}/wp-config.php`]: { content: '<?php\n' },
  [`${ROOT}/wp-content/link-out.txt`]: { symlink: '/srv/canary/secret.txt' },
  '/srv/canary/secret.txt': { content: 'canary\n' },
  [`${LOG_DIR}/example.com.debug.log`]: { content: 'log line\n' }
}

const INVALID_INPUT_TEXT = 'Error: E_INVALID_INPUT: The tool arguments are invalid.'
const NOT_AVAILABLE_TEXT = 'Error: E_NOT_AVAILABLE: The requested resource is not available.'

let fake
let restoreRegistry

beforeAll(async () => {
  fake = await startFakeSftpServer({ files: FILES })
  restoreRegistry = await loadFakeRegistry(fake, { 'example.com': { wordpressRoot: ROOT, logDir: LOG_DIR } }, 'fake-server')
})

afterEach(() => {
  const seen = nonSftpRequests(fake)
  fake.resetEvents()
  expect(seen).toEqual(NO_NON_SFTP_REQUESTS)
})

afterAll(async () => {
  closeAll()
  restoreRegistry?.()
  await fake?.close()
})

/** A raw session: every reply as sent, plus the audit records and the bytes on the wire. */
async function rawSession() {
  const lines = []
  const sink = { lines, dropped: 0, write(line) { lines.push(line); return true } }
  const audit = createAuditLog({ sink, tools: AUDITED_TOOLS, resolveSite: resolveSiteIds })
  const server = createServer({ audit })
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair()
  await server.connect(serverTransport)
  const replies = new Map()
  const all = []
  clientTransport.onmessage = message => {
    if (!('id' in message)) return
    replies.set(message.id, message)
    all.push(message)
  }
  await clientTransport.start()
  let id = 0
  async function request(method, params, requestId = ++id) {
    replies.delete(requestId)
    await clientTransport.send({ jsonrpc: '2.0', id: requestId, method, params })
    for (let i = 0; i < 400 && !replies.has(requestId); i++) await new Promise(r => setTimeout(r, 5))
    return replies.get(requestId)
  }
  await request('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'raw', version: '0' } })
  await clientTransport.send({ jsonrpc: '2.0', method: 'notifications/initialized' })
  /** Sends every message before waiting for any answer; returns the answers in arrival order. */
  async function burst(messages) {
    all.splice(0)
    await Promise.all(messages.map(message => clientTransport.send({ jsonrpc: '2.0', ...message })))
    for (let i = 0; i < 400 && all.length < messages.length; i++) await new Promise(r => setTimeout(r, 5))
    return all.splice(0)
  }
  return {
    request,
    burst,
    call: params => request('tools/call', params),
    records: () => lines.map(line => JSON.parse(line)),
    close: () => clientTransport.close()
  }
}

function expectClean(reply) {
  const wire = JSON.stringify(reply)
  expect(wire).not.toContain(MARKER)
  expect(wire).not.toContain(ROOT)
  expect(wire).not.toContain(LOG_DIR)
  expect(wire).not.toContain('/srv/canary')
}

describe('refusals the SDK answers inside the dispatcher', () => {
  const cases = [
    ['an unknown tool name', { name: `${MARKER}_tool`, arguments: { site: 'example.com' } }, 'unknown_tool'],
    ['an unknown tool name with a path in it', { name: `${ROOT}/${MARKER}`, arguments: {} }, 'unknown_tool'],
    ['a log name outside the enum', { name: 'read_log', arguments: { site: 'example.com', log: MARKER } }, 'invalid_input'],
    ['an object where a string is expected', { name: 'read_log', arguments: { site: { [MARKER]: 1 }, log: 'debug' } }, 'invalid_input'],
    ['a string where a number is expected', { name: 'read_log', arguments: { site: 'example.com', log: 'debug', lines: MARKER } }, 'invalid_input'],
    ['a number over its bound', { name: 'read_log', arguments: { site: 'example.com', log: 'debug', lines: 501 } }, 'invalid_input'],
    ['a path over its bound', { name: 'read_file', arguments: { site: 'example.com', path: MARKER.repeat(200) } }, 'invalid_input'],
    ['missing required arguments', { name: 'read_file', arguments: {} }, 'invalid_input'],
    ['no arguments at all', { name: 'read_file' }, 'invalid_input']
  ]

  it.each(cases)('answers %s with exactly the fixed E_INVALID_INPUT result', async (_label, params, reason) => {
    const s = await rawSession()
    try {
      const reply = await s.call(params)
      expect(reply).toEqual({ jsonrpc: '2.0', id: reply.id, result: { content: [{ type: 'text', text: INVALID_INPUT_TEXT }], isError: true } })
      expectClean(reply)
      const records = s.records()
      expect(records).toHaveLength(1)
      expect(records[0]).toMatchObject({ outcome: 'refused', code: 'E_INVALID_INPUT', reason })
      expect(records[0].bytesReturned).toBe(Buffer.byteLength(INVALID_INPUT_TEXT, 'utf8'))
      expect(fake.events.opens).toEqual([])
    } finally {
      await s.close()
    }
  })
})

describe('refusals the SDK answers before the dispatcher', () => {
  const cases = [
    ['no name', { arguments: { site: MARKER } }],
    ['a name that is not a string', { name: { [MARKER]: 1 } }],
    ['arguments that are not an object', { name: 'read_file', arguments: MARKER }],
    ['task creation', { name: 'read_file', arguments: { site: 'example.com', path: `wp-content/${MARKER}.txt` }, task: { ttl: 1000 } }]
  ]

  it.each(cases)('answers %s with a JSON-RPC error that carries only the fixed message', async (_label, params) => {
    const s = await rawSession()
    try {
      const reply = await s.call(params)
      expect(Object.keys(reply).sort()).toEqual(['error', 'id', 'jsonrpc'])
      expect(reply.error).toEqual({ code: reply.error.code, message: REFUSED_CALL_MESSAGE })
      expect(Number.isInteger(reply.error.code)).toBe(true)
      expect(reply.error.message).toBe('E_INVALID_INPUT: The tool arguments are invalid.')
      expectClean(reply)
      const records = s.records()
      expect(records).toHaveLength(1)
      expect(records[0]).toMatchObject({ outcome: 'refused', code: 'E_INVALID_INPUT', reason: 'invalid_input' })
      expect(records[0].bytesReturned).toBe(Buffer.byteLength(REFUSED_CALL_MESSAGE, 'utf8'))
      expect(fake.events.opens).toEqual([])
    } finally {
      await s.close()
    }
  })

  it('leaves error answers to other methods unchanged', async () => {
    const s = await rawSession()
    try {
      const reply = await s.request(`${MARKER}/method`, {})
      expect(reply.error.code).toBe(-32601)
      expect(reply.error.message).not.toBe(REFUSED_CALL_MESSAGE)
      expect(s.records()).toEqual([])
    } finally {
      await s.close()
    }
  })

  it('does not rewrite the answer to another method that reuses a refused call id', async () => {
    const s = await rawSession()
    try {
      const refused = await s.request('tools/call', { arguments: {} }, 77)
      expect(refused.error.message).toBe(REFUSED_CALL_MESSAGE)
      const other = await s.request(`${MARKER}/method`, {}, 77)
      expect(other.error.code).toBe(-32601)
      expect(other.error.message).not.toBe(REFUSED_CALL_MESSAGE)
    } finally {
      await s.close()
    }
  })
})

describe('requests that share an id in flight', () => {
  // A tools/call and a request of another method with the same id, sent
  // together. Whichever is answered first, the tools/call refusal never
  // leaves with the SDK's wording. The other method's error may be
  // rewritten too: an answer that cannot be attributed is normalised.
  const malformed = { method: 'tools/call', params: { name: { [MARKER]: 1 } } }
  const other = { method: `${MARKER}/method`, params: {} }

  it.each([
    ['tools/call first', [malformed, other]],
    ['the other method first', [other, malformed]],
    ['a ping first', [{ method: 'ping' }, malformed]]
  ])('never lets a tools/call refusal through in the SDK wording (%s)', async (_label, order) => {
    const s = await rawSession()
    try {
      for (const id of [5, 'five']) {
        const answers = await s.burst(order.map(m => ({ ...m, id })))
        expect(answers).toHaveLength(2)
        const errors = answers.filter(a => a.error)
        expect(errors.length).toBeGreaterThanOrEqual(1)
        // Only two texts may appear: the fixed message, or the SDK's
        // "Method not found" for the other method when it was answered
        // before the tools/call arrived (attributable to it alone).
        expect(errors.filter(a => a.error.message === REFUSED_CALL_MESSAGE).length).toBeGreaterThanOrEqual(1)
        for (const a of errors) {
          expect(Object.keys(a.error).sort()).toEqual(['code', 'message'])
          expect([REFUSED_CALL_MESSAGE, 'Method not found']).toContain(a.error.message)
        }
        for (const a of answers) expectClean(a)
      }
    } finally {
      await s.close()
    }
  })
})

describe('refusals the handlers answer', () => {
  // Unknown site, path syntax, outside the root, sensitive and missing are
  // one byte-identical answer. None names the path, the site or the server.
  const notAvailable = [
    ['an unknown site', { name: 'read_file', arguments: { site: `${MARKER}.example`, path: 'wp-content/notes.txt' } }],
    ['an unknown site for a log', { name: 'read_log', arguments: { site: `${MARKER}.example`, log: 'debug', filter: MARKER } }],
    ['a path outside the root', { name: 'read_file', arguments: { site: 'example.com', path: `../../../${MARKER}.txt` } }],
    ['a symlink out of the root', { name: 'read_file', arguments: { site: 'example.com', path: 'wp-content/link-out.txt' } }],
    ['a sensitive file', { name: 'read_file', arguments: { site: 'example.com', path: 'wp-config.php' } }],
    ['a missing file', { name: 'read_file', arguments: { site: 'example.com', path: `wp-content/${MARKER}.txt` } }],
    ['a missing log', { name: 'read_log', arguments: { site: 'example.com', log: 'error' } }],
    ['a path with a control character', { name: 'read_file', arguments: { site: 'example.com', path: `wp-content/${MARKER}\u0000.txt` } }],
    ['an encoded traversal', { name: 'read_file', arguments: { site: 'example.com', path: `%2e%2e/${MARKER}.txt` } }]
  ]

  it.each(notAvailable)('answers %s with exactly the fixed E_NOT_AVAILABLE result', async (_label, params) => {
    const s = await rawSession()
    try {
      const reply = await s.call(params)
      expect(reply.result).toEqual({ content: [{ type: 'text', text: NOT_AVAILABLE_TEXT }], isError: true })
      expectClean(reply)
    } finally {
      await s.close()
    }
  })
})

describe('RefusalTransport', () => {
  function pair() {
    const sent = []
    const inner = { onmessage: undefined, start: async () => {}, close: async () => {}, send: async message => { sent.push(message) } }
    const outer = new RefusalTransport(inner)
    const received = []
    outer.onmessage = message => received.push(message)
    return { inner, outer, sent, received }
  }

  it('drops data and any other error field and keeps the code', async () => {
    const { inner, outer, sent, received } = pair()
    inner.onmessage({ jsonrpc: '2.0', id: 'a', method: 'tools/call', params: {} })
    expect(received).toHaveLength(1)
    await outer.send({ jsonrpc: '2.0', id: 'a', error: { code: -32602, message: MARKER, data: { MARKER }, extra: MARKER } })
    expect(sent).toEqual([{ jsonrpc: '2.0', id: 'a', error: { code: -32602, message: REFUSED_CALL_MESSAGE } }])
  })

  it('uses -32603 when the code is not an integer', async () => {
    const { inner, outer, sent } = pair()
    inner.onmessage({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: {} })
    await outer.send({ jsonrpc: '2.0', id: 1, error: { code: 'x', message: MARKER } })
    expect(sent[0].error).toEqual({ code: -32603, message: REFUSED_CALL_MESSAGE })
  })

  it('passes results and notifications through unchanged', async () => {
    const { inner, outer, sent } = pair()
    inner.onmessage({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: {} })
    const result = { jsonrpc: '2.0', id: 1, result: { content: [] } }
    const note = { jsonrpc: '2.0', method: 'notifications/message', params: { data: MARKER } }
    await outer.send(result)
    await outer.send(note)
    expect(sent).toEqual([result, note])
  })

  it('passes an error answer through only when its id belongs to other methods alone', async () => {
    const { inner, outer, sent } = pair()
    inner.onmessage({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} })
    const listError = { jsonrpc: '2.0', id: 2, error: { code: -32601, message: MARKER } }
    await outer.send(listError)
    expect(sent).toEqual([listError])
  })

  it('rewrites an error answer for an id it never saw, has retired, or that has no id', async () => {
    const { inner, outer, sent } = pair()
    await outer.send({ jsonrpc: '2.0', id: 3, error: { code: -32601, message: MARKER } })
    inner.onmessage({ jsonrpc: '2.0', id: 4, method: 'ping' })
    await outer.send({ jsonrpc: '2.0', id: 4, result: {} })
    await outer.send({ jsonrpc: '2.0', id: 4, error: { code: -32601, message: MARKER } })
    await outer.send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: MARKER } })
    expect(sent.slice(0, 1).concat(sent.slice(2)).map(m => m.error)).toEqual([
      { code: -32601, message: REFUSED_CALL_MESSAGE },
      { code: -32601, message: REFUSED_CALL_MESSAGE },
      { code: -32700, message: REFUSED_CALL_MESSAGE }
    ])
  })

  it('keeps a tools/call tracked while another request shares its id, whichever is answered first', async () => {
    for (const firstAnswer of ['error', 'result']) {
      const { inner, outer, sent } = pair()
      inner.onmessage({ jsonrpc: '2.0', id: 6, method: 'tools/call', params: {} })
      inner.onmessage({ jsonrpc: '2.0', id: 6, method: 'ping' })
      await outer.send(firstAnswer === 'error'
        ? { jsonrpc: '2.0', id: 6, error: { code: -32601, message: MARKER } }
        : { jsonrpc: '2.0', id: 6, result: {} })
      await outer.send({ jsonrpc: '2.0', id: 6, error: { code: -32603, message: MARKER } })
      expect(sent.at(-1).error).toEqual({ code: -32603, message: REFUSED_CALL_MESSAGE })
      expect(JSON.stringify(sent)).not.toContain(MARKER)
    }
  })

  it('keeps string and number ids apart', async () => {
    const { inner, outer, sent } = pair()
    inner.onmessage({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} })
    inner.onmessage({ jsonrpc: '2.0', id: '1', method: 'tools/call', params: {} })
    await outer.send({ jsonrpc: '2.0', id: 1, error: { code: -32601, message: MARKER } })
    await outer.send({ jsonrpc: '2.0', id: '1', error: { code: -32602, message: MARKER } })
    expect(sent.map(m => m.error.message)).toEqual([MARKER, REFUSED_CALL_MESSAGE])
    inner.onmessage({ jsonrpc: '2.0', id: '2', method: 'tools/list', params: {} })
    inner.onmessage({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: {} })
    await outer.send({ jsonrpc: '2.0', id: '2', error: { code: -32601, message: MARKER } })
    await outer.send({ jsonrpc: '2.0', id: 2, error: { code: -32602, message: MARKER } })
    expect(sent.slice(2).map(m => m.error.message)).toEqual([MARKER, REFUSED_CALL_MESSAGE])
  })

  it(`tracks at most ${MAX_TRACKED_IDS} ids and attributes nothing after an eviction`, async () => {
    const { inner, outer, sent } = pair()
    for (let i = 0; i < MAX_TRACKED_IDS; i++) inner.onmessage({ jsonrpc: '2.0', id: i, method: 'tools/list', params: {} })
    // At the bound, without an eviction: other methods are still attributed.
    await outer.send({ jsonrpc: '2.0', id: 1, error: { code: -32601, message: MARKER } })
    inner.onmessage({ jsonrpc: '2.0', id: 'x', method: 'tools/list', params: {} })
    inner.onmessage({ jsonrpc: '2.0', id: 'y', method: 'tools/list', params: {} })
    // That one evicted id 0: from now on no error answer is attributed.
    await outer.send({ jsonrpc: '2.0', id: 0, error: { code: -32601, message: MARKER } })
    await outer.send({ jsonrpc: '2.0', id: 2, error: { code: -32601, message: MARKER } })
    inner.onmessage({ jsonrpc: '2.0', id: 'later', method: 'tools/list', params: {} })
    await outer.send({ jsonrpc: '2.0', id: 'later', error: { code: -32601, message: MARKER } })
    expect(sent.map(m => m.error.message)).toEqual([MARKER, REFUSED_CALL_MESSAGE, REFUSED_CALL_MESSAGE, REFUSED_CALL_MESSAGE])
  })

  it('rewrites a late tools/call error charged to an evicted tools/call id', async () => {
    const { inner, outer, sent } = pair()
    inner.onmessage({ jsonrpc: '2.0', id: 'call', method: 'tools/call', params: {} })
    // The last ping evicts the tools/call entry, the only eviction here.
    for (let i = 0; i < MAX_TRACKED_IDS; i++) inner.onmessage({ jsonrpc: '2.0', id: i, method: 'ping' })
    // Answer one filler request, so the reuse below fits under the bound and
    // evicts nothing: only the eviction of the calls-only entry is left to
    // cause the rewrites.
    await outer.send({ jsonrpc: '2.0', id: 0, result: {} })
    inner.onmessage({ jsonrpc: '2.0', id: 'call', method: 'tools/list', params: {} })
    await outer.send({ jsonrpc: '2.0', id: 'call', error: { code: -32601, message: MARKER } })
    await outer.send({ jsonrpc: '2.0', id: 'call', error: { code: -32603, message: MARKER, data: MARKER } })
    expect(sent.slice(1).map(m => m.error)).toEqual([
      { code: -32601, message: REFUSED_CALL_MESSAGE },
      { code: -32603, message: REFUSED_CALL_MESSAGE }
    ])
  })

  it('rewrites a late tools/call error charged to an id whose other-method entry was evicted', async () => {
    const { inner, outer, sent } = pair()
    // A slow request of another method, evicted while unanswered.
    inner.onmessage({ jsonrpc: '2.0', id: 'slow', method: 'tools/list', params: {} })
    for (let i = 0; i < MAX_TRACKED_IDS; i++) inner.onmessage({ jsonrpc: '2.0', id: i, method: 'ping' })
    // A tools/call reuses the id; the slow answer arrives first and is charged to it.
    inner.onmessage({ jsonrpc: '2.0', id: 'slow', method: 'tools/call', params: {} })
    await outer.send({ jsonrpc: '2.0', id: 'slow', result: {} })
    // Another method reuses the id again before the call's error answer.
    inner.onmessage({ jsonrpc: '2.0', id: 'slow', method: 'tools/list', params: {} })
    await outer.send({ jsonrpc: '2.0', id: 'slow', error: { code: -32603, message: MARKER, data: MARKER } })
    expect(sent[1].error).toEqual({ code: -32603, message: REFUSED_CALL_MESSAGE })
  })
})

describe('normalizeRefusals', () => {
  const fixed = text => ({ content: [{ type: 'text', text }], isError: true })
  const run = result => normalizeRefusals(async () => result)({}, {})
  const replaced = { content: [{ type: 'text', text: INVALID_INPUT_TEXT }], isError: true }

  it('keeps each fixed error result and every non-error result as it is', async () => {
    for (const text of ERROR_RESULT_TEXTS) {
      const result = fixed(text)
      expect(isFixedErrorResult(result)).toBe(true)
      expect(await run(result)).toBe(result)
    }
    for (const result of [{ content: [{ type: 'text', text: MARKER }] }, { content: [], isError: false }, null, undefined]) {
      expect(await run(result)).toBe(result)
    }
  })

  it.each([
    ['an arbitrary text', fixed(`MCP error -32602: Tool ${MARKER} not found`)],
    ['a fixed text with an extra top-level key', { ...fixed(INVALID_INPUT_TEXT), structuredContent: { MARKER } }],
    ['two content items', { content: [{ type: 'text', text: INVALID_INPUT_TEXT }, { type: 'text', text: MARKER }], isError: true }],
    ['an item with an extra key', { content: [{ type: 'text', text: INVALID_INPUT_TEXT, annotations: { MARKER } }], isError: true }],
    ['a non-text item', { content: [{ type: 'image', text: INVALID_INPUT_TEXT }], isError: true }],
    ['no content', { isError: true }],
    ['a null item', { content: [null], isError: true }],
    ['a text close to a fixed one', fixed(`${INVALID_INPUT_TEXT} `)]
  ])('replaces an error result with %s by the fixed E_INVALID_INPUT result', async (_label, result) => {
    expect(isFixedErrorResult(result)).toBe(false)
    expect(await run(result)).toEqual(replaced)
  })
})

describe('fixed error texts', () => {
  it('lists one text per code, each without caller-dependent parts', () => {
    expect(ERROR_RESULT_TEXTS).toEqual([
      INVALID_INPUT_TEXT,
      NOT_AVAILABLE_TEXT,
      'Error: E_TIMEOUT: The operation timed out.',
      'Error: E_REMOTE: The remote server could not complete the request.',
      'Error: E_HOST_KEY: The server host key did not match the registry; the connection was refused.',
      'Error: E_INTERNAL: The tool failed unexpectedly.',
      'Error: E_LIMIT: A tool usage limit was reached.'
    ])
  })
})
