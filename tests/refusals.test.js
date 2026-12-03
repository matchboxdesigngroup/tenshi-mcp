import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import {
  startFakeSftpServer,
  loadFakeRegistry,
  nonSftpRequests,
  NO_NON_SFTP_REQUESTS
} from './helpers/fake-sftp-server.js'
import { createAuditLog } from '../src/audit/log.js'
import { createServer, AUDITED_TOOLS, resolveSiteIds, REFUSED_CALL_MESSAGE, RefusalTransport, MAX_TRACKED_CALLS } from '../src/server.js'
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
  clientTransport.onmessage = message => { if ('id' in message) replies.set(message.id, message) }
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
  return {
    request,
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

  it('passes results, notifications and answers to untracked ids through unchanged', async () => {
    const { inner, outer, sent } = pair()
    inner.onmessage({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: {} })
    const result = { jsonrpc: '2.0', id: 1, result: { content: [] } }
    const note = { jsonrpc: '2.0', method: 'notifications/message', params: { data: MARKER } }
    const other = { jsonrpc: '2.0', id: 2, error: { code: -32601, message: MARKER } }
    await outer.send(result)
    await outer.send(note)
    await outer.send(other)
    expect(sent).toEqual([result, note, other])
  })

  it(`tracks at most ${MAX_TRACKED_CALLS} unanswered calls and evicts the oldest`, async () => {
    const { inner, outer, sent } = pair()
    for (let i = 0; i <= MAX_TRACKED_CALLS; i++) inner.onmessage({ jsonrpc: '2.0', id: i, method: 'tools/call', params: {} })
    await outer.send({ jsonrpc: '2.0', id: 0, error: { code: -32602, message: MARKER } })
    await outer.send({ jsonrpc: '2.0', id: 1, error: { code: -32602, message: MARKER } })
    await outer.send({ jsonrpc: '2.0', id: MAX_TRACKED_CALLS, error: { code: -32602, message: MARKER } })
    expect(sent.map(m => m.error.message)).toEqual([MARKER, REFUSED_CALL_MESSAGE, REFUSED_CALL_MESSAGE])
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
      'Error: E_INTERNAL: The tool failed unexpectedly.'
    ])
  })
})
