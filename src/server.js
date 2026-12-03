import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import { CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js'
import { z } from 'zod'
import { boundedString, toolInputSchema } from './schema.js'
import { resolveServerForSite } from './config/servers.js'
import { readLogHandler, LOG_NAMES, MAX_LINES, MAX_FILTER_LENGTH } from './tools/read-log.js'
import { readFileHandler, MAX_BYTES, DEFAULT_BYTES, MAX_PATH_LENGTH } from './tools/read-file.js'
import { ERROR_CODES, ERROR_RESULT_TEXTS, ToolError, toToolError } from './errors.js'
import { createLimits } from './limits.js'

/**
 * Argument kinds per tool for the audit log (see createAuditLog in
 * src/audit/log.js): free text and paths are recorded as length and keyed
 * hash only.
 */
export const AUDITED_TOOLS = Object.freeze({
  read_log: Object.freeze({ site: 'text', log: LOG_NAMES, lines: 'number', filter: 'text' }),
  read_file: Object.freeze({ site: 'text', path: 'path', maxBytes: 'number' })
})

/**
 * Input schemas of the tools, as registered. The SDK validates arguments
 * against them before a handler runs; a refusal there reaches the caller only
 * as the fixed E_INVALID_INPUT result. Exported so tests can pin which
 * arguments are refused and at which path.
 */
export const TOOL_INPUT_SCHEMAS = Object.freeze({
  read_log: toolInputSchema({
    site: z.string().describe('Site domain, e.g. example.com'),
    log: z.enum(LOG_NAMES).describe('Log type'),
    lines: z.number().int().min(1).max(MAX_LINES).default(50).describe('Number of lines to return from the end of the log'),
    filter: boundedString({ max: MAX_FILTER_LENGTH }).optional().describe('Optional case-insensitive substring; every character is matched literally')
  }),
  read_file: toolInputSchema({
    site: z.string().describe('Site domain, e.g. example.com'),
    path: boundedString({ max: MAX_PATH_LENGTH }).describe('Path relative to the WordPress root, e.g. wp-content/plugins/example/readme.txt'),
    maxBytes: z.number().int().min(1).max(MAX_BYTES).default(DEFAULT_BYTES).describe('Max bytes to read')
  })
})

/**
 * Registry ids for a site name the caller sent, or null when it is not a
 * registered site. No network activity.
 * @param {string} name
 */
export function resolveSiteIds(name) {
  try {
    const found = resolveServerForSite(name)
    return { site: name, server: found.serverId }
  } catch {
    return null
  }
}

/**
 * Tool failures reach the model as a fixed code and message only: never the
 * caller's input, a server path, remote error text or the audit reason.
 */
function errorResult(toolError) {
  return {
    content: [{ type: 'text', text: `Error: ${toolError.message}` }],
    isError: true
  }
}

/**
 * The text of every refusal the MCP SDK answers itself, inside the
 * tools/call dispatcher (unknown tool, arguments that fail the schema) or
 * before it (malformed request, task creation). The SDK's own wording can
 * name the tool the caller sent or describe the rejected value, so it never
 * reaches the caller.
 */
export const REFUSED_CALL_MESSAGE = new ToolError(ERROR_CODES.INVALID_INPUT).message

/**
 * Most request ids tracked at once by RefusalTransport. A request whose
 * answer never comes (cancelled) stays until evicted, oldest first; an
 * evicted id is no longer known, so after any eviction the transport
 * rewrites every error answer from then on.
 */
export const MAX_TRACKED_IDS = 4096

/** True for an error result exactly as errorResult() builds it. */
export function isFixedErrorResult(result) {
  const keys = Object.keys(result)
  if (keys.length !== 2 || !keys.includes('content') || !keys.includes('isError')) return false
  const content = result.content
  return Array.isArray(content) && content.length === 1 &&
    content[0] !== null && typeof content[0] === 'object' &&
    Object.keys(content[0]).length === 2 && content[0].type === 'text' &&
    ERROR_RESULT_TEXTS.includes(content[0].text)
}

/**
 * Wrap the SDK's tools/call dispatcher: an error result that is not one of
 * the fixed tool errors (the SDK's "tool not found" and schema validation
 * results) becomes the fixed E_INVALID_INPUT result. Fail closed: any error
 * result of another shape is replaced too.
 * @template {(request: any, extra: any) => Promise<any>} H
 * @param {H} handler
 * @returns {H}
 */
export function normalizeRefusals(handler) {
  return /** @type {H} */ (async (request, extra) => {
    const result = await handler(request, extra)
    if (result !== null && typeof result === 'object' && result.isError === true && !isFixedErrorResult(result)) {
      return errorResult(new ToolError(ERROR_CODES.INVALID_INPUT))
    }
    return result
  })
}

/** Map key for a JSON-RPC id (string or number), or null without one. */
function idKey(message) {
  const id = message?.id
  if (typeof id === 'string') return `s:${id}`
  if (typeof id === 'number') return `n:${id}`
  return null
}

/**
 * A transport that gives JSON-RPC error answers the fixed message
 * REFUSED_CALL_MESSAGE and no `data` unless the answer can only belong to a
 * request of another method. The SDK answers a malformed tools/call (no or
 * non-string `name`, arguments that are not an object, task creation) with
 * an error whose message lists schema issues.
 *
 * Fail closed: every incoming request is tracked by id with its method. An
 * error answer passes through unchanged only when its id is tracked and no
 * request in flight with that id is a tools/call. An answer for an id that
 * is untracked (no id, never seen, evicted) or shared with an in-flight
 * tools/call is rewritten. Each answer retires one tracked request, another
 * method's first, so a tools/call stays tracked as long as possible. Once
 * any id is evicted, a late answer for it could be charged to another
 * request with the same id, so every later error answer is rewritten for
 * the rest of the connection. The error code is kept. Results and notifications pass through unchanged.
 */
export class RefusalTransport {
  constructor(inner) {
    this._inner = inner
    /** @type {Map<string, { calls: number, others: number }>} in insertion order, oldest first */
    this._inFlight = new Map()
    /** Set for good once any id was evicted: answers can no longer be attributed. */
    this._evicted = false
    /** @type {((message: any, extra?: any) => void) | undefined} */
    this.onmessage = undefined
    /** @type {(() => void) | undefined} */
    this.onclose = undefined
    /** @type {((error: Error) => void) | undefined} */
    this.onerror = undefined
    inner.onmessage = (message, extra) => {
      this._track(message)
      this.onmessage?.(message, extra)
    }
    inner.onclose = () => this.onclose?.()
    inner.onerror = error => this.onerror?.(error)
  }

  _track(message) {
    if (message === null || typeof message !== 'object' || typeof message.method !== 'string') return
    const key = idKey(message)
    if (key === null) return
    let entry = this._inFlight.get(key)
    if (!entry) {
      if (this._inFlight.size >= MAX_TRACKED_IDS) {
        // Every tracked entry still has a request in flight, so its answer
        // could later be charged to another entry with the same id.
        this._evicted = true
        this._inFlight.delete(this._inFlight.keys().next().value)
      }
      entry = { calls: 0, others: 0 }
      this._inFlight.set(key, entry)
    }
    if (message.method === 'tools/call') entry.calls++
    else entry.others++
  }

  /** True when an answer with this key can only belong to another method's request. Retires one request. */
  _settle(key) {
    const entry = key === null ? undefined : this._inFlight.get(key)
    if (!entry) return false
    const othersOnly = entry.calls === 0 && !this._evicted
    if (entry.others > 0) entry.others--
    else entry.calls--
    if (entry.calls === 0 && entry.others === 0) this._inFlight.delete(key)
    return othersOnly
  }

  get sessionId() { return this._inner.sessionId }

  start() { return this._inner.start() }

  close() { return this._inner.close() }

  send(message, options) {
    let out = message
    if (message !== null && typeof message === 'object' && !Array.isArray(message) && !('method' in message)) {
      const othersOnly = this._settle(idKey(message))
      if ('error' in message && !othersOnly) {
        const code = Number.isInteger(message.error?.code) ? message.error.code : -32603
        out = { jsonrpc: '2.0', id: message.id ?? null, error: { code, message: REFUSED_CALL_MESSAGE } }
      }
    }
    return this._inner.send(out, options)
  }

  setProtocolVersion(version) { this._inner.setProtocolVersion?.(version) }
}

/**
 * The MCP server with both tools, every `tools/call` request recorded by
 * `audit` (one record each, see src/audit/log.js). Throws if the audit
 * wrapper could not be installed, so the server never runs unaudited.
 * Connect only through the returned `connect`, which wraps the transport
 * so that requests the SDK refuses before the dispatcher are recorded too.
 *
 * @param {{ audit: ReturnType<typeof import('./audit/log.js').createAuditLog>, timeoutMs?: number }} options
 *   timeoutMs is a test hook passed to the handlers; src/index.js passes none
 */
export function createServer({ audit, timeoutMs }) {
  if (!audit || typeof audit.wrapCallHandler !== 'function' || typeof audit.report !== 'function' || typeof audit.wrapTransport !== 'function') {
    throw new Error('createServer requires an audit log')
  }
  const server = new McpServer({
    name: 'tenshi-mcp',
    version: '1.0.0'
  })

  // McpServer installs its tools/call dispatcher through the low-level
  // server's public setRequestHandler when the first tool is registered.
  // Wrapping it there puts the audit around everything the dispatcher
  // answers: unknown tools, SDK argument validation and every handler.
  // From the outside in: the audit, the usage limits (src/limits.js), then
  // normalizeRefusals. The limits see the result after normalisation, so
  // they count the bytes the caller receives, and the audit sees the result
  // after the limits, so a limit refusal is recorded with its own code and
  // reason and the record counts the bytes the caller actually receives.
  const limits = createLimits({ report: (extra, info) => audit.report(extra, info) })
  const lowLevel = server.server
  const setRequestHandler = lowLevel.setRequestHandler.bind(lowLevel)
  lowLevel.setRequestHandler = (schema, handler) =>
    setRequestHandler(schema, schema === CallToolRequestSchema ? audit.wrapCallHandler(limits.wrapCallHandler(normalizeRefusals(handler))) : handler)

  /**
   * Register a tool whose arguments are `inputSchema`, built with
   * toolInputSchema (see src/schema.js). server.tool() accepts only a bare
   * shape, which cannot carry the schema metadata toolInputSchema adds.
   */
  function tool(name, description, inputSchema, run, summarize) {
    return server.registerTool(name, {
      description,
      inputSchema
    }, async (args, extra) => {
      try {
        const result = await run(args)
        audit.report(extra, summarize(result))
        return {
          content: [{ type: 'text', text: JSON.stringify(result, null, 2) }]
        }
      } catch (err) {
        const toolError = toToolError(err)
        audit.report(extra, { error: toolError })
        return errorResult(toolError)
      }
    })
  }

  tool(
    'read_log',
    'Return the last lines of a WordPress log (debug/error/access) for a configured site. Only the last 256 KB of the log are read and searched. Lines that look like credentials are replaced by a fixed marker before filtering.',
    TOOL_INPUT_SCHEMAS.read_log,
    ({ site, log, lines, filter }) => readLogHandler({ site, log, lines, filter }, { timeoutMs }),
    result => ({
      redactedLines: result.redactedLines,
      truncated: result.truncated.window || result.truncated.bytes || result.truncated.longLines > 0,
      returnedLines: result.returnedLines
    })
  )

  tool(
    'read_file',
    'Read the start of a regular file under the WordPress root of a configured site. Only files whose extension and directory the site allows are served; configuration files with credentials, environment files, dumps, backups, keys and hidden files never are. Lines that look like credentials are replaced by a fixed marker.',
    TOOL_INPUT_SCHEMAS.read_file,
    ({ site, path, maxBytes }) => readFileHandler({ site, path, maxBytes }, { timeoutMs }),
    result => ({ redactedLines: result.redactedLines, truncated: result.truncated })
  )

  lowLevel.setRequestHandler = setRequestHandler
  if (!audit.installed) throw new Error('audit log not installed on tools/call')
  return {
    /**
     * The audit transport sits inside RefusalTransport, so it sees (and
     * counts) the fixed message the caller receives.
     * @param {import('@modelcontextprotocol/sdk/shared/transport.js').Transport} transport
     */
    connect: transport => server.connect(new RefusalTransport(audit.wrapTransport(transport))),
    close: () => server.close(),
    /** Read-only view of the usage limits: `running`, `trackedJobs`, `usage(jobId)`. */
    limits: Object.freeze({
      get running() { return limits.running },
      get trackedJobs() { return limits.trackedJobs },
      usage: jobId => limits.usage(jobId)
    })
  }
}
