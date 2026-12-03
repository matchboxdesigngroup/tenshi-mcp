import { ZodError } from 'zod'

/**
 * Fixed error codes returned to the model. A tool error never contains caller
 * input, server paths or remote error text: the message is chosen from this
 * table only. Unknown site, path outside the root, missing file and
 * permission denied all share E_NOT_AVAILABLE, so a caller cannot tell them
 * apart from the output. E_HOST_KEY means the server presented a host key
 * that matches none of its registry pins; it never says which key was
 * expected or received. E_LIMIT means a cap on calls, bytes or channels was
 * reached (src/limits.js, src/ssh/client.js); the audit reason says which.
 */
export const ERROR_CODES = Object.freeze({
  INVALID_INPUT: 'E_INVALID_INPUT',
  NOT_AVAILABLE: 'E_NOT_AVAILABLE',
  TIMEOUT: 'E_TIMEOUT',
  REMOTE: 'E_REMOTE',
  HOST_KEY: 'E_HOST_KEY',
  INTERNAL: 'E_INTERNAL',
  LIMIT: 'E_LIMIT'
})

const MESSAGES = Object.freeze({
  E_INVALID_INPUT: 'The tool arguments are invalid.',
  E_NOT_AVAILABLE: 'The requested resource is not available.',
  E_TIMEOUT: 'The operation timed out.',
  E_REMOTE: 'The remote server could not complete the request.',
  E_HOST_KEY: 'The server host key did not match the registry; the connection was refused.',
  E_LIMIT: 'A tool usage limit was reached.',
  E_INTERNAL: 'The tool failed unexpectedly.'
})

/**
 * Every text a tool error result may carry, one per code: `Error: ` and the
 * ToolError message. src/server.js replaces any other error result of a
 * tools/call (the MCP SDK's own refusals, which can name the tool the caller
 * sent) with the E_INVALID_INPUT text.
 */
export const ERROR_RESULT_TEXTS = Object.freeze(
  Object.values(ERROR_CODES).map(code => `Error: ${code}: ${MESSAGES[code]}`)
)

/**
 * Why a call was refused or failed, for the audit log only (src/audit/log.js).
 * The model never sees a reason: the message depends on the code alone, so
 * refusals that share a code stay byte-identical in tool output. A reason
 * outside this list is dropped.
 */
export const REASONS = Object.freeze([
  'invalid_input',
  'unknown_tool',
  'unknown_site',
  'path_syntax',
  'outside_root',
  'denied',
  'not_allowed',
  'bad_reply',
  'not_regular_file',
  'file_changed',
  'not_found',
  'permission_denied',
  'remote_status',
  'host_key',
  'limit_concurrency',
  'limit_channels',
  'limit_calls',
  'limit_bytes',
  'timeout',
  'remote',
  'internal'
])

export class ToolError extends Error {
  /**
   * @param {string} code one of ERROR_CODES
   * @param {{ cause?: unknown, reason?: string }} [options] the cause stays in
   *   process memory for debugging and is never formatted into the message;
   *   the reason (one of REASONS) is read by the audit log only
   */
  constructor(code, options = {}) {
    const known = Object.hasOwn(MESSAGES, code) ? code : ERROR_CODES.INTERNAL
    super(`${known}: ${MESSAGES[known]}`)
    this.name = 'ToolError'
    this.code = known
    if (options.cause !== undefined) {
      Object.defineProperty(this, 'cause', { value: options.cause, enumerable: false })
    }
    if (REASONS.includes(options.reason)) {
      Object.defineProperty(this, 'reason', { value: options.reason, enumerable: false })
    }
  }
}

/**
 * Map any thrown value to a ToolError. ToolErrors pass through unchanged,
 * schema failures become E_INVALID_INPUT and everything else E_INTERNAL.
 * @param {unknown} err
 * @returns {ToolError}
 */
export function toToolError(err) {
  if (err instanceof ToolError) return err
  if (err instanceof ZodError) return new ToolError(ERROR_CODES.INVALID_INPUT, { cause: err, reason: 'invalid_input' })
  return new ToolError(ERROR_CODES.INTERNAL, { cause: err })
}
