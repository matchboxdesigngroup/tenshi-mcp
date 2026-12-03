import { ERROR_CODES, ToolError } from './errors.js'
import { jobIdOf } from './audit/log.js'

// Caps on tool usage (tenshi#25). Applied around the SDK's tools/call
// dispatcher (src/server.js), inside the audit wrapper, so every refusal is
// recorded once with code E_LIMIT and its reason, and the audit counts the
// bytes the caller receives. The cap on open SFTP channels per server is in
// src/ssh/client.js.
//
// - Every call: at most MAX_CONCURRENT_CALLS calls run at once in a server
//   instance (src/index.js creates one per process). A call over the cap is
//   refused at once, before any network activity; there is no queue.
// - Calls with a valid job id (params._meta["tenshi/jobId"], the value the
//   audit log records): at most MAX_CALLS_PER_JOB calls run for the job, and
//   at most MAX_BYTES_PER_JOB bytes of result text (UTF-8) are returned to
//   it. A result that would take the job past the byte cap is replaced by
//   the E_LIMIT result, so the cap holds exactly. Limit refusals are not
//   counted as calls or bytes.
// - At most MAX_TRACKED_JOBS job ids are tracked, least recently used first
//   out. An evicted job starts again from zero if it calls again.
// - Calls without a valid job id get only the global caps.

export const MAX_CONCURRENT_CALLS = 6
export const MAX_CALLS_PER_JOB = 50
export const MAX_BYTES_PER_JOB = 2 * 1024 * 1024
export const MAX_TRACKED_JOBS = 1024

/** UTF-8 bytes of the text items of a tools/call result, as the audit log counts them. */
export function resultTextBytes(result) {
  let bytes = 0
  const content = result !== null && typeof result === 'object' ? result.content : undefined
  for (const item of Array.isArray(content) ? content : []) {
    if (item?.type === 'text' && typeof item.text === 'string') bytes += Buffer.byteLength(item.text, 'utf8')
  }
  return bytes
}

/**
 * Usage limits for one server instance.
 *
 * @param {{
 *   report: (extra: unknown, info: { error: ToolError }) => void,
 *   maxConcurrentCalls?: number,
 *   maxCallsPerJob?: number,
 *   maxBytesPerJob?: number,
 *   maxTrackedJobs?: number
 * }} options report is the audit log's report(); the caps default to the
 *   constants above and are overridden only by tests
 */
export function createLimits({
  report,
  maxConcurrentCalls = MAX_CONCURRENT_CALLS,
  maxCallsPerJob = MAX_CALLS_PER_JOB,
  maxBytesPerJob = MAX_BYTES_PER_JOB,
  maxTrackedJobs = MAX_TRACKED_JOBS
}) {
  if (typeof report !== 'function') throw new Error('createLimits requires an audit report function')
  let running = 0
  /** @type {Map<string, { calls: number, bytes: number }>} least recently used first */
  const jobs = new Map()

  function jobUsage(jobId) {
    let usage = jobs.get(jobId)
    if (usage) {
      jobs.delete(jobId)
    } else {
      if (jobs.size >= maxTrackedJobs) jobs.delete(jobs.keys().next().value)
      usage = { calls: 0, bytes: 0 }
    }
    jobs.set(jobId, usage)
    return usage
  }

  function refuse(extra, reason) {
    const error = new ToolError(ERROR_CODES.LIMIT, { reason })
    report(extra, { error })
    return { content: [{ type: 'text', text: `Error: ${error.message}` }], isError: true }
  }

  return {
    /** Calls running now. */
    get running() { return running },
    /** Job ids tracked now. */
    get trackedJobs() { return jobs.size },
    /** Counts for a tracked job id, or null; does not change the eviction order. */
    usage(jobId) {
      const usage = jobs.get(jobId)
      return usage ? { calls: usage.calls, bytes: usage.bytes } : null
    },

    /**
     * Wrap the tools/call dispatcher (already wrapped by normalizeRefusals,
     * so the bytes counted are the bytes the caller receives).
     * @template {(request: any, extra: any) => Promise<any>} H
     * @param {H} handler
     * @returns {H}
     */
    wrapCallHandler(handler) {
      return /** @type {H} */ (async (request, extra) => {
        const params = request !== null && typeof request === 'object' ? request.params : undefined
        const { jobId } = jobIdOf(params !== null && typeof params === 'object' ? params._meta : undefined)
        // Checked without creating or promoting the job's entry: only an
        // admitted call does that, so refused calls never change which job
        // is dropped first.
        const seen = jobId === null ? undefined : jobs.get(jobId)
        if (seen && seen.calls >= maxCallsPerJob) return refuse(extra, 'limit_calls')
        if (seen && seen.bytes >= maxBytesPerJob) return refuse(extra, 'limit_bytes')
        if (running >= maxConcurrentCalls) return refuse(extra, 'limit_concurrency')

        running++
        const usage = jobId === null ? null : jobUsage(jobId)
        if (usage) usage.calls++
        let result
        try {
          result = await handler(request, extra)
        } finally {
          running--
        }
        if (usage) {
          const bytes = resultTextBytes(result)
          if (usage.bytes + bytes > maxBytesPerJob) return refuse(extra, 'limit_bytes')
          usage.bytes += bytes
        }
        return result
      })
    }
  }
}
