import { NodeSSH } from 'node-ssh'
import { homedir } from 'os'
import { getServerConfig } from '../config/servers.js'
import { ERROR_CODES, ToolError } from '../errors.js'
import { createHostVerifier } from './host-key.js'

// Connection pool keyed by server id. The NodeSSH object never leaves this
// module: the only export that touches it is openSftpChannel, which hands a
// bare SFTP channel to src/ssh/sftp.js. Nothing here opens an exec or shell
// channel.
//
// Connection health: a pooled connection is dropped, and the next call opens
// a new one (host key verified again, like the first connection), when
// - it errors, ends or closes (this includes a failed keepalive: ssh2 emits
//   an error and closes the socket after KEEPALIVE_COUNT_MAX unanswered
//   keepalives; an ended or closed connection is found by the next call), or
// - MAX_CONSECUTIVE_TIMEOUTS calls in a row on it ran out of time (src/ssh/
//   sftp.js reports each call's outcome; a call that ends within its
//   deadline, successful or not, resets the count), or
// - MAX_CONSECUTIVE_TIMEOUTS channel requests on it are still unanswered
//   after their calls ran out of time, whatever happened in between. Without
//   this, unanswered requests between successful calls would keep their
//   slots until every slot was taken.
// Such a connection is destroyed at once, so calls still running on it fail.
// Dropping a connection fails every channel request still pending on it at
// once, so each slot is given back even when the socket never closes (ssh2
// fails them only when it does).

/**
 * @typedef {{
 *   ready: Promise<NodeSSH>,
 *   ssh: NodeSSH | null,
 *   timer: ReturnType<typeof setTimeout> | null,
 *   channels: number,
 *   timeouts: number,
 *   stuck: number,
 *   dropped: boolean,
 *   pending: Set<(err: Error) => void>
 * }} PoolEntry
 * @type {Map<string, PoolEntry>}
 */
const pool = new Map()

export const IDLE_MS = 5 * 60 * 1000
/**
 * Most SFTP channels open at once on one server connection (tenshi#25). A
 * slot is taken before the channel is requested and given back when the
 * caller releases it (src/ssh/sftp.js does when it closes the channel), when
 * the channel emits 'close' (for example when the connection ends), or when
 * the request for the channel fails, whichever comes first.
 */
export const MAX_CHANNELS_PER_SERVER = 4
/**
 * Calls in a row that timed out on one connection (while the channel was
 * requested or while the call ran), or channel requests still unanswered
 * after their calls timed out, after which the connection is replaced.
 */
export const MAX_CONSECUTIVE_TIMEOUTS = 3
/** ssh2 keepaliveInterval: a keepalive request after this much silence. */
export const KEEPALIVE_INTERVAL_MS = 15000
/** ssh2 keepaliveCountMax: unanswered keepalives before the connection is closed. */
export const KEEPALIVE_COUNT_MAX = 3
const READY_TIMEOUT_MS = 10000

function expandHome(p) {
  return p.startsWith('~') ? p.replace('~', homedir()) : p
}

/**
 * ssh2's `hostVerifier` for a registered server: accepts the host key only
 * when its SHA-256 digest matches one of the server's `hostKeys` pins. It
 * always returns a function, never undefined, because ssh2 accepts any host
 * key when no verifier is set. A server without valid pins gets a verifier
 * that rejects every key (fail closed). Used with `hostHash: 'sha256'`; ssh2
 * calls it during key exchange, before any authentication is sent.
 *
 * @param {ReturnType<typeof getServerConfig>} server
 * @param {() => void} [onReject] called on each rejection, with no details
 * @returns {(hash: unknown) => boolean}
 */
export function hostVerifierFor(server, onReject) {
  return createHostVerifier(server?.hostKeys, onReject)
}

/**
 * Remove the entry from the pool, fail the channel requests still pending on
 * it and close its connection. `destroy` closes the socket at once instead of
 * ending the session politely, for a connection that stopped answering.
 */
function drop(serverId, entry, { destroy = false } = {}) {
  if (pool.get(serverId) === entry) pool.delete(serverId)
  clearTimeout(entry.timer)
  entry.dropped = true
  const pending = [...entry.pending]
  entry.pending.clear()
  for (const fail of pending) fail(new Error('connection dropped'))
  if (destroy) entry.ssh?.connection?.destroy()
  entry.ssh?.dispose()
}

/** A call on the entry's connection ran out of time. */
function noteTimeout(serverId, entry) {
  if (entry.dropped) return
  entry.timeouts++
  if (entry.timeouts >= MAX_CONSECUTIVE_TIMEOUTS || entry.stuck >= MAX_CONSECUTIVE_TIMEOUTS) {
    drop(serverId, entry, { destroy: true })
  }
}

function scheduleIdle(serverId, entry) {
  clearTimeout(entry.timer)
  entry.timer = setTimeout(() => drop(serverId, entry), IDLE_MS)
}

/**
 * Open and authenticate a new connection. Every call verifies the host key
 * afresh, so a reconnect after the pool dropped a connection is checked
 * like the first connection. A host key that matches no pin fails with the
 * fixed E_HOST_KEY error, which carries no fingerprint, host or path. The
 * audit log records the refused call (code and reason only, no key, pin or
 * host); nothing else logs it.
 */
async function connect(server) {
  const ssh = new NodeSSH()
  let hostKeyRejected = false
  const hostVerifier = hostVerifierFor(server, () => { hostKeyRejected = true })
  try {
    await ssh.connect({
      host: server.host,
      port: server.port,
      username: server.user,
      privateKeyPath: expandHome(server.privateKeyPath),
      readyTimeout: READY_TIMEOUT_MS,
      keepaliveInterval: KEEPALIVE_INTERVAL_MS,
      keepaliveCountMax: KEEPALIVE_COUNT_MAX,
      hostHash: 'sha256',
      hostVerifier
    })
  } catch (err) {
    ssh.dispose()
    if (hostKeyRejected) throw new ToolError(ERROR_CODES.HOST_KEY, { reason: 'host_key' })
    throw err
  }
  if (hostKeyRejected) {
    // ssh2 disconnects on a rejected key; never use a connection that got here.
    ssh.dispose()
    throw new ToolError(ERROR_CODES.HOST_KEY, { reason: 'host_key' })
  }
  return ssh
}

/**
 * Pooled connection for a registered server, as its pool entry once the
 * connection is ready. Throws before any network activity when the id is not
 * in the registry. Concurrent callers share one connection attempt. The idle
 * timer is left to the caller.
 * @returns {Promise<PoolEntry>}
 */
async function acquire(serverId) {
  const server = getServerConfig(serverId)

  let entry = pool.get(serverId)
  if (entry?.ssh && !entry.ssh.isConnected()) {
    drop(serverId, entry)
    entry = undefined
  }
  if (!entry) {
    /** @type {PoolEntry} */
    const created = { ready: null, ssh: null, timer: null, channels: 0, timeouts: 0, stuck: 0, dropped: false, pending: new Set() }
    created.ready = connect(server).then(
      ssh => {
        if (pool.get(serverId) !== created) {
          // Dropped (closeAll or an error) while the handshake was running.
          ssh.dispose()
          throw new Error('connection discarded')
        }
        created.ssh = ssh
        // After the handshake node-ssh no longer listens for 'error'; without
        // a listener a later socket error would be thrown by the emitter. A
        // failed keepalive is reported as an error too. A connection that
        // ends or closes is dropped by the next acquire (isConnected).
        ssh.connection?.on('error', () => drop(serverId, created))
        return ssh
      },
      err => {
        if (pool.get(serverId) === created) pool.delete(serverId)
        throw err
      }
    )
    pool.set(serverId, created)
    entry = created
  }

  await entry.ready
  return entry
}

/**
 * Request an SFTP channel on the entry's connection. Fails when the entry is
 * dropped before the channel arrives (a channel that arrives later is closed
 * at once). If `signal` aborts while the request is pending, the call has
 * timed out on this connection: it counts toward MAX_CONSECUTIVE_TIMEOUTS,
 * and the request counts as stuck until it is answered or fails.
 * Uses no listener on the shared connection beyond node-ssh's own one per
 * pending request, and at most MAX_CHANNELS_PER_SERVER requests are pending.
 * @param {string} serverId
 * @param {PoolEntry} entry
 * @param {AbortSignal | undefined} signal
 */
function requestChannel(serverId, entry, signal) {
  return new Promise((resolve, reject) => {
    let settled = false
    let stuck = false
    const onAbort = () => {
      stuck = true
      entry.stuck++
      noteTimeout(serverId, entry)
    }
    const finish = () => {
      settled = true
      entry.pending.delete(fail)
      signal?.removeEventListener('abort', onAbort)
      if (stuck) entry.stuck--
    }
    function fail(err) {
      if (settled) return
      finish()
      reject(err)
    }
    entry.pending.add(fail)
    // openSftpChannel refuses a call whose signal already aborted; this check
    // only keeps such a call from counting against the connection.
    if (signal && !signal.aborted) signal.addEventListener('abort', onAbort, { once: true })
    entry.ssh.requestSFTP().then(channel => {
      if (settled) {
        try { channel.end() } catch { /* already gone */ }
        return
      }
      finish()
      resolve(channel)
    }, fail)
  })
}

/**
 * Open a new SFTP channel on the pooled connection for `serverId`. Only
 * src/ssh/sftp.js calls this; it wraps the channel in a read-only facade,
 * closes it when the call ends, fails or times out, and then calls
 * `release` with the call's outcome: `'timeout'` when the call ran out of
 * time (counts toward MAX_CONSECUTIVE_TIMEOUTS), `'ok'` when the call
 * opened a channel and ended within its deadline, successful or not
 * (resets the count). Without an outcome the slot is only given back.
 * `options.signal` aborts when the call's deadline expires; an abort while
 * the channel is being requested counts as a timeout on this connection. A
 * call whose signal aborted while the connection was being made fails with
 * E_TIMEOUT after the connection is ready, without taking a slot or
 * requesting a channel. An id that is not in the registry
 * fails with E_NOT_AVAILABLE before any network activity. When
 * MAX_CHANNELS_PER_SERVER channels are already taken on the connection, the
 * call fails with E_LIMIT (reason `limit_channels`) and opens nothing, so
 * at most that many channel requests are pending per connection. A refused
 * call does not extend the connection's idle time.
 * @param {string} serverId
 * @param {{ signal?: AbortSignal }} [options]
 * @returns {Promise<{ channel: import('ssh2').SFTPWrapper, release: (outcome?: 'ok' | 'timeout') => void }>}
 *   the slot is given back once; the outcome counts once
 */
export async function openSftpChannel(serverId, options = {}) {
  try {
    getServerConfig(serverId)
  } catch (err) {
    throw new ToolError(ERROR_CODES.NOT_AVAILABLE, { cause: err, reason: 'unknown_site' })
  }
  const entry = await acquire(serverId)
  // The call's deadline expired while the connection was being made: the
  // caller already has E_TIMEOUT, so take no slot and request no channel.
  if (options.signal?.aborted) throw new ToolError(ERROR_CODES.TIMEOUT, { reason: 'timeout' })
  if (entry.channels >= MAX_CHANNELS_PER_SERVER) {
    throw new ToolError(ERROR_CODES.LIMIT, { reason: 'limit_channels' })
  }
  entry.channels++
  let released = false
  let reported = false
  const release = outcome => {
    if (!reported && (outcome === 'ok' || outcome === 'timeout')) {
      reported = true
      if (outcome === 'timeout') noteTimeout(serverId, entry)
      else entry.timeouts = 0
    }
    if (released) return
    released = true
    entry.channels--
  }
  if (pool.get(serverId) === entry) scheduleIdle(serverId, entry)
  let channel
  try {
    channel = await requestChannel(serverId, entry, options.signal)
  } catch (err) {
    release()
    throw err
  }
  channel.once('close', () => release())
  return { channel, release }
}

/**
 * SFTP channels open or being opened on the pooled connection for
 * `serverId`; 0 without a connection. A count only, for tests and
 * diagnostics.
 * @param {string} serverId
 */
export function channelsInUse(serverId) {
  return pool.get(serverId)?.channels ?? 0
}

export function closeAll() {
  for (const [id, entry] of pool) drop(id, entry)
}
