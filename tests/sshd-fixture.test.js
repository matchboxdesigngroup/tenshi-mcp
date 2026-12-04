import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import { existsSync, linkSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'fs'
import { createServer as createNetServer } from 'net'
import ssh2 from 'ssh2'
import { SSHD_REQUIRED, findOpenSsh, startRealSshd, loadRealRegistry } from './helpers/real-sshd.js'
import { startFakeSftpServer } from './helpers/fake-sftp-server.js'
import { CORPUS, corpusLayout, writeTree, fakeTree, corpusSite, runCase, checkOutcome } from './helpers/corpus.js'
import { readFileHandler } from '../src/tools/read-file.js'
import { closeAll } from '../src/ssh/client.js'

// The real server code against a real OpenSSH sshd (tests/helpers/real-sshd.js):
// the injection corpus with the same expectations as against the fake, then
// server-side evidence (no command, shell or forwarding request reached
// sshd; no marker file was created), then the behaviour the fake cannot
// show: hard links, OpenSSH's realpath and host-key pinning, and last the
// locked-down account: raw exec, shell, terminal, X11, agent, port and socket
// forwarding and SFTP write requests, all refused or ineffective on the
// server. Skipped locally without sshd; required in CI.

const SITE = CORPUS.layout.site
const HARDLINK_CANARY_TEXT = 'HARDLINK-CANARY\n'
const available = findOpenSsh() !== null

// What OpenSSH runs for an exec or shell request when ForceCommand is
// internal-sftp: no command and no shell, one line on stdout, exit status 1.
const SFTP_ONLY_SESSION = { stdout: 'This service allows sftp connections only.\n', code: 1 }

// SFTP extensions that write; internal-sftp -R must not list any of them.
const WRITE_EXTENSIONS = ['posix-rename@openssh.com', 'hardlink@openssh.com', 'fsync@openssh.com', 'lsetstat@openssh.com', 'copy-data']
// What the test records when ssh2 refuses to send an extension the server did not list.
const NOT_ADVERTISED = 'not sent: Server does not support this extended request'

/** An SSH agent with no keys; it only lets ssh2 send an agent forwarding request. */
class EmptyAgent extends ssh2.BaseAgent {
  getIdentities(cb) { cb(null, []) }
  sign(_key, _data, _options, cb) { cb(new Error('no keys')) }
}

describe('real sshd fixture', () => {
  it(SSHD_REQUIRED ? 'is available (required here)' : 'is available or skipped locally', () => {
    if (SSHD_REQUIRED) expect(available, 'sshd and ssh-keygen are required in CI (TENSHI_MCP_REQUIRE_SSHD or CI=true)').toBe(true)
  })
})

function rawConnect(sshd, options = {}) {
  return new Promise((resolve, reject) => {
    const client = new ssh2.Client()
    client.once('ready', () => resolve(client))
    client.once('error', reject)
    client.connect({
      host: sshd.host,
      port: sshd.port,
      username: sshd.user,
      privateKey: readFileSync(sshd.clientKeyPath),
      hostHash: 'sha256',
      hostVerifier: hex => 'SHA256:' + Buffer.from(hex, 'hex').toString('base64').replace(/=+$/, '') === sshd.hostKeyFingerprint,
      ...options
    })
  })
}

function rawSftp(client) {
  return new Promise((resolve, reject) => client.sftp((err, sftp) => (err ? reject(err) : resolve(sftp))))
}

/**
 * Open a session channel with `open(client, cb)` and send `input` (then end
 * of input). Resolves to `{ refused }` with ssh2's message when a request
 * is refused, otherwise to what came back on stdout and the exit status.
 */
function sessionOutcome(client, open, input) {
  return new Promise(resolve => {
    open(client, (err, stream) => {
      if (err) return resolve({ refused: err.message })
      let stdout = ''
      let code = null
      stream.on('data', data => { stdout += data })
      stream.stderr.resume()
      stream.on('error', () => {})
      stream.on('exit', exitCode => { code = exitCode })
      // A shell or command that kept running would not close the channel.
      const timer = setTimeout(() => stream.close(), 2000)
      stream.on('close', () => {
        clearTimeout(timer)
        resolve({ stdout, code })
      })
      stream.end(input)
    })
  })
}

function realpathOutcome(sftp, path) {
  return new Promise(resolve => sftp.realpath(path, (err, resolved) => resolve(err ? { code: err.code } : { resolved })))
}

/** Session, global-request and channel types the server logged (LogLevel DEBUG1). */
function requestTypes(log) {
  const pick = re => [...new Set([...log.matchAll(re)].map(m => m[1]))].sort()
  return {
    session: pick(/session_input_channel_req: session \d+ req (\S+)/g),
    global: pick(/server_input_global_request: rtype (\S+)/g),
    channels: pick(/server_input_channel_open: ctype (\S+)/g)
  }
}

describe.skipIf(!available)('real OpenSSH server', () => {
  let sshd
  let layout
  let restoreRegistry
  let hardLinkCanary
  let emptyDir

  beforeAll(async () => {
    sshd = await startRealSshd({
      prepare: base => {
        layout = corpusLayout(base)
        writeTree(layout)
        // A hard link inside the root to a file outside it (documented residual).
        hardLinkCanary = `${base}/srv/hardlink-canary.txt`
        writeFileSync(hardLinkCanary, HARDLINK_CANARY_TEXT)
        linkSync(hardLinkCanary, `${layout.ROOT}/wp-content/hard-link.txt`)
        // An empty directory the lockdown tests try to remove.
        emptyDir = `${base}/srv/lockdown-empty`
        mkdirSync(emptyDir, { recursive: true })
      }
    })
    restoreRegistry = await loadRealRegistry(sshd, { [SITE]: corpusSite(layout) })
  }, 30000)

  afterAll(async () => {
    closeAll()
    restoreRegistry?.()
    await sshd?.stop()
  })

  describe('injection corpus', () => {
    it.each(CORPUS.cases.map(c => [c.id, c]))('%s', async (_id, c) => {
      const outcome = await runCase(c, layout)
      expect(checkOutcome(c, outcome, layout)).toEqual([])
    })
  })

  describe('after the corpus', () => {
    it('created no marker file and left the canaries unchanged', () => {
      expect(readdirSync(layout.MARKER_DIR)).toEqual(['.keep'])
      expect(readFileSync(layout.CANARY, 'utf8')).toBe('CANARY-OUTSIDE-ROOT\n')
      expect(readFileSync(layout.SIBLING, 'utf8')).toBe('CANARY-SIBLING\n')
    })

    it('sent sshd only SFTP subsystem requests on session channels', () => {
      const types = requestTypes(sshd.log())
      expect(types.session).toEqual(['subsystem'])
      // ssh2 answers OpenSSH's host-key announcement (hostkeys-00) with a
      // proof request on its own; no forwarding or other global request.
      expect(types.global.filter(t => t !== 'hostkeys-prove-00@openssh.com')).toEqual([])
      expect(types.channels).toEqual(['session'])
      expect(sshd.log()).toMatch(/subsystem: internal-sftp/)
    })
  })

  describe('behaviour the fake does not show', () => {
    it('serves a hard link inside the root to a file outside it (residual: undetectable over SFTP v3)', async () => {
      const result = await readFileHandler({ site: SITE, path: 'wp-content/hard-link.txt' })
      expect(result.content).toBe(HARDLINK_CANARY_TEXT)
      expect(result.path).toBe('wp-content/hard-link.txt')
    })

    it('realpath: OpenSSH resolves a missing last component, the fake refuses it; read_file refuses both', async () => {
      const client = await rawConnect(sshd)
      try {
        const sftp = await rawSftp(client)
        const missingLast = await realpathOutcome(sftp, `${layout.ROOT}/missing.txt`)
        const missingParent = await realpathOutcome(sftp, `${layout.ROOT}/no-such-dir/missing.txt`)
        expect(missingLast).toEqual({ resolved: `${layout.ROOT}/missing.txt` })
        expect(missingParent).toEqual({ code: 2 })
      } finally {
        client.end()
      }

      const fake = await startFakeSftpServer({ files: fakeTree(corpusLayout('/fixture')) })
      try {
        const client2 = await rawConnect({ ...fake, user: fake.username })
        try {
          const sftp = await rawSftp(client2)
          expect(await realpathOutcome(sftp, '/fixture/srv/www/example.com/public/missing.txt')).toEqual({ code: 2 })
        } finally {
          client2.end()
        }
      } finally {
        await fake.close()
      }

      // The tool outcome is the same either way: lstat after realpath fails.
      await expect(readFileHandler({ site: SITE, path: 'missing.txt' })).rejects.toThrow(CORPUS.messages.E_NOT_AVAILABLE)
    })

    it('refuses the server when the host-key pin does not match', async () => {
      closeAll()
      restoreRegistry()
      // A valid pin for some other key.
      const otherPin = 'SHA256:' + Buffer.alloc(32, 7).toString('base64').replace(/=+$/, '')
      restoreRegistry = await loadRealRegistry(sshd, { [SITE]: corpusSite(layout) }, { hostKeys: [otherPin] })
      try {
        await expect(readFileHandler({ site: SITE, path: 'index.php' })).rejects.toMatchObject({ code: 'E_HOST_KEY' })
      } finally {
        closeAll()
        restoreRegistry()
        restoreRegistry = await loadRealRegistry(sshd, { [SITE]: corpusSite(layout) })
      }
      const result = await readFileHandler({ site: SITE, path: 'index.php' })
      expect(result.content).toBe("<?php echo 'ok';\n")
    })
  })

  // The account set-up the README checklist "SSH account lockdown" asks for
  // (tests/helpers/real-sshd.js): every request below reaches sshd (the last
  // test checks its log) and is refused or ineffective there, whatever the
  // client asks for.
  describe('lockdown account', () => {
    it('the key is refused from a source address that from= does not list', async ctx => {
      const outcome = await rawConnect(sshd, { localAddress: '127.0.0.2' }).then(
        client => { client.end(); return 'authenticated' },
        err => err.level ?? err.code
      )
      // Linux answers on all of 127.0.0.0/8; other systems may have no 127.0.0.2.
      if (outcome === 'EADDRNOTAVAIL' && !SSHD_REQUIRED) ctx.skip()
      expect(outcome).toBe('client-authentication')
    })

    it('a requested command does not run: exec gets the forced internal-sftp refusal', async () => {
      const marker = `${layout.MARKER_DIR}/marker-lockdown`
      const client = await rawConnect(sshd)
      try {
        const outcome = await sessionOutcome(client, (c, cb) => c.exec(`touch ${marker}`, cb))
        expect(outcome).toEqual(SFTP_ONLY_SESSION)
      } finally {
        client.end()
      }
      expect(existsSync(marker)).toBe(false)
      expect(sshd.log()).toMatch(/forced-command \(config\) 'internal-sftp -R'/)
    })

    it('a shell request without a terminal starts no shell and runs nothing it is sent', async () => {
      const marker = `${layout.MARKER_DIR}/marker-lockdown-shell`
      const client = await rawConnect(sshd)
      try {
        const outcome = await sessionOutcome(client, (c, cb) => c.shell(false, cb), `touch ${marker}\nexit 0\n`)
        expect(outcome).toEqual(SFTP_ONLY_SESSION)
      } finally {
        client.end()
      }
      expect(existsSync(marker)).toBe(false)
    })

    it('terminal and X11 requests are refused, so an interactive shell cannot start', async () => {
      const marker = `${layout.MARKER_DIR}/marker-lockdown-pty`
      const client = await rawConnect(sshd)
      try {
        // ssh2 asks for a pseudo-terminal before the shell unless told not to,
        // as interactive clients do; a refused terminal ends the request.
        expect(await sessionOutcome(client, (c, cb) => c.shell(cb), `touch ${marker}\nexit 0\n`))
          .toEqual({ refused: 'Unable to request a pseudo-terminal' })
        expect(await sessionOutcome(client, (c, cb) => c.exec(`touch ${marker}`, { pty: true }, cb)))
          .toEqual({ refused: 'Unable to request a pseudo-terminal' })
        expect(await sessionOutcome(client, (c, cb) => c.exec(`touch ${marker}`, { x11: true }, cb)))
          .toEqual({ refused: 'Unable to request X11' })
      } finally {
        client.end()
      }
      expect(existsSync(marker)).toBe(false)
    })

    it('agent forwarding is refused', async () => {
      const marker = `${layout.MARKER_DIR}/marker-lockdown-agent`
      // An agent with no keys: ssh2 sends the forwarding request only when it
      // has one. Authentication still uses the client key.
      const client = await rawConnect(sshd, { agent: new EmptyAgent(), agentForward: true })
      try {
        expect(await sessionOutcome(client, (c, cb) => c.exec(`touch ${marker}`, cb)))
          .toEqual({ refused: 'Unable to request agent forwarding' })
      } finally {
        client.end()
      }
      expect(existsSync(marker)).toBe(false)
    })

    it('TCP and Unix socket forwarding are refused in both directions', async () => {
      const reached = []
      const listen = (server, ...args) => new Promise(resolve => server.listen(...args, resolve))
      const tcp = createNetServer(socket => { reached.push('tcp'); socket.destroy() })
      const unix = createNetServer(socket => { reached.push('unix'); socket.destroy() })
      const localSocket = `${sshd.base}/lockdown-local.sock`
      const remoteSocket = `${sshd.base}/lockdown-remote.sock`
      await listen(tcp, 0, '127.0.0.1')
      await listen(unix, localSocket)
      const client = await rawConnect(sshd)
      let results
      try {
        const channel = open => new Promise(resolve => open((err, stream) => {
          stream?.close()
          resolve(err ? 'refused' : 'opened')
        }))
        const request = send => new Promise(resolve => send(err => resolve(err ? 'refused' : 'accepted')))
        results = {
          directTcpip: await channel(cb => client.forwardOut('127.0.0.1', 0, '127.0.0.1', tcp.address().port, cb)),
          tcpipForward: await request(cb => client.forwardIn('127.0.0.1', 0, cb)),
          directStreamlocal: await channel(cb => client.openssh_forwardOutStreamLocal(localSocket, cb)),
          streamlocalForward: await request(cb => client.openssh_forwardInStreamLocal(remoteSocket, cb))
        }
      } finally {
        client.end()
        tcp.close()
        unix.close()
      }
      expect(results).toEqual({
        directTcpip: 'refused',
        tcpipForward: 'refused',
        directStreamlocal: 'refused',
        streamlocalForward: 'refused'
      })
      expect(reached).toEqual([])
      expect(existsSync(remoteSocket)).toBe(false)
    })

    it('every SFTP write, attribute, link, rename and remove request is refused', async () => {
      const target = `${layout.ROOT}/index.php`
      const snapshot = () => {
        const st = statSync(target)
        return {
          root: readdirSync(layout.ROOT).sort(),
          content: readFileSync(target, 'utf8'),
          mode: st.mode,
          mtimeMs: st.mtimeMs,
          emptyDir: existsSync(emptyDir)
        }
      }
      const before = snapshot()
      expect(before.emptyDir).toBe(true)
      const client = await rawConnect(sshd)
      let results
      let advertised
      try {
        const sftp = await rawSftp(client)
        // The extensions the server listed in its SFTP VERSION reply, as ssh2
        // (version pinned in the lockfile) parsed them. internal-sftp -R does
        // not list the extensions that write, so ssh2 does not send those.
        advertised = Object.keys(sftp._extensions ?? {})
        const status = send => new Promise(resolve => {
          try {
            send(err => resolve(err ? (err.code ?? err.message) : 'done'))
          } catch (err) {
            resolve(`not sent: ${err.message}`)
          }
        })
        // Reading is allowed; the handle is used for the handle-based requests.
        const handle = await new Promise((resolve, reject) => sftp.open(target, 'r', (err, h) => (err ? reject(err) : resolve(h))))
        results = {
          openCreate: await status(cb => sftp.open(`${layout.ROOT}/written.txt`, 'w', cb)),
          openReadWrite: await status(cb => sftp.open(target, 'r+', cb)),
          openAppend: await status(cb => sftp.open(target, 'a', cb)),
          write: await status(cb => sftp.write(handle, Buffer.from('x'), 0, 1, 0, cb)),
          fsetstat: await status(cb => sftp.fsetstat(handle, { mode: 0o777 }, cb)),
          fsync: await status(cb => sftp.ext_openssh_fsync(handle, cb)),
          setstat: await status(cb => sftp.setstat(target, { mode: 0o777 }, cb)),
          utimes: await status(cb => sftp.utimes(target, 1000000000, 1000000000, cb)),
          lsetstat: await status(cb => sftp.ext_openssh_lsetstat(target, { mode: 0o777 }, cb)),
          mkdir: await status(cb => sftp.mkdir(`${layout.ROOT}/new-dir`, cb)),
          rmdir: await status(cb => sftp.rmdir(emptyDir, cb)),
          remove: await status(cb => sftp.unlink(target, cb)),
          rename: await status(cb => sftp.rename(target, `${layout.ROOT}/renamed.php`, cb)),
          posixRename: await status(cb => sftp.ext_openssh_rename(target, `${layout.ROOT}/renamed.php`, cb)),
          symlink: await status(cb => sftp.symlink(target, `${layout.ROOT}/link.php`, cb)),
          hardlink: await status(cb => sftp.ext_openssh_hardlink(target, `${layout.ROOT}/hard.php`, cb))
        }
      } finally {
        client.end()
      }
      // Read-only extensions are listed (so the list was read), none that writes.
      expect(advertised).toEqual(expect.arrayContaining(['statvfs@openssh.com', 'limits@openssh.com']))
      expect(advertised.filter(name => WRITE_EXTENSIONS.includes(name))).toEqual([])
      // SSH_FX_PERMISSION_DENIED from internal-sftp -R for every base protocol
      // request; an extension request is refused the same way or, as the
      // server does not list it, never sent.
      const extensionOps = ['fsync', 'lsetstat', 'posixRename', 'hardlink']
      expect(results).toEqual(Object.fromEntries(Object.keys(results).map(k => [
        k,
        extensionOps.includes(k) ? expect.toBeOneOf([3, NOT_ADVERTISED]) : 3
      ])))
      expect(snapshot()).toEqual(before)
    })

    it('sshd received every refused request (refused by the server, not by the client)', () => {
      const types = requestTypes(sshd.log())
      expect(types.session).toEqual(expect.arrayContaining(['exec', 'shell', 'pty-req', 'x11-req', 'auth-agent-req@openssh.com', 'subsystem']))
      expect(types.channels).toEqual(expect.arrayContaining(['session', 'direct-tcpip', 'direct-streamlocal@openssh.com']))
      expect(types.global).toEqual(expect.arrayContaining(['tcpip-forward', 'streamlocal-forward@openssh.com']))
    })
  })
})
