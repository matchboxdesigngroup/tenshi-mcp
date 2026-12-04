// Credential-line redaction, applied in this process to every piece of file
// or log content before a tool returns it. A line that looks like it carries
// a credential is replaced as a whole by REDACTED_LINE. Tools classify every
// line on its full text before filtering, selecting or cutting anything, so
// neither a filter nor a byte cap chosen by the caller changes which lines
// are redacted (see src/tools/read-file.js and src/tools/read-log.js).
//
// The rules are deliberately broad: a false positive hides a harmless line, a
// false negative leaks a secret. They are heuristics and do not recognise
// every secret format; the path policy (src/policy/paths.js) keeps the files
// that hold credentials out of reach in the first place. Every rule is linear
// in the line length (bounded quantifiers, no nested repetition), so a
// hostile line cannot make redaction slow.
//
// Only the number of redacted lines leaves this module with the content; the
// redacted text is never logged or returned.

export const REDACTED_LINE = '[redacted credential line]'

const KEYWORDS =
  'pass(?:word|wd|phrase|code)?|pwd|secret|token|api[-_]?key|apikey|access[-_]?key|private[-_]?key|' +
  'client[-_]?secret|authorization|auth[-_]?(?:key|salt|token)|salt|credential|cookie|signature|nonce|' +
  'sess(?:ion)?[-_]?id|db[-_]?user(?:name)?|account[-_]?key|sharedaccesskey|[a-z0-9][-_]key'

// A credential-like name followed by an assignment: `NAME', '...'`,
// `"name": "..."`, `name=...`, `$a['name'] = ...`, `["name"]=>`, `Name: ...`.
// Up to three closing quotes or brackets may sit between name and operator.
// A tab also separates a name from its value (tab-separated exports).
const ASSIGNMENT = new RegExp(`(?:${KEYWORDS})[\\w.-]{0,64}?['"\`\\])}]{0,3}(?:\\s{0,8}(?:=>|:=|[=:,])|\t)`, 'i')
// PHP serialized data (options, transients, plugin settings): s:8:"password";s:10:"...";
const SERIALIZED = new RegExp(`s:\\d{1,6}:"[^"]{0,64}?(?:${KEYWORDS})[^"]{0,64}";`, 'i')

// What may follow an assignment whose value is on the next line(s): an
// opening quote or bracket, a YAML block indicator, a line continuation.
const VALUE_FOLLOWS = /^\s{0,64}(?:['"`(\[{]\s{0,8})?(?:[|>][-+0-9]{0,3}\s{0,8})?(?:\\\s{0,8})?$/
const BLOCK_SCALAR = /[|>][-+0-9]{0,3}\s{0,8}$/

const XML_ELEMENT = new RegExp(`<\\s{0,8}[\\w:.-]{0,40}?(?:${KEYWORDS})[\\w:.-]{0,40}(?:\\s[^<>]{0,512})?>`, 'i')
const XML_CLOSING = new RegExp(`<\\/\\s{0,8}[\\w:.-]{0,40}?(?:${KEYWORDS})[\\w:.-]{0,40}\\s{0,8}>`, 'i')
// Database connections whose credentials are positional arguments:
// mysqli_connect('host', 'user', 'secret'), new PDO($dsn, 'user', 'secret'), new wpdb(...).
// An empty argument list (the function name in a PHP warning) is not a call with credentials.
const POSITIONAL_CREDENTIALS = /(?:\b(?:mysqli?_(?:real_)?connect|mysql_pconnect|pg_p?connect|new\s{1,8}\\?(?:PDO|mysqli|wpdb))|->\s{0,8}real_connect|\bPDO::connect)\s{0,8}\((?!\s{0,8}\))/i
// PuTTY key files: the number of private key lines follows this header.
const PRIVATE_LINES = /^\s{0,8}Private-Lines:\s{0,8}(\d{1,3})\s{0,8}$/i
const CLI_PASSWORD_COMMAND = /\b(?:mysql\w{0,16}|mariadb\w{0,16}|sshpass)\b/i
const CLI_USER_COMMAND = /\b(?:curl|wget)\b/i

/** Rules that look at one line. Each is a function, so a rule may combine linear tests. */
const RULES = [
  line => ASSIGNMENT.test(line),
  line => SERIALIZED.test(line),
  // Credential-like query-string parameters: ?key=..., &sig=..., &code=..., ?pw=...
  line => /[?&;][\w.-]{0,64}?(?:key|token|sig|signature|secret|pass|pwd|pw|auth|nonce|code|hash|session|sid)[\w.-]{0,32}=[^&\s#]/i.test(line),
  // Any user information in a URL (see urlUserInfo)
  line => urlUserInfo(line),
  // User information without a scheme: user:password@host, where the host is a
  // name that starts with a letter or a dotted IPv4 address (not mailto: or sip:
  // links, not font parameters such as family=Name:wght@400)
  line => /(?:^|[\s'"(=,])(?!(?:mailto|sips?):)[\w.+-]{1,64}:[^\s@:/'"<>]{1,256}@(?:[a-z][a-z0-9-]{0,62}(?:\.[a-z0-9-]{1,63}){0,8}|\d{1,3}(?:\.\d{1,3}){3})\b/i.test(line),
  // Webhook URLs whose path is the secret
  line => /\b(?:hooks\.slack\.com\/(?:services|workflows|triggers)\/|discord(?:app)?\.com\/api\/webhooks\/|[\w-]{1,63}\.webhook\.office\.com\/|outlook\.office\.com\/webhook\/|hooks\.zapier\.com\/hooks\/|api\.telegram\.org\/bot)/i.test(line),
  // WordPress and WooCommerce authentication cookies (name_<hash> => user|expiry|token|hmac)
  line => /\b(?:wordpress_logged_in|wordpress_sec|wp_woocommerce_session|wordpress)_[0-9a-f]{16,}/i.test(line),
  line => POSITIONAL_CREDENTIALS.test(line),
  // HTTP authorization values
  line => /\b(?:bearer|basic|digest)\s{1,8}[A-Za-z0-9._~+/=-]{6,}/i.test(line),
  // Cloud access key ids
  line => /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[A-Z0-9]{12,}/.test(line),
  // JSON web tokens (header and payload are enough)
  line => /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}/.test(line),
  // Well-known token prefixes
  line => /\b(?:gh[pousr]_[A-Za-z0-9]{8,}|github_pat_\w{8,}|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,}|whsec_[A-Za-z0-9]{8,}|xox[abprse]-[A-Za-z0-9-]{8,}|xapp-[A-Za-z0-9-]{8,}|AIza[0-9A-Za-z_-]{16,}|glpat-[A-Za-z0-9_-]{8,}|npm_[A-Za-z0-9]{16,}|ya29\.[A-Za-z0-9_-]{8,}|SG\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|hf_[A-Za-z0-9]{16,}|shp(?:at|ss|ca|pa)_[A-Fa-f0-9]{16,}|key-[0-9a-f]{32})/.test(line),
  // Credential-like XML or HTML elements: <Password>, <api_key>, <db:secret ...>, </Password>
  line => XML_ELEMENT.test(line) || XML_CLOSING.test(line),
  // Password options on a command line: --password value, mysql -pvalue, sshpass -p value
  line => /\s--?(?:password|passwd|pass|pwd)(?:\s{1,8}|=)\S/i.test(line),
  line => CLI_PASSWORD_COMMAND.test(line) && /\s-p[^\s-]|\bsshpass\s{1,8}-p\s{0,8}\S/i.test(line),
  line => /\bredis-cli\b/i.test(line) && /\s(?:-a|--pass)\s{1,8}\S/.test(line),
  line => CLI_USER_COMMAND.test(line) && /\s(?:-u|--user)\s{0,8}[^\s:]{1,256}:\S/.test(line),
  // Prose: "the password is ...", "passcode was ..."
  line => /\b(?:password|passphrase|passcode)\b[^\S\n]{1,8}(?:is|was|set to|reset to|changed to|=|:)[^\S\n]{1,8}\S/i.test(line),
  line => /\bset[^\S\n]{1,8}(?:password|passphrase|passcode)\b[^\S\n]{1,8}\S/i.test(line),
  // Private key armour lines
  line => /-----(?:BEGIN|END) [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/i.test(line),
  // A line that is only base64 with mixed case and digits, as in a key body
  line => /^(?=[^A-Z]*[A-Z])(?=[^a-z]*[a-z])(?=[^0-9]*[0-9])\s*[A-Za-z0-9+/]{40,}={0,2}\s*$/.test(line)
]

const WHITESPACE = /\s/
const SCHEME_CHAR = /[a-z0-9+.-]/i
const LETTER = /[a-z]/i
const PORT = /^\d{1,5}(?:[/?#\s]|$)/

/**
 * True when a URL in the line carries user information: scheme://user:password@,
 * scheme://:password@, scheme://token@, and a password that contains a slash
 * (scheme://user:pa/ss@). An @ later in the path (package@version, /@handle,
 * host:port/@path) is not user information.
 *
 * Written as one pass instead of a regular expression: a pattern that scans
 * ahead from every scheme-like position costs its look-ahead once per
 * position. Here the next stop character after every index is computed once,
 * right to left, so each "://" costs a bounded look-back (the scheme, at most
 * 21 characters) and constant work, and the whole line is linear.
 * @param {string} line
 */
function urlUserInfo(line) {
  let k = line.indexOf('://')
  if (k === -1) return false
  const n = line.length
  // Three arrays of the line's length (about 12 bytes per character), only for
  // lines with "://"; read_log and read_file bound the text a call classifies.
  // First index at or after i of: whitespace, '/' or '@' (user part);
  // whitespace, '/', '@' or ':' (user name); whitespace or '@' (password).
  const toUser = new Int32Array(n + 1)
  const toName = new Int32Array(n + 1)
  const toAt = new Int32Array(n + 1)
  toUser[n] = toName[n] = toAt[n] = n
  for (let i = n - 1; i >= 0; i--) {
    const c = line[i]
    const stop = c === '@' || WHITESPACE.test(c)
    toAt[i] = stop ? i : toAt[i + 1]
    toUser[i] = stop || c === '/' ? i : toUser[i + 1]
    toName[i] = stop || c === '/' || c === ':' ? i : toName[i + 1]
  }
  for (; k !== -1; k = line.indexOf('://', k + 1)) {
    // A scheme: a letter and up to 20 scheme characters right before "://".
    let scheme = false
    for (let j = k - 1; j >= 0 && j >= k - 21 && SCHEME_CHAR.test(line[j]); j--) {
      if (LETTER.test(line[j])) { scheme = true; break }
    }
    if (!scheme) continue
    const start = k + 3
    if (start >= n) break
    // scheme://user@ or scheme://user:password@ with no slash before the @
    const user = toUser[start]
    if (user < n && line[user] === '@' && user > start && user - start <= 512) return true
    // scheme://user:pa/ss@, unless the colon starts a port (host:8443/@path)
    const colon = toName[start]
    if (colon < n && line[colon] === ':' && colon - start <= 256 && !PORT.test(line.slice(colon + 1, colon + 7))) {
      const at = toAt[colon + 1]
      if (at < n && line[at] === '@' && at > colon + 1 && at - colon - 1 <= 512) return true
    }
  }
  return false
}

const BLOCK_BEGIN = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/i
const BLOCK_END = /-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/i

function indentOf(line) {
  const m = /^[ \t]*/.exec(line)
  return m[0].length
}

/** Lines a multi-line value may span before the rules stop following it. */
export const MAX_VALUE_LINES = 16

const HEX = '0123456789abcdef'

/** One round of percent-decoding (%XX only; anything else is kept). Linear. */
function percentDecode(line) {
  let out = ''
  for (let i = 0; i < line.length; i++) {
    const c = line[i]
    if (c === '%' && i + 2 < line.length) {
      const hi = HEX.indexOf(line[i + 1].toLowerCase())
      const lo = HEX.indexOf(line[i + 2].toLowerCase())
      if (hi !== -1 && lo !== -1) {
        out += String.fromCharCode(hi * 16 + lo)
        i += 2
        continue
      }
    }
    out += c
  }
  return out
}

/** JSON and JavaScript \uXXXX escapes decoded. Linear. */
function unicodeUnescape(line) {
  return line.replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
}

/**
 * The forms of a line the rules look at: the line itself and, when it has
 * them, its percent-decoded forms (an access log's redirect_to=...%3Ftoken%3D...,
 * decoded up to three times), its \uXXXX-decoded form and its form without NUL
 * characters (UTF-16 text read as UTF-8). A line is redacted when any form
 * matches a rule.
 * @param {string} line
 */
function formsOf(line) {
  const forms = [line]
  if (line.includes('%')) {
    const once = percentDecode(line)
    if (once !== line) {
      forms.push(once)
      let decoded = once
      for (let round = 2; round <= 3; round++) {
        const next = percentDecode(decoded)
        if (next === decoded) break
        forms.push(next)
        decoded = next
      }
    }
  }
  if (line.includes('\\u')) forms.push(unicodeUnescape(line))
  if (line.includes('\0')) forms.push(line.replaceAll('\0', ''))
  return forms
}

/**
 * A value that continues on the lines after `line`, or null:
 *   - an assignment with nothing after the operator (or only an opening
 *     quote or bracket): the next non-blank line, or for a YAML block scalar
 *     every line indented deeper than the key;
 *   - an assignment whose quoted value is not closed on the line: every line
 *     up to the one that closes the quote;
 *   - a credential XML element not closed on the line: every line up to the
 *     closing tag;
 *   - a positional-credentials call whose argument list is not closed on the
 *     line: every line up to the closing parenthesis;
 *   - a PuTTY Private-Lines header: that many lines (at most 64).
 * A quoted string, an XML element or a call stops after MAX_VALUE_LINES
 * lines; a YAML block scalar runs to the first line not indented deeper.
 * @param {string} line
 */
function continuationAfter(line) {
  const lines = PRIVATE_LINES.exec(line)
  if (lines) return { kind: 'count', left: Math.min(Number(lines[1]), 64) }
  const assignment = ASSIGNMENT.exec(line)
  if (assignment) {
    const rest = line.slice(assignment.index + assignment[0].length)
    if (VALUE_FOLLOWS.test(rest)) {
      return BLOCK_SCALAR.test(rest) ? { kind: 'block', indent: indentOf(line) } : { kind: 'next' }
    }
    const quoted = /^\s{0,64}(['"`])/.exec(rest)
    if (quoted && !rest.slice(quoted[0].length).includes(quoted[1])) {
      return { kind: 'until', close: quoted[1], left: MAX_VALUE_LINES }
    }
  }
  const element = XML_ELEMENT.exec(line)
  if (element && !line.slice(element.index + element[0].length).includes('</')) {
    return { kind: 'until', close: '</', left: MAX_VALUE_LINES }
  }
  const call = POSITIONAL_CREDENTIALS.exec(line)
  if (call && !line.slice(call.index + call[0].length).includes(')')) {
    return { kind: 'until', close: ')', left: MAX_VALUE_LINES }
  }
  return null
}

/**
 * Redact credential lines. Beyond the single-line rules:
 *   - lines inside a private key block (from its BEGIN line to its END line,
 *     or to the end when the END line is missing) are redacted;
 *   - an END line with no BEGIN before it in the text (a log window that
 *     starts inside a key block) redacts every line above it as well;
 *   - a value that is not on its key's line (see continuationAfter) is
 *     redacted on the lines it spans;
 *   - a credential closing tag (</Password>) also redacts the non-blank line
 *     before it, which holds the value when the text starts inside the element.
 *
 * @param {readonly string[]} lines lines without their line terminators
 * @returns {{ lines: string[], redacted: boolean[], count: number }}
 */
export function redactLines(lines) {
  const redacted = new Array(lines.length).fill(false)
  let inKeyBlock = false
  let sawBegin = false
  /** @type {null | { kind: 'next' } | { kind: 'block', indent: number } | { kind: 'until', close: string, left: number } | { kind: 'count', left: number }} */
  let continuation = null
  let lastNonBlank = -1

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    let hide = false

    if (continuation) {
      switch (continuation.kind) {
        case 'block':
          if (line.trim() === '' || indentOf(line) > continuation.indent) hide = true
          else continuation = null
          break
        case 'next':
          if (line.trim() !== '') {
            hide = true
            continuation = null
          }
          break
        case 'until':
          hide = true
          if (line.includes(continuation.close) || --continuation.left === 0) continuation = null
          break
        case 'count':
          hide = true
          if (--continuation.left === 0) continuation = null
          break
      }
    }

    if (inKeyBlock) {
      hide = true
      if (BLOCK_END.test(line)) inKeyBlock = false
    } else if (BLOCK_BEGIN.test(line)) {
      hide = true
      sawBegin = true
      inKeyBlock = !BLOCK_END.test(line.slice(line.search(BLOCK_BEGIN) + 1))
    } else if (BLOCK_END.test(line)) {
      hide = true
      if (!sawBegin) for (let j = 0; j < i; j++) redacted[j] = true
    }

    const forms = formsOf(line)
    if (!hide && forms.some(form => RULES.some(rule => rule(form)))) hide = true
    // A closing tag without its opening tag on the line: the value is above it.
    if (lastNonBlank !== -1 && forms.some(form => XML_CLOSING.test(form) && !XML_ELEMENT.test(form))) redacted[lastNonBlank] = true

    // A line that continues a value does not start another one.
    if (!continuation) {
      for (const form of forms) {
        continuation = continuationAfter(form)
        if (continuation) break
      }
    }

    redacted[i] = redacted[i] || hide
    if (line.trim() !== '') lastNonBlank = i
  }

  const out = lines.map((line, i) => (redacted[i] ? REDACTED_LINE : line))
  return { lines: out, redacted, count: redacted.filter(Boolean).length }
}

/**
 * Redact credential lines in a text, keeping its line terminators (`\n` and
 * `\r\n`) as they were.
 * @param {string} text
 * @returns {{ text: string, count: number }}
 */
export function redactText(text) {
  const raw = text.split('\n')
  const bodies = raw.map(l => (l.endsWith('\r') ? l.slice(0, -1) : l))
  const { lines, count } = redactLines(bodies)
  const joined = lines.map((l, i) => (raw[i].endsWith('\r') ? l + '\r' : l)).join('\n')
  return { text: joined, count }
}
