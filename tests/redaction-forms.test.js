import { describe, it, expect } from 'vitest'
import { redactLines, REDACTED_LINE, MAX_VALUE_LINES } from '../src/policy/redact.js'
import { selectFromTail, selectLines, LOOK_BEHIND_BYTES } from '../src/tools/read-log.js'

// More credential forms seen in WordPress files and logs. Synthetic values
// only; every one contains the marker Zq7, and URL- or token-like values are
// assembled at run time.
const join = (...p) => p.join('')
const MARK = 'Zq7'

describe('credential redaction: more single-line forms', () => {
  const lines = [
    ['PHP serialized array', 'a:2:{s:4:"user";s:5:"admin";s:8:"password";s:9:"Zq7SERIAL";}'],
    ['PHP serialized key with a suffix', 's:6:"apiKey";s:12:"Zq7SERIALKEY";'],
    ['a logged-in cookie in print_r output', join('    [wordpress_logged_in_', '0123456789abcdef0123456789abcdef', '] => admin|1700000000|Zq7tok|hmac')],
    ['a secure auth cookie', join('[wordpress_sec_', '0123456789abcdef0123456789abcdef', '] => admin|1|Zq7|h')],
    ['a store session cookie', join('wp_woocommerce_session_', '0123456789abcdef0123456789abcdef', '=1||Zq7')],
    ['positional database credentials', "$link = mysqli_connect('db.example.com', 'example', 'Zq7POS', 'wp');"],
    ['a PDO connection', "$pdo = new PDO($dsn, 'example', 'Zq7POS');"],
    ['a PDO connect call', "$pdo = PDO::connect($dsn, 'example', 'Zq7POS');"],
    ['a mysqli method connection', "$mysqli->real_connect('db.example.com', 'example', 'Zq7POS', 'wp');"],
    ['a wpdb connection', "$db = new wpdb('example', 'Zq7POS', 'wp', 'localhost');"],
    ['a chat webhook URL', join('notify https://hooks.', 'slack.com/services/', 'T000/B000/Zq7HOOK')],
    ['another chat webhook URL', join('post https://discord.com/api/', 'webhooks/1/Zq7HOOK')],
    ['a percent-encoded nested token', 'GET /wp-login.php?redirect_to=https%3A%2F%2Fexample.com%2Fx%3Ftoken%3DZq7ENC HTTP/1.1'],
    ['percent-encoded user information', 'GET /go?u=https%3A%2F%2Fexample%3AZq7ENC%40host.example.com HTTP/1.1'],
    ['twice percent-encoded', 'GET /go?next=%252Fx%253Ftoken%253DZq7ENC HTTP/1.1'],
    ['three times percent-encoded', 'GET /go?next=%25252Fx%25253Ftoken%25253DZq7ENC HTTP/1.1'],
    ['an automation webhook URL', join('post https://hooks.', 'zapier.com/hooks/catch/1/Zq7HOOK/')],
    ['a bot API URL', join('GET https://api.', 'telegram.org/bot1:Zq7BOT/getMe')],
    ['user information with a slash in the password', 'scheme://example:Zq7/SLASH9@db.example.com/x'],
    ['user information without a scheme', 'proxy example:Zq7PROXY@proxy.example.com:3128'],
    ['user information without a scheme and an address host', 'proxy example:Zq7PROXY@192.0.2.10:3128'],
    ['user information with a numeric password', 'https://example:8443@db.example.com/'],
    ['user information after a long scheme', 'x' + '1'.repeat(20) + '://example:Zq7/LONG@db.example.com/'],
    ['a long key name after the keyword', `${'password_' + 'x'.repeat(50)} = Zq7LONG`],
    ['a tab-separated export', 'password\tZq7TSV'],
    ['a short password parameter', 'GET /x?pw=Zq7PW HTTP/1.1'],
    ['a set password statement', "SET PASSWORD FOR 'u'@'h' = 'Zq7SET';"],
    ['an account key at the start of a line', 'AccountKey=Zq7ACCOUNT'],
    ['a mail service key', join('mail api ', 'key-', '0123456789abcdef0123456789abcdef')],
    ['a JSON escaped key name', '{"\\u0070assword": "Zq7ESC"}'],
    ['UTF-16 text read as UTF-8', 'p\0a\0s\0s\0w\0o\0r\0d\0=\0Z\0q\x007\0']
  ]

  it.each(lines)('redacts %s', (_, line) => {
    expect(redactLines([line])).toEqual({ lines: [REDACTED_LINE], redacted: [true], count: 1 })
  })

  it.each([
    ['an SMTP envelope address', 'MAIL FROM:<sender@example.com> SIZE=100'],
    ['a plain e-mail address', 'Mail sent to alice@example.com'],
    ['a time and an address', 'at 12:30 contact ops@example.com'],
    ['an encoded ordinary path', 'GET /wp-content/uploads/a%20b.png HTTP/1.1'],
    ['an ordinary function call', "$x = wp_remote_get('https://example.com/api');"],
    ['an escaped ordinary word', '{"\\u0074itle": "hello"}'],
    ['a mailto link', '<a href="mailto:office@example.com">Write to us</a>'],
    ['a package URL with a version', "wp_enqueue_script('x', 'https://cdn.example.net/npm/pkg@1.2.3/dist/x.min.js');"],
    ['a profile URL with an @ in the path', 'Referer: https://video.example.com/@channel'],
    ['a URL with a port', 'GET https://example.com:8443/path HTTP/1.1'],
    ['a URL with a port and an @ in the path', 'Referer: https://example.com:8443/@channel'],
    ['a development server referer', '"GET /x HTTP/1.1" 200 1 "http://localhost:5173/@vite/client" "-"'],
    ['a URL with a port and an address in the query', 'GET http://example.com:8080/?email=a@example.com HTTP/1.1'],
    ['a scheme-like run longer than a scheme', 'x' + '1'.repeat(21) + '://example:pa/th@db.example.com/'],
    ['a URL with a port and a query', 'GET http://example.com:8080?next=/x/@handle HTTP/1.1'],
    ['a URL with a port and a fragment', 'see http://example.com:8080#/x/@handle'],
    ['a font stylesheet URL', '<link href="https://fonts.example.com/css2?family=Inter:wght@400;700&display=swap" rel="stylesheet">'],
    ['a font stylesheet URL with axes', 'https://fonts.example.com/css?family=Open+Sans:ital,wght@0,400'],
    ['a SIP address', 'call sip:alice@example.com'],
    ['a database connection warning', 'PHP Warning:  mysqli_real_connect(): (HY000/2002): Connection refused in /var/www/wp-includes/class-wpdb.php on line 1'],
    ['an undefined connection function', 'PHP Fatal error:  Uncaught Error: Call to undefined function mysql_connect()']
  ])('keeps %s', (_, line) => {
    expect(redactLines([line])).toEqual({ lines: [line], redacted: [false], count: 0 })
  })
})

describe('credential redaction: values over several lines', () => {
  it.each([
    ['an XML value on its own line', ['<Password>', `  ${MARK}xml`, '</Password>', 'after'], [true, true, true, false]],
    ['a closing tag whose opening is above the text', [`  ${MARK}xml`, '</Password>', 'after'], [true, true, false]],
    ['a quoted value over two lines', [`$password = '${MARK}1`, `${MARK}2tail';`, 'after'], [true, true, false]],
    ['a connection call over several lines', ['$link = mysqli_connect(', "  'db.example.com',", "  'example',", `  '${MARK}POS'`, ');', 'after'], [true, true, true, true, true, false]],
    ['a PuTTY private key body', ['Private-Lines: 3', 'AAAA', 'BBBB', `${MARK}=`, 'Private-MAC: x'], [false, true, true, true, false]],
    ['a long PuTTY private key body', ['Private-Lines: 40', ...Array(40).fill(`${MARK}=`), 'Private-MAC: x'], [false, ...Array(40).fill(true), false]]
  ])('redacts %s', (_, lines, expected) => {
    expect(redactLines(lines).redacted).toEqual(expected)
  })

  it('keeps the line before a one-line element', () => {
    expect(redactLines(['before', `<Password>${MARK}</Password>`]).redacted).toEqual([false, true])
  })

  it(`stops following an unclosed value after ${MAX_VALUE_LINES} lines`, () => {
    const lines = [`token = '${MARK}`, ...Array.from({ length: MAX_VALUE_LINES + 3 }, (_, i) => `line ${i}`)]
    const { redacted } = redactLines(lines)
    expect(redacted.slice(0, MAX_VALUE_LINES + 1).every(Boolean)).toBe(true)
    expect(redacted.at(-1)).toBe(false)
  })

  it.each([
    ['serialized fragments', 's:1:"pass'],
    ['percent escapes', '%25'],
    ['unicode escapes', '\\u0070'],
    ['user information', 'a:b@'],
    ['cookie names', 'wordpress_'],
    ['connection calls', 'new PDO('],
    ['closing tags', '</pass>'],
    ['tabs after keywords', 'token\t'],
    ['scheme separators with a colon', 'a://:'],
    ['scheme separators with a path', 'a://x/'],
    ['mailto prefixes', ' mailto:'],
    ['long scheme-like runs', 'a'.repeat(21) + '://'],
    ['scheme-like runs with a port', 'a://a:1/']
  ])('stays linear on a 1 MB line of %s', (_, unit) => {
    const line = unit.repeat(Math.ceil(1024 * 1024 / unit.length)) + '!'
    const started = Date.now()
    redactLines([line, line.slice(1)])
    expect(Date.now() - started).toBeLessThan(1500)
  })
})

describe('read_log: redaction does not depend on where the window starts', () => {
  // Each shape is a key line and a value on the line(s) after it. For every
  // window start from the line before the key to the end of the value, no
  // part of the value may be returned.
  const SHAPES = {
    'a var_dump key': `  ["password"]=>\n  string(9) "${MARK}DUMP1"\n`,
    'a split define': `define( 'DB_PASSWORD',\n  '${MARK}DEF1' );\n`,
    'a YAML block': `secret: |\n  ${MARK}YAML1\n  ${MARK}YAML2\n`,
    'an XML element': `<Password>\n  ${MARK}XML1\n</Password>\n`,
    'a quoted value': `$token = '${MARK}Q1\n${MARK}Q2';\n`,
    'a connection call': `mysqli_connect(\n  'db',\n  'u',\n  '${MARK}CALL'\n);\n`
  }

  it.each(Object.entries(SHAPES))('%s, for every window start', (_, shape) => {
    const before = 'ordinary line\n'.repeat(20)
    const file = Buffer.from(before + shape + 'tail line\n'.repeat(5), 'utf8')
    const from = before.length - 'ordinary line\n'.length
    for (let windowStart = from; windowStart <= before.length + Buffer.byteLength(shape); windowStart++) {
      const readStart = Math.max(0, windowStart - LOOK_BEHIND_BYTES)
      const result = selectFromTail(file.subarray(readStart), windowStart, windowStart - readStart, { lines: 500 })
      const text = result.lines.join('\n')
      expect(text, `window start ${windowStart}`).not.toContain(MARK)
      expect(text).toContain('tail line')
    }
  })

  it('returns only lines that start inside the window', () => {
    const file = Buffer.from('aaa\nbbb\nccc\nddd\n')
    expect(selectFromTail(file, 0, 0, { lines: 10 }).lines).toEqual(['aaa', 'bbb', 'ccc', 'ddd'])
    // Window starts at "bbb" with the whole file as look-behind: "bbb" may be partial.
    expect(selectFromTail(file, 4, 4, { lines: 10 }).lines).toEqual(['ccc', 'ddd'])
    expect(selectFromTail(file.subarray(5), 5, 0, { lines: 10 }).lines).toEqual(['ccc', 'ddd'])
    expect(selectFromTail(file, 5, 5, { lines: 10 }).lines).toEqual(['ccc', 'ddd'])
  })
})

describe('redaction time on a full read_log window', () => {
  // 32 lines of about 8 KB (the longest request line common servers accept)
  // fill the 256 KiB window; a percent escape and a unicode escape make the
  // rules look at decoded forms of every line too.
  it.each([
    ['long scheme-like runs', 'a'.repeat(21) + '://'],
    ['scheme separators with a colon', 'a://:'],
    ['user information', 'a:b@'],
    ['query parameters', '&token']
  ])('stays fast on access log lines of %s', (_, unit) => {
    const line = '203.0.113.5 - - [01/Jan/2026:00:00:00 +0000] "GET /%25250\\u0061' +
      unit.repeat(Math.ceil(7900 / unit.length)) + ' HTTP/1.1" 414 0 "-" "-"'
    const text = Array.from({ length: 33 }, () => line).join('\n')
    const started = Date.now()
    selectLines(text, {})
    expect(Date.now() - started).toBeLessThan(1000)
  })
})
