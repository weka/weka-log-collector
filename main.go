// weka-log-collector: collect logs and diagnostics from a Weka cluster.
//
// Designed as a standalone tool that can be dropped on any Weka node and run
// without any external dependencies. Supports time-windowed collection,
// per-profile collection scopes, space-safety checks, and parallel multi-host
// collection over SSH.
//
// Usage: see --help or README.md
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ── version ──────────────────────────────────────────────────────────────────

const version = "0.1.0"

// wlcBaseDir is the unified on-node home for weka-log-collector files:
//   - output archives  (bundles/ subdirectory)
//   - per-run debug logs  (logs/ subdirectory)
//   - self-deployed binary
//
// Variables, so that a test run does not use them.
var (
	wlcBaseDir    = "/opt/weka/weka-log-collector"
	wlcBundlesDir = wlcBaseDir + "/bundles"
	wlcLogsDir    = wlcBaseDir + "/logs"
	wlcRunLock    = "/tmp/weka-log-collector.lock"
	// legacyTraceExtractorPath is where older wlc versions deployed the
	// extractor; still checked by findTraceExtractor as a last resort.
	legacyTraceExtractorPath = wlcBaseDir + "/" + traceExtractorBin
)

const (
	uploadFileMaxSize = 50 * 1024 * 1024 // 50 MB

	traceExtractorBin = "trace_extractor"
	traceMaxWindow    = time.Hour
)

// ── time parsing ─────────────────────────────────────────────────────────────

var relativeTimeRe = regexp.MustCompile(
	`^-(\d+)\s*(d|day|days|h|hr|hour|hours|m|min|mins|minute|minutes|s|sec|secs|second|seconds)$`,
)

// rotatedFileSuffixRe matches filename suffixes that indicate a rotated/archived log file.
// Matches: .1  .2  .gz  .xz  -20260301  -20251030T231050.log (dated build artifacts)
// Does NOT match: .log  .json  (current active log extensions without an embedded timestamp)
//
// The -YYYYMMDDTHHMMSS.log case catches Weka driver build logs in
// /opt/weka/data/driver/weka-driver/log/build-*.log — each is a one-shot
// snapshot per kernel module rebuild, not an active tail, so they belong in
// the rotation family and should be filtered by mtime against the time window.
var rotatedFileSuffixRe = regexp.MustCompile(`(\.\d+|\.gz|\.xz|\.zst|\.bz2|-\d{8}|-\d{8}T\d{6}\.log)$`)

// ansiEscape matches ANSI/VT100 escape sequences (e.g. ESC[32m, ESC[0m).
// Some containers (e.g. the Weka operator manager) emit colored log output;
// kubectl captures the raw bytes, so these appear literally in saved log files.
var ansiEscape = regexp.MustCompile("\x1b\\[[0-9;]*[a-zA-Z]")

func stripANSI(b []byte) []byte { return ansiEscape.ReplaceAll(b, nil) }

// sensitiveKeyRe matches YAML/text keys that likely hold credentials or tokens.
// Used by redactSensitiveYAML for line-based YAML/text redaction.
//
// Permissive on purpose: the bare "pass" alternative catches camelCase variants
// (pcsPass, dbPass, ldapPass) and prefixed forms (pgpass, db_password). False
// positives like "bypass:" or "compass:" are accepted — over-redacting a
// non-secret is far less harmful than leaking a credential. Plurals
// (credentials:, passwords:, api_keys:) match too.
var sensitiveKeyRe = regexp.MustCompile(
	`(?i)(password|passwd|passphrase|pwd|pass|token|secret|secret[-_]?id|secret[-_]?key|api[-_]?key|auth|authtok|credential|private[-_]?key|access[-_]?key|signing[-_]?key|` + secretNameEnds + `)s?\s*:`)

// secretNameEnds matches names that hold a secret only when they end there:
// masterKey, but not masterKeyName.
const secretNameEnds = `(?:private|master|wrapped)[\w.-]*key|role[-_]?id`

// jsonKeyName is a quoted key name that holds a credential: a credential
// word anywhere in it, or secretNameEnds at its end.
const jsonKeyName = `[\w.-]*(?:(?:password|passwd|pwd|pass|token|secret|api[-_]?key|auth|credential|private[-_]?key|access[-_]?key|signing[-_]?key)[\w.-]*|(?:` + secretNameEnds + `)s?)`

// jsonSensitiveValueRe matches a JSON `"key": "value"` pair where the key
// contains a credential-like substring. Captures the prefix (key + colon +
// opening quote) so the replacement preserves quotes and only the value text
// is replaced with [REDACTED]. Operates on raw JSON bytes (no parse / re-marshal)
// so Weka's grep-friendly JSON formatting is preserved exactly. The value
// honours backslash escapes ("a\"b" is one string); a string that only ends at
// an escaped quote is still taken as the fallback.
var jsonSensitiveValueRe = regexp.MustCompile(
	`(?i)("` + jsonKeyName + `"\s*:\s*)(?:"(?:[^"\\\n]|\\.)*"|"[^"\n]*")`)

// jsonSingleQuotedValueRe and jsonEscapedValueRe are the same key/value pair
// as jsonSensitiveValueRe, written as a Python-style dict ('password': 'x')
// or as JSON embedded in a JSON/log string (\"access_token\": \"eyJ...\").
// Both appear inside ordinary text lines (journal, output.log).
var (
	jsonSingleQuotedValueRe = regexp.MustCompile(
		`(?i)('` + jsonKeyName + `'[ \t]*:[ \t]*)'[^'\n]*'`)
	jsonEscapedValueRe = regexp.MustCompile(
		`(?i)(\\"` + jsonKeyName + `\\"[ \t]*:[ \t]*\\")` +
			escapedStringBody + `(\\")`)
)

// escapedStringBody is the inside of a string written in JSON-escaped form
// (JSON inside a JSON string, \"...\"). It honours the inner escapes, so a
// secret holding an escaped quote (\\\") or backslash (\\\\) is read to its
// real end. The simpler body (any \x pair) is the fallback for text that is
// not escaped consistently, so nothing is redacted less than before.
const escapedStringBody = `(?:(?:[^"\\\n]|\\\\(?:\\\\|\\"|[^"\\\n])|\\[^"\\\n])*|(?:[^"\\\n]|\\[^"\n])*)`

// jsonSensitiveArrayRe matches a JSON `"key": [...]` pair on one line where the
// key contains a credential-like substring and the value is a JSON array.
// redactSensitiveJSON handles arrays that parse; this is for those that do not.
var jsonSensitiveArrayRe = regexp.MustCompile(
	`(?i)("` + jsonKeyName + `"\s*:\s*)\[(?:"(?:[^"\\]|\\.)*"|"[^"]*"|[^"\]])*\]`)

// jsonUnclosedArrayRe and jsonUnclosedValueRe are the same pair when the line
// ends inside the array or inside the string (a log line cut short). Their
// strings honour backslash escapes, so neither can match a value that is
// closed on the line.
var jsonUnclosedArrayRe = regexp.MustCompile(
	`(?i)("` + jsonKeyName + `"\s*:\s*)\[(?:"(?:[^"\\]|\\.)*"|[^"\]])*(?:"(?:[^"\\]|\\.)*\\?)?\z`)
var jsonUnclosedValueRe = regexp.MustCompile(
	`(?i)("` + jsonKeyName + `"\s*:\s*)"(?:[^"\\\n]|\\.)*\\?\z`)

// redactSensitiveYAML replaces the value of any YAML/text line whose key matches
// sensitiveKeyRe with [REDACTED]. Only single-line scalar values are redacted;
// multiline blocks are left as-is (they do not contain credentials in practice).
//
// Everything after the matched key's own colon is replaced, not everything
// after the line's first colon: in syslog/journal/output.log lines the first
// colon is inside the timestamp, which used to leave only the timestamp.
func redactSensitiveYAML(b []byte) []byte {
	lines := bytes.Split(b, []byte("\n"))
	for i, line := range lines {
		lines[i] = redactSensitiveYAMLLine(line)
	}
	return bytes.Join(lines, []byte("\n"))
}

// redactSensitiveYAMLLine leaves a key with nothing but whitespace after its
// colon alone (a YAML parent key such as "secrets:" with trailing spaces or
// a CRLF ending): there is no value on the line to redact.
func redactSensitiveYAMLLine(line []byte) []byte {
	if loc := sensitiveKeyRe.FindIndex(line); loc != nil && len(bytes.TrimRight(line[loc[1]:], " \t\r\f\v")) > 0 {
		return append(line[:loc[1]:loc[1]], []byte(" [REDACTED]")...)
	}
	return line
}

// Key names for redactSensitiveJSON. credentialNameRe names hold a credential
// as a string or an array (join_secret), but also counters, timeouts and
// nested settings, which stay. secretNameRe names hold one whatever its type.
// keyBytesNameRe names hold one when the value is an array of numbers.
var (
	credentialNameRe = regexp.MustCompile(`(?i)^` + jsonKeyName + `$`)
	secretNameRe     = regexp.MustCompile(
		`(?i)(?:` + secretNameEnds + `|(?:private|master|wrapped)[\w.-]*key[-_]?bytes|(?:api|access|secret|signing)[-_]?key|key[-_]?pem|password|passwd|passphrase)s?$`)
	keyBytesNameRe = regexp.MustCompile(`(?i)key(?:[-_]?bytes)?$`)
)

// redactSensitiveJSON replaces whole JSON values of credential-named keys with
// [REDACTED], over several lines and with everything nested in them. It works
// on any text: a value is taken from where it starts, so it does not matter
// whether the text around it is a JSON document, one cut short or a log.
func redactSensitiveJSON(b []byte) []byte {
	var out []byte
	last, off := 0, 0 // b[last:] not yet copied to out
	bad := 0          // where the last broken object or array breaks
	for {
		i := bytes.IndexByte(b[off:], ':')
		if i < 0 {
			break
		}
		off += i + 1
		name := quotedKeyBefore(b, off-1, '"')
		if !hasCredentialHint(name) {
			continue
		}
		start := off + indent(b[off:]) // not over a line break: a log line can end here
		if start == len(b) || !isSecretJSON(name, b[start:]) {
			continue
		}
		end, ok := jsonValueEnd(b, start, bad)
		if ok && isEmptyJSON(b[start:end]) {
			continue
		}
		if !ok {
			if b[start] != '[' && b[start] != '{' {
				continue // left to the line patterns
			}
			bad = end
			if end = brokenJSONEnd(b, start, bad); end < 0 {
				continue
			}
		}
		out = append(out, b[last:start]...)
		if b[start] == '[' {
			out = append(out, `["[REDACTED]"]`...)
		} else {
			out = append(out, `"[REDACTED]"`...)
		}
		last, off = end, end
	}
	if out == nil {
		return b
	}
	return append(out, b[last:]...)
}

// isSecretJSON reports whether the JSON value that v starts with is a secret
// under this key name. Only its type is looked at, and for an array its first
// element.
func isSecretJSON(name, v []byte) bool {
	switch v[0] {
	case '"':
		return credentialNameRe.Match(name)
	case '[':
		if credentialNameRe.Match(name) || secretNameRe.Match(name) {
			return true
		}
		v = bytes.TrimLeft(v, "[ \t\r\n")
		return len(v) > 0 && isJSONNumberStart(v[0]) && keyBytesNameRe.Match(name) &&
			!bytes.Contains(asciiLower(name), []byte("public"))
	}
	return (v[0] == '{' || isJSONNumberStart(v[0])) && secretNameRe.Match(name)
}

func isJSONNumberStart(c byte) bool { return c == '-' || '0' <= c && c <= '9' }

// isEmptyJSON reports whether v is "", [] or {}.
func isEmptyJSON(v []byte) bool {
	return len(v) >= 2 && !isJSONNumberStart(v[0]) && len(bytes.TrimSpace(v[1:len(v)-1])) == 0
}

// jsonValueEnd returns the end of the JSON value that starts at b[start], or
// len(b) when the content ends inside it. If it is not valid JSON, ok is false
// and end is where it breaks. bad is where the value before it broke: an
// object or array that starts inside that one breaks there too, unless it is a
// short complete one. So many open brackets are not read to the end each time.
func jsonValueEnd(b []byte, start, bad int) (end int, ok bool) {
	limit := len(b)
	if start < bad && b[start] != '"' {
		limit = min(bad, start+512)
	}
	dec := json.NewDecoder(bytes.NewReader(b[start:limit]))
	var v json.RawMessage
	err := dec.Decode(&v)
	var syntaxErr *json.SyntaxError
	switch {
	case err == nil:
		return start + int(dec.InputOffset()), true
	case limit < len(b):
		return bad, false
	case errors.Is(err, io.ErrUnexpectedEOF):
		return len(b), true
	case errors.As(err, &syntaxErr):
		return start + int(syntaxErr.Offset) - 1, false
	}
	return start, false
}

// jsonScalarLineRe is a line with one scalar of a pretty-printed object or
// array, with or without its key. A string may be cut.
var jsonScalarLineRe = regexp.MustCompile(
	`^\s*(?:"(?:[^"\\]|\\.)*"\s*:\s*)?(?:"(?:[^"\\]|\\.)*\\?"?|-?\d[\d.eE+-]*|true|false|null)\s*,?\s*$`)

// brokenJSONEnd returns how far to redact the object or array that starts at
// b[start] and is no longer valid JSON at b[bad], for example because it was
// cut and another log line follows. These are the rest of its first line and
// the lines after it that are indented deeper or hold a single scalar. It
// returns -1 if the value breaks on its first line: that is left to the line
// patterns.
func brokenJSONEnd(b []byte, start, bad int) int {
	nl := bytes.IndexByte(b[start:min(len(b), bad+1)], '\n')
	if nl < 0 && len(bytes.TrimSpace(b[bad:min(len(b), bad+1)])) > 0 {
		return -1
	}
	key := indent(b[bytes.LastIndexByte(b[:start], '\n')+1:])
	line, _, _ := bytes.Cut(b[start:], []byte("\n"))
	end := start + len(line)
	for end < len(b) {
		line, _, _ = bytes.Cut(b[end+1:], []byte("\n"))
		if len(bytes.TrimSpace(line)) == 0 || indent(line) <= key && !jsonScalarLineRe.Match(line) {
			break
		}
		end += 1 + len(line)
	}
	return start + len(bytes.TrimRight(b[start:end], " \t\r"))
}

// indent returns the number of spaces and tabs that line starts with.
func indent(line []byte) int { return len(line) - len(bytes.TrimLeft(line, " \t")) }

// variableNameRe are the names whose value redactNameValuePairs replaces
// (DBPASS and DB_PASSWORD_1, but not NO_BYPASS).
var variableNameRe = regexp.MustCompile(`(?i)(?:` + assignmentWords + `|_auth|(?:^|[^y])pass|^pwd)s?(?:_?\d+)?$`)

// nameValueRes match an environment variable as kubectl prints it: name and
// value next to each other in JSON, in JSON inside a JSON string (the
// last-applied-configuration annotation) and in YAML. Group 1 is the name,
// group 2 the value.
var nameValueRes = []*regexp.Regexp{
	regexp.MustCompile(`"name"\s*:\s*"([\w.-]+)"\s*,\s*"value"\s*:\s*"((?:[^"\\\n]|\\.)+)`),
	regexp.MustCompile(`\\"name\\"\s*:\s*\\"([\w.-]+)\\"\s*,\s*\\"value\\"\s*:\s*\\"(` + escapedStringBody + `)(?:\\"|\n|$)`),
	regexp.MustCompile(`name:[ \t]*["']?([\w.-]+)["']?[ \t]*\r?\n[ \t]*value:[ \t]*([^\s](?:.*[^\s])?)`),
}

// redactNameValuePairs replaces the value of variables with a credential name.
func redactNameValuePairs(b []byte) []byte {
	if !bytes.Contains(b, []byte("value")) {
		return b
	}
	for _, re := range nameValueRes {
		var out []byte
		last := 0
		for _, m := range re.FindAllSubmatchIndex(b, -1) {
			if m[0] < last {
				continue // inside the value before
			}
			yaml := b[m[0]] == 'n'
			if yaml && m[0] > 0 && !isRegexpSpace(b[m[0]-1]) || !variableNameRe.Match(b[m[2]:m[3]]) {
				continue // hostname: or a harmless name
			}
			if v := b[m[4]:m[5]]; len(v) == 0 || yaml && len(bytes.Trim(v, `"'`)) == 0 {
				continue
			}
			out = append(append(out, b[last:m[4]]...), "[REDACTED]"...)
			last = m[5]
			if yaml {
				out, last = redactYAMLContinuation(out, b, last)
			}
		}
		if out != nil {
			b = append(out, b[last:]...)
		}
	}
	return b
}

// redactYAMLContinuation redacts the lines of a value that goes on after its
// first line, which ends at b[pos]: those indented deeper than its key. It
// returns out with what was copied from b, and the new position in b.
func redactYAMLContinuation(out, b []byte, pos int) ([]byte, int) {
	key := indent(b[bytes.LastIndexByte(b[:pos], '\n')+1:])
	for end := pos; ; {
		nl := bytes.IndexByte(b[end:], '\n')
		if nl < 0 {
			return out, pos
		}
		start := end + nl + 1
		line, _, _ := bytes.Cut(b[start:], []byte("\n"))
		text := bytes.TrimSpace(line)
		end = start
		if len(text) == 0 {
			continue
		}
		n := indent(line)
		if n <= key {
			return out, pos
		}
		out = append(append(out, b[pos:start+n]...), "[REDACTED]"...)
		pos = start + n + len(text)
		end = pos
	}
}

// redactUnclosedTail replaces what follows group 1 of an end-anchored match
// of re with repl.
func redactUnclosedTail(line []byte, re *regexp.Regexp, repl string) []byte {
	if loc := re.FindSubmatchIndex(line); loc != nil {
		line = append(line[:loc[3]:loc[3]], repl...)
	}
	return line
}

// pemBase64 are the bytes of a PEM body line.
const pemBase64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="

// pemWindow is how far behind a BEGIN line its END line is looked for; an
// 8192-bit RSA key is about 6 KB.
const pemWindow = 16 << 10

var (
	pemBeginRe = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	pemEndRe   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	// pemInlineRe is the part of a key body on the line of its BEGIN, with
	// line breaks written as \n (also escaped twice), as #012 or \012 (syslog)
	// or as spaces.
	pemInlineRe = regexp.MustCompile(`^(?:(?:\\+(?:[nrt/]|012)|#012|[ \t])*[A-Za-z0-9+/=]{16,})*(?:\\+[nrt/]|[A-Za-z0-9+/=])*`)
	// pemRunRe is key body anywhere on a line between BEGIN and END,
	// pemLastRunRe also the shorter rest at the end of a block. Group 1 is a
	// line break or colour code before it, which is kept.
	pemRunRe     = regexp.MustCompile(`(\\+[nrt]|\x1b\[[\d;]*m)?(?:[A-Za-z0-9+/=]|\\+/){40,}`)
	pemLastRunRe = regexp.MustCompile(`(\\+[nrt]|\x1b\[[\d;]*m)?(?:[A-Za-z0-9+/=]|\\+/){16,}`)
)

// redactPEM replaces the body of private key blocks, also of those cut short
// (no END line) and those with a prefix on every line or in quotes. Other text
// between the lines of a block stays.
func redactPEM(b []byte) []byte {
	if !bytes.Contains(b, []byte("PRIVATE KEY-----")) && !bytes.Contains(b, []byte("PRIVATE KEY BLOCK-----")) {
		return b
	}
	var out []byte
	for {
		m := pemBeginRe.FindIndex(b)
		if m == nil {
			break
		}
		out = append(out, b[:m[1]]...)
		b = b[m[1]:]
		block := b[:min(len(b), pemWindow)]
		if next := pemBeginRe.FindIndex(block); next != nil {
			block = block[:next[0]]
		}
		n, tail := 0, -1
		if end := pemEndRe.FindIndex(block); end != nil && !bytes.ContainsAny(block[:end[0]], "\n\"'") {
			n = end[0] // the whole block is on one line
		} else {
			n = pemInlineRe.FindIndex(b)[1]
			if end != nil {
				tail = len(b) - end[0]
			}
		}
		if n > 0 {
			out = append(out, "[REDACTED]"...)
			b = b[n:]
		}
		out, b = redactPEMLines(out, b, tail)
	}
	return append(out, b...)
}

// redactPEMLines copies the rest of the current line and the key body lines
// after it from b to out, with the body part redacted, and returns out and
// what is left of b. It stops at the END line, which starts tail bytes before
// the end of b, or without one (-1) at the first line that is no key body.
func redactPEMLines(out, b []byte, tail int) ([]byte, []byte) {
	inBody := true // the line before was BEGIN or key body
	red, runRe := []byte("${1}[REDACTED]"), pemRunRe
	for {
		nl := bytes.IndexByte(b, '\n')
		if end := len(b) - tail; tail >= 0 && (nl < 0 || end <= nl) {
			return append(out, pemLastRunRe.ReplaceAll(b[:end], red)...), b[end:]
		}
		if nl < 0 {
			return out, b
		}
		cur := b[:nl+1]
		if tail >= 0 {
			cur = runRe.ReplaceAll(cur, red)
		} else if pemBeginRe.Match(cur) {
			return out, b // another block on this line
		}
		out, b = append(out, cur...), b[nl+1:]
		line, rest, more := bytes.Cut(b, []byte("\n"))
		if tail >= 0 && len(b)-tail <= len(line) {
			continue // the END line
		}
		next, _, _ := bytes.Cut(rest, []byte("\n"))
		text := bytes.TrimRight(line, " \t\r")
		i := bytes.LastIndexAny(text, " \t") + 1
		// The last word is key body if it is base64 and either long, on a
		// line of its own, or the short remainder that ends the block.
		word := text[i:]
		if pemBeginRe.Match(line) {
			return out, b
		} else if len(word) > 0 && len(bytes.Trim(word, pemBase64)) == 0 &&
			(len(word) >= 40 || len(word) >= 16 && len(bytes.TrimSpace(text[:i])) == 0 || inBody && (!more || pemEndRe.Match(next))) {
			out = append(append(out, text[:i]...), "[REDACTED]"...)
			b = b[len(text):]
			inBody = true
		} else if tail < 0 {
			return out, b
		} else {
			runRe = pemRunRe
			if pemEndRe.Match(next) {
				runRe = pemLastRunRe
			}
			inBody = runRe.Match(line)
		}
	}
}

// valuePatternRes matches credential values by their shape or context, not by
// a preceding key name. Applied after the key-based passes so they catch the
// cases that fall through (e.g. CLI args in ps aux, Authorization headers in
// shelld.log, bare Weka SRT tokens).
//
//	[1] HTTP Authorization header (also Proxy-Authorization and Go's
//	    map[Authorization:[...]] form) with the Bearer, Token, Basic,
//	    Negotiate, NTLM, ApiKey, SSWS, AWS, SRT or Digest scheme, or a long value
//	[2] CLI flag whose name contains a credential substring (aligned with sensitiveKeyRe):
//	    --token, --access-token, --refresh-token, --join-secret, --private-key, etc.
//	    cliFlagRe takes a bare value, cliFlagQuotedRe a quoted one
//	    (--admin-password 'x', --db-pwd="x", JSON-escaped \"x\"), and
//	    argvListRe the next element of an argument list.
//	[3] Weka SRT token: a bare SRT… string of ≥20 chars (download/activation tokens)
//	[4] KEY=value assignments whose name ends in a credential word (redactAssignments)
//	[5] HashiCorp Vault tokens (hvs./hvb./hvr.)
//	[6] positional passwords on the weka CLI (wekaCLIPasswordRe)
//	[7] user:password@ in a URL, and any user@ in an http(s) URL, where it can
//	    be a token (ssh://git@host stays)
//	[8] password options without a telling name of other tools, and passwords
//	    piped into them (toolPasswordRe, echoPasswordRe)
//
// Values are bounded by [^\s"',;]+ rather than \S+ so that structural
// delimiters (quotes, commas, semicolons) in JSON/YAML context are never
// consumed, preventing corruption of surrounding structured output.
// Separators use [ \t] rather than \s so a match never crosses a line break.
var (
	authHeaderRe = regexp.MustCompile(
		`(?i)(Authorization[ \t]*[:=][ \t]*\[?[ \t]*(?:Bearer|Token|Basic|Negotiate|NTLM|ApiKey|SSWS|AWS|SRT)[ \t]+"?)(?:[^\s"',;\[\]\\]|\\[^\s"])(?:[^\s"',;\]\\]|\\[^\s"])*`)
	// A long value is taken as a secret with any scheme, or without one.
	authHeaderLongRe = regexp.MustCompile(
		`(?i)(Authorization[ \t]*[:=][ \t]*\[?[ \t]*(?:[\w-]+[ \t]+)?"?)(?:[^\s"',;\[\]\\]|\\[^\s"]){20,}`)
	// The Digest scheme has a list of parameters instead: a="x", b=y.
	authDigestRe = regexp.MustCompile(
		`(?i)(Authorization[ \t]*[:=][ \t]*\[?[ \t]*Digest[ \t]+)` + digestParam + `(?:,[ \t]*` + digestParam + `)*`)
	cliFlagRe = regexp.MustCompile(
		`(?i)(` + credentialFlag + `(?:=|[ \t]+))(?:\\+[^"\\]|[^\s"',;\\])(?:\\+[^\s"',;\\]|[^\s"',;\\])*`)
	// The quoted value must end the argument (space, shell separator, comma,
	// the other quote of an enclosing string, or end of line after the
	// closing quote), so a flag at the end of a quoted string
	// ("cmd --join-secret ", next) is not taken as one. Double-quoted values
	// honour backslash escapes.
	cliFlagQuotedRe = regexp.MustCompile(
		`(?i)(` + credentialFlag + `(?:=|[ \t]+))(?:"(?:[^"\\\n]|\\.)+"|'[^'\n]+'|\\"` + escapedStringBody + `\\")([\s;|&)'",]|$)`)
	srtTokenRe = regexp.MustCompile(
		`\bSRT[A-Za-z0-9+/._=-]{20,}`)
	// [4] NAME=value (shell env, ini, URL query) where NAME ends in a
	//     credential word: VAULT_TOKEN=..., DB_PASS=..., password = ...,
	//     ldap_default_authtok = ... The name must END in the word or its
	//     plural (DB_PASSWORDS=, API_KEYS=), so max_token_count=5 or
	//     spec_store_bypass_disable=on are left alone. The name may be quoted
	//     ("PASSWORD"="x", "password" = "x", JSON-escaped \"PASSWORD\"=\"x\")
	//     and "=>" also separates (Ruby hash: "password"=>"x").
	//     Spaces around "=" only in the ini form (name, space, "="), so an
	//     empty env value (GITHUB_TOKEN= HOME=/root) never takes the next
	//     word. Group 1 is the value: a backslash-escaped quoted string, a
	//     quoted string, or a bare word that does not start with a quote or
	//     backslash and stops at structural delimiters. redactAssignments
	//     drops matches that would cross a string boundary.
	assignmentRe = regexp.MustCompile(
		`(?i)[A-Za-z0-9_.-]*` + assignmentWords + `s?(?:\\?["'])?(?:=>[ \t]*|=|[ \t]+=>?[ \t]*)` +
			`(\\"` + escapedStringBody + `\\"|"(?:[^"\\\n]|\\.)+"|'[^'\n]+'|` + bareValue + `)`)
	// [5] HashiCorp Vault tokens (service, batch, recovery) by shape.
	vaultTokenRe = regexp.MustCompile(
		`\bhv[sbr]\.[A-Za-z0-9_-]{20,}`)
	// [6] built from cliPasswordPositions.
	wekaCLIPasswordRe = buildWekaCLIPasswordRe()
	// [7] The password may hold an @, so the last one before the path counts.
	urlCredentialsRe = regexp.MustCompile(
		`(?i)(\b[a-z][a-z0-9+.-]*://)[^\s/"'<>\\?#@:]*:[^\s/"'<>\\?#]*@|(\bhttps?://)[^\s/"'<>\\?#]+@`)
)

// credentialFlag is a long option whose name holds a credential word.
const credentialFlag = `--[a-z0-9_-]*(?:password|passwd|pwd|pass|token|secret|api[-_]?key|auth|credential|private[-_]?key|access[-_]?key|signing[-_]?key|role[-_]?id)[a-z0-9_-]*`

// assignmentWords are the words at the end of a variable's name that make its
// value a secret (DB_PASSWORD, but not DB_PASSWORD_FILE).
const assignmentWords = `(?:password|passwd|passphrase|secret|secret[-_]?id|secret[-_]?key|token|authtok|api[-_]?key|access[-_]?key|private[-_]?key|signing[-_]?key|credential|_pass|_pwd|pgpass|sshpass|` + secretNameEnds + `)`

const digestParam = `[\w-]+=(?:\\?"(?:[^"\\\n]|\\[^"\n])*(?:\\?")?|[^\s"',;\\\]]*)`

func redactAuthHeaders(b []byte) []byte {
	b = authHeaderRe.ReplaceAll(b, []byte("${1}[REDACTED]"))
	b = authDigestRe.ReplaceAll(b, []byte("${1}[REDACTED]"))
	return authHeaderLongRe.ReplaceAll(b, []byte("${1}[REDACTED]"))
}

// argvListRe is a credential flag and its value as two elements of a quoted
// argument list on one line: ["--token", "x"], ['--token', 'x'], and the
// former inside a JSON string. The value may not be another long option.
var argvListRe = regexp.MustCompile(
	`(?i)(\\?["']` + credentialFlag + `\\?["'][ \t]*,[ \t]*)` +
		`(?:(")-?(?:[^"\\\n-]|\\.)(?:[^"\\\n]|\\.)*"|(')-?[^'\n-][^'\n]*'|(\\")-?[^"\\\n-]` + escapedStringBody + `\\")([\s)\]},'"\\]|$)`)

func redactArgvLists(line []byte) []byte {
	return argvListRe.ReplaceAllFunc(line, func(m []byte) []byte {
		if bytes.HasPrefix(bytes.TrimLeft(m, `\"'`), []byte("--no-")) {
			return m // takes no value
		}
		return argvListRe.ReplaceAll(m, []byte("${1}${2}${3}${4}[REDACTED]${2}${3}${4}${5}"))
	})
}

// Building blocks for wekaCLIPasswordRe: zero or more options (the weka CLI's
// valueless flags first, as defined in the CLI's common parameters plus those
// of the listed commands, then options that take a value) and one positional
// (non-option) argument. Same-line only.
const (
	cliOpts       = `(?:[ \t]+(?:--(?:debug|force|json|no-restart|help|verbose|raw-units|utc|no-header|confirmation|without-agent|purge|restart|pack)|(?-i:-[hJRUfv]))\b|[ \t]+--?[A-Za-z][\w-]*(?:=\S*|[ \t]+[^\s-]\S*))*`
	cliPositional = `[ \t]+[^\s-]\S*`
)

// bareValue is an unquoted assignment value. It may not start with a quote or
// backslash. Closing brackets are part of the value when more value follows
// (a password like Xy)9k}Lm), but trailing ones are left as structure:
// (secret=x) and Config{password=x} keep their closing bracket.
const bareValue = `(?:[^\s"',;&\\)}\]]|[)}\]]+[^\s"',;&\\)}\]])(?:[^\s"',;&)}\]]|[)}\]]+[^\s"',;&)}\]])*`

// nonSecretAssignmentNames are names that end in a credential word but whose
// value is known not to be a secret (WEKA's token-timeout event).
// Add entries here only when the value is provably non-secret.
//
// Known over-redaction cases (accepted trade-offs; to fix in a future PR):
//   - "Speculative Store Bypass: pass" — the bare "pass" rule redacts the CPU
//     mitigation status line from /proc/cpuinfo and kernel security output.
//   - "max_tokens=4096" — redacted by the "token" pattern; appears in LLM/API
//     config that may show up in operator or application logs.
var nonSecretAssignmentNames = map[string]bool{"max_mount_token": true}

// cliPasswordPositions lists weka CLI commands that take a password, join
// secret, join token or secret key as a positional argument, with the 1-based
// position of that argument among the positionals (from the CLI definitions
// in 4.4 and 5.1). With a password left out the CLI prompts for it, which is
// the safe use; these entries catch the command lines (shell history, ps,
// logs) where it was typed inline.
var cliPasswordPositions = []struct {
	path string
	pos  int
}{
	{"user login", 2},
	{"user passwd", 1},
	{"user add", 3},
	{"user ldap setup", 9},
	{"user ldap setup-ad", 4},
	{"tenant create", 3},
	{"org create", 3},
	{"smb domain join", 2},
	{"smb domain leave", 2},
	{"nfs ldap setup-ad-nokrb", 5},
	{"nfs ldap setup-openldap", 4},
	{"cluster container join-secret", 2},
	{"cluster container join-token", 2},
	{"local resources join-secret", 1},
	{"local resources join-token", 1},
	{"cluster license payg", 2},
	{"s3 bucket migrate attach", 4},
	{"nfs kerberos registration setup-ad", 3},
	{"debug smb user", 2},
	{"driver sign", 3},
	{"cloud update", 4},
}

// buildWekaCLIPasswordRe builds one regexp for all cliPasswordPositions:
// "weka", the subcommand words, the positionals before the password (options
// with values may appear anywhere), then the password itself, quoted or bare.
// Group 1 is everything before the password.
func buildWekaCLIPasswordRe() *regexp.Regexp {
	alts := make([]string, 0, len(cliPasswordPositions))
	for _, c := range cliPasswordPositions {
		words := strings.Fields(c.path)
		for i, w := range words {
			words[i] = regexp.QuoteMeta(w)
		}
		alt := strings.Join(words, cliOpts+`[ \t]+`) + cliOpts
		for i := 1; i < c.pos; i++ {
			alt += cliPositional + cliOpts
		}
		alts = append(alts, alt)
	}
	return regexp.MustCompile(`(?i)(\bweka` + cliOpts + `[ \t]+(?:` + strings.Join(alts, "|") + `)[ \t]+)` +
		`(?:"[^"\n]*"|'[^'\n]*'|\\"` + escapedStringBody + `\\"|\\+"[^"\\\n]*\\+"|(?:[^\s"'\\-]|\\+[^\s"'\\])(?:[^\s"'\\]|\\+[^\s"'\\])*)`)
}

// toolPasswordRe matches the password options of other command-line tools,
// which have no name to go by (sshpass -p x, curl -u user:x). Group 1 is
// everything before the value, 2 to 4 its quote, 5 what follows the quote.
// echoPasswordRe is a password piped into a tool (echo user:x | chpasswd).
// redactToolPasswords runs them only on lines that name one of the tools.
var (
	toolPasswordRe = regexp.MustCompile(`(\b(?:` + strings.Join([]string{
		// Not the options of the command that sshpass runs (ssh -p 22).
		`sshpass(?:\\?["'],[ \t]*|(?:[ \t]+-(?:v|P[ \t]*\S+))*[ \t]+)` + toolFlag(`-p`),
		`pcs` + toolArgs + toolFlag(`-p`),
		`ldap[a-z]+` + toolArgs + toolFlag(`-w`),
		`ipmitool` + toolArgs + toolFlag(`-P`),
		`ipmitool` + toolArgs + `user[ \t]+set[ \t]+password[ \t]+\w+[ \t]+`,
		`curl` + toolArgs + toolFlag(`-[A-Za-z]*[uU]\b|--(?:proxy-)?user\b|-[uU]`),
		`(?:net[ \t]+ads|smbclient)` + toolArgs + toolFlag(`-U`),
		`(?:mysql[a-z]*|mariadb[a-z-]*)` + toolArgs + toolFlag(`-p`),
		`aws` + toolArgs + `configure[ \t]+set[ \t]+[\w.-]*(?:secret_access_key|session_token)[ \t]+`,
	}, "|") + `))` +
		`(?:(?:(")(?:[^"\\\n]|\\.)+"|(')[^'\n]+'|(\\")` + escapedStringBody + `\\")([\s;|&)\]},'"\\]|$)` +
		`|["'][^\s"',:;\])}][^"'\n]*$` + // cut before the closing quote
		// A bare word, which may go on with a quoted part (user:'x').
		`|[^\s"'\\;|&<>()-](?:[^\s"'\\]|\\[^\s"']|"[^\s"',:;\])}][^"\n]*"|'[^\s"',:;\])}][^'\n]*'|\\"[^\s"',:;\])}\\][^"\\\n]*\\")*)`)
	echoPasswordRe = regexp.MustCompile(
		`(\b(?:echo|printf)[ \t]+(?:-[a-zA-Z]+[ \t]+)?)(?:"[^"\n]*"|'[^'\n]*'|` + echoText + `)` + echoText + `*?([ \t]*\|[ \t]*(?:(?:` + sudoCmd + `[ \t]+)?` + toolDir + `(?:chpasswd|passwd|adcli|kinit)\b|` + sudoCmd + `[ \t]+-[A-Za-z]*S\b|[^|\n]*--password-stdin))`)
)

// echoText is a part of what echo prints. It does not run on into the next
// command, the next line of a script or, in JSON, the next string.
const echoText = `(?:"[^\s"',:}\]][^"\n]*"|'[^\s"',:}\]][^'\n]*'|[^|;"'\\\n]|\\[^n\n])`

const (
	toolDir = `(?:/[\w./-]*/)?`
	sudoCmd = toolDir + `sudo(?:[ \t]+(?:-[ugpU][ \t]+\S+|-\S+))*?`
)

// toolArgs is what may stand between a tool's name and one of its options:
// other arguments of the same command. A shell separator ends it, unless it is
// inside an argument (http://h/?a=1&b=2). The name may be quoted, as in an
// argument list ['curl', '-u', 'x'].
const toolArgs = `(?:\\?["'],[ \t]*|[ \t]+)(?:(?:"[^"\n]*"|'[^'\n]*'|[^\s;|&](?:[;|&]+[^\s;|&]+)+|[^\n;|&])*?(?:[ \t]|["'],))??`

// toolFlag is an option with its value right behind it, after spaces, or as
// the next element of an argument list.
func toolFlag(flag string) string {
	return `(?:(?:` + flag + `)[ \t]*|\\?["'](?:` + flag + `)\\?["'],[ \t]*)`
}

// toolHints: a line can match toolPasswordRe or echoPasswordRe only if it has
// the first word of a row and one of the others.
var toolHints = [][][]byte{
	{[]byte("-p"), []byte("sshpass"), []byte("pcs"), []byte("ipmitool"), []byte("mysql"), []byte("mariadb")},
	{[]byte("-w"), []byte("ldap")},
	{[]byte("-u"), []byte("ads"), []byte("smbclient")},
	{[]byte("curl"), []byte("-")},
	{[]byte("configure"), []byte("aws")},
	{[]byte("password"), []byte("ipmitool")},
	{[]byte("|"), []byte("echo"), []byte("printf")},
}

func mayHoldToolPassword(lower []byte) bool {
	for _, row := range toolHints {
		if !bytes.Contains(lower, row[0]) {
			continue
		}
		for _, w := range row[1:] {
			if bytes.Contains(lower, w) {
				return true
			}
		}
	}
	return false
}

func redactToolPasswords(line []byte) []byte {
	line = toolPasswordRe.ReplaceAll(line, []byte("${1}${2}${3}${4}[REDACTED]${2}${3}${4}${5}"))
	return echoPasswordRe.ReplaceAll(line, []byte("${1}[REDACTED]${2}"))
}

// auditCommandRe matches the audit records that hold a command line, as
// written by auditd, the journal and the kernel (1309 is EXECVE, 1327
// PROCTITLE, 1123 USER_CMD). SYSCALL records also have a0= to a3=, but those
// are register values.
var auditCommandRe = regexp.MustCompile(
	`\btype=(?:EXECVE|PROCTITLE|USER_CMD|1309|1327|1123) (?:msg=)?audit\(|\baudit(?:\[\d+\])?: (?:EXECVE|PROCTITLE|USER_CMD) `)

// auditArgRe is one argument of an EXECVE record or the command of the other
// two: in quotes (escaped in a JSON string), or in hex when it holds a space,
// a quote or a control character. A long argument is written in parts
// (a1[0]=, a1[1]=).
var auditArgRe = regexp.MustCompile(`\b(a\d+(?:\[\d+\])?|proctitle|cmd)=(\\?"[^"]*"?|[0-9A-Fa-f]+)`)

func mayHoldAuditCommand(lower []byte) bool {
	return bytes.Contains(lower, []byte("audit")) &&
		(bytes.Contains(lower, []byte("execve")) || bytes.Contains(lower, []byte("proctitle")) ||
			bytes.Contains(lower, []byte("user_cmd")) || bytes.Contains(lower, []byte("type=1")))
}

// redactAuditLine replaces the arguments in an audit record, except the
// program name a0, if the decoded command line holds a secret. They are also
// replaced when that cannot be told: in a record with an argument in parts,
// and in one that only continues the argument list of the record before it.
// Other records are returned unchanged.
func redactAuditLine(line []byte) []byte {
	if !auditCommandRe.Match(line) {
		return line
	}
	ms := auditArgRe.FindAllSubmatchIndex(line, -1)
	var args []string
	hide := false
	for i, m := range ms {
		name, v := string(line[m[2]:m[3]]), line[m[4]:m[5]]
		if strings.HasSuffix(name, "]") || i == 0 && name[0] == 'a' && name != "a0" {
			hide = true
		}
		if v[0] == '"' || v[0] == '\\' {
			args = append(args, strings.Trim(string(v), `\"`))
		} else {
			text := make([]byte, len(v)/2)
			n, _ := hex.Decode(text, v) // what comes before an error counts
			args = append(args, strings.Split(string(text[:n]), "\x00")...)
		}
	}
	text := strings.Join(args, " ")
	for i, a := range args {
		hide = hide || i < len(args)-1 && endsWithBareCredentialFlag([]byte(a))
		// Quoted, so that a separator in an argument does not end the command.
		if strings.ContainsAny(a, " \n;|&") {
			args[i] = `"` + strings.NewReplacer(`"`, "'", "\n", " ").Replace(a) + `"`
		}
	}
	if !hide && redactText(text) == text {
		if text = strings.Join(args, " "); redactText(text) == text {
			return line
		}
	}
	var out []byte
	last := 0
	for _, m := range ms {
		if string(line[m[2]:m[3]]) != "a0" {
			out = append(append(out, line[last:m[4]]...), "[REDACTED]"...)
			last = m[5]
		}
	}
	return append(out, line[last:]...)
}

// redactAssignments applies assignmentRe, skipping only matches whose quoted
// "value" is really the end of the string the name sits in, e.g.
// ["VAULT_TOKEN=","HOME=/root"] or ?token=","next". Everything else is
// redacted: over-redacting is acceptable, leaking is not. After a skipped
// match the search resumes at the value, so a real assignment right after it
// is still found.
func redactAssignments(b []byte) []byte {
	var out []byte
	last, pos := 0, 0
	for pos < len(b) {
		m := assignmentRe.FindSubmatchIndex(b[pos:])
		if m == nil {
			break
		}
		ns, vs, ve := pos+m[0], pos+m[2], pos+m[3]
		if skipAssignmentValue(b, ns, vs, ve) {
			pos = vs
			continue
		}
		out = append(out, b[last:vs]...)
		out = append(out, "[REDACTED]"...)
		last, pos = ve, ve
	}
	if out == nil {
		return b
	}
	return append(out, b[last:]...)
}

func skipAssignmentValue(b []byte, nameStart, vs, ve int) bool {
	rawName := bytes.TrimRight(b[nameStart:vs], " \t=>")
	name := bytes.ToLower(bytes.TrimRight(rawName, `"'\`))
	if nonSecretAssignmentNames[string(name)] {
		return true
	}
	// A quoted name ("PASSWORD"="x", "password" => "x") is an assignment in
	// its own right, not the end of a string the name sits in.
	quotedName := false
	if n := len(rawName); n > 0 && nameStart > 0 {
		c := rawName[n-1]
		quotedName = (c == '"' || c == '\'') && b[nameStart-1] == c
	}
	v := b[vs:ve]
	// Already redacted by an earlier pass (--token=[REDACTED]).
	if bytes.HasPrefix(v, []byte("[REDACTED")) {
		return true
	}
	var quote []byte
	switch {
	case v[0] == '"' || v[0] == '\'':
		quote = v[:1]
	case bytes.HasPrefix(v, []byte(`\"`)):
		quote = v[:2]
	default:
		return false
	}
	// The name sits right after a quote of the same kind, so this "value"
	// starts with the closing quote of the string the name is in.
	if !quotedName && nameStart >= len(quote) && bytes.Equal(b[nameStart-len(quote):nameStart], quote) {
		return true
	}
	// A "value" that is only punctuation (",", ", ", "]," ...) is the end of
	// one string and the start of the next (["export TOKEN=","-v"]), never a
	// secret. Anything else in quotes is redacted.
	inner := v[len(quote) : len(v)-len(quote)]
	return len(bytes.Trim(inner, " \t,:;[]{}()")) == 0
}

// redactSensitiveValues applies value-shape redaction that the key-name passes
// miss: HTTP Authorization headers, CLI flag values, bare Weka SRT and Vault
// tokens, NAME=value assignments, positional weka CLI passwords, URL logins
// and the password options of other tools.
// Safe to run on arbitrary text — content without matches is returned unchanged.
func redactSensitiveValues(b []byte) []byte {
	b = redactAuthHeaders(b)
	b = cliFlagRe.ReplaceAll(b, []byte("${1}[REDACTED]"))
	b = cliFlagQuotedRe.ReplaceAll(b, []byte("${1}[REDACTED]${2}"))
	b = redactArgvLists(b)
	b = srtTokenRe.ReplaceAll(b, []byte("[REDACTED]"))
	b = redactAssignments(b)
	b = vaultTokenRe.ReplaceAll(b, []byte("[REDACTED]"))
	b = wekaCLIPasswordRe.ReplaceAll(b, []byte("${1}[REDACTED]"))
	b = urlCredentialsRe.ReplaceAll(b, []byte("${1}${2}[REDACTED]@"))
	return redactToolPasswords(b)
}

// credentialHints are lowercase substrings at least one of which appears in
// every line any redaction pattern can match. Lines without one (most log
// lines) skip all regular expressions.
var credentialHints = [][]byte{
	[]byte("pass"), []byte("pwd"), []byte("token"), []byte("secret"), []byte("key"),
	[]byte("auth"), []byte("credential"), []byte("role"), []byte("srt"), []byte("hvs."), []byte("hvb."), []byte("hvr."),
}

// cliPasswordHints: a line can hold a positional weka CLI password only if it
// has "weka" and one of these subcommand words.
var cliPasswordHints = [][]byte{
	[]byte("login"), []byte("passwd"), []byte("add"), []byte("create"), []byte("setup"), []byte("domain"), []byte("payg"), []byte("attach"),
	[]byte("smb"), []byte("sign"), []byte("cloud"),
}

// lineMayHoldSecret is the cheap prefilter for redactLine; lower is the line
// with ASCII letters lowercased.
func lineMayHoldSecret(lower []byte) bool {
	for _, h := range credentialHints {
		if bytes.Contains(lower, h) {
			return true
		}
	}
	if bytes.Contains(lower, []byte("weka")) {
		for _, h := range cliPasswordHints {
			if bytes.Contains(lower, h) {
				return true
			}
		}
	}
	return mayHoldURLCredentials(lower) || mayHoldToolPassword(lower) || mayHoldAuditCommand(lower)
}

func mayHoldURLCredentials(line []byte) bool {
	return bytes.IndexByte(line, '@') >= 0 && bytes.Contains(line, []byte("://"))
}

// keyWordsBeforeColon and keyWordsBeforeEquals are the lowercase words that
// sensitiveKeyRe must see right before ":" and assignmentRe right before "="
// (spaces/tabs allowed in between), each also with a trailing "s" because
// both regexes accept the plural. wordBefore uses them as a fast prefilter,
// so the regexes only run on lines that can match ("key" stands for every
// name that ends in it).
var (
	keyWordsBeforeColon  = splitWords("password passwd passphrase pwd pass token secret secret_id secret-id secretid role_id role-id roleid auth authtok credential key")
	keyWordsBeforeEquals = splitWords("password passwd passphrase secret secret_id secret-id secretid role_id role-id roleid token authtok credential _pass _pwd pgpass sshpass key")
)

// splitWords returns the words of s, each also with a trailing "s".
func splitWords(s string) [][]byte {
	var out [][]byte
	for _, w := range strings.Fields(s) {
		out = append(out, []byte(w), []byte(w+"s"))
	}
	return out
}

// wordBefore reports whether some sep in lower is preceded (after optional
// whitespace, and with skipQuote one optional closing quote, plain or
// backslash-escaped) by one of words.
func wordBefore(lower []byte, sep byte, words [][]byte, skipQuote bool) bool {
	off := 0
	for {
		i := bytes.IndexByte(lower[off:], sep)
		if i < 0 {
			return false
		}
		j := off + i
		for j > 0 && isRegexpSpace(lower[j-1]) {
			j--
		}
		if skipQuote && j > 0 && (lower[j-1] == '"' || lower[j-1] == '\'') {
			j--
			if j > 0 && lower[j-1] == '\\' {
				j--
			}
		}
		for _, w := range words {
			if bytes.HasSuffix(lower[:j], w) {
				return true
			}
		}
		off += i + 1
	}
}

// quotedKeyWords holds a lowercase literal from every credential word of the
// quoted-key patterns ("key" covers api_key, private-key, access_key, ...,
// "role" role_id).
var quotedKeyWords = [][]byte{
	[]byte("pass"), []byte("pwd"), []byte("token"), []byte("secret"), []byte("auth"), []byte("credential"), []byte("key"), []byte("role"),
}

// hasQuotedCredentialKey is the prefilter for the quoted-key patterns:
// jsonSensitiveValueRe, jsonUnclosedValueRe and the array patterns take the
// double quote as quote, jsonSingleQuotedValueRe the single quote. b must hold
// a jsonKeyName between two quote characters, followed, after optional
// whitespace, by a colon.
func hasQuotedCredentialKey(b []byte, quote byte) bool {
	off := 0
	for {
		i := bytes.IndexByte(b[off:], ':')
		if i < 0 {
			return false
		}
		off += i + 1
		if name := quotedKeyBefore(b, off-1, quote); hasCredentialHint(name) && credentialNameRe.Match(name) {
			return true
		}
	}
}

// quotedKeyBefore returns the key name in quotes that ends right before the
// colon at b[colon], after optional whitespace, or nil.
func quotedKeyBefore(b []byte, colon int, quote byte) []byte {
	end := colon
	for end > 0 && isRegexpSpace(b[end-1]) {
		end--
	}
	if end == 0 || b[end-1] != quote {
		return nil
	}
	end--
	start := end
	for start > 0 && isKeyByte(b[start-1]) {
		start--
	}
	if start == 0 || b[start-1] != quote {
		return nil
	}
	return b[start:end]
}

// hasCredentialHint reports whether a key name can match one of the name
// patterns: it holds one of quotedKeyWords, or a non-ASCII letter that may
// fold to a letter of one (foldsToASCII).
func hasCredentialHint(name []byte) bool {
	if len(name) == 0 {
		return false
	}
	lower := asciiLower(name)
	for _, w := range quotedKeyWords {
		if bytes.Contains(lower, w) {
			return true
		}
	}
	return foldsToASCII(name)
}

// isKeyByte reports whether c is in [\w.-] or part of a non-ASCII letter.
func isKeyByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_' || c == '.' || c == '-' || c >= 0x80
}

// isRegexpSpace reports whether c is in RE2's \s class ([\t\n\f\r ]).
func isRegexpSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

// foldsToASCII reports whether line holds one of the two non-ASCII letters
// that Go's case-insensitive matching folds to an ASCII letter: U+212A
// (Kelvin sign, k) and U+017F (long s, s). asciiLower cannot see those, so
// such lines skip the literal prefilters and get every pattern.
func foldsToASCII(line []byte) bool {
	return bytes.Contains(line, []byte("\u212a")) || bytes.Contains(line, []byte("\u017f"))
}

// asciiLower returns a copy of b with ASCII letters lowercased. Unlike
// bytes.ToLower it never changes the length, so offsets stay aligned with b.
func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// redactLine applies the per-line passes: audit records, the YAML/text key
// pass (not for JSON documents, where it would cut structure), the quoted-key
// passes (JSON, Python dict and escaped JSON inside text) and the value passes.
// Each pattern runs only if the line has the literal it cannot match without
// (lower is the original line with ASCII letters lowercased); the result is
// the same as running redactSensitiveValues and the key passes on every line.
// With filtered false every pattern runs (lines with foldsToASCII letters).
func redactLine(line, lower []byte, isJSONDoc, filtered bool) []byte {
	has := func(s string) bool { return !filtered || bytes.Contains(lower, []byte(s)) }
	hasByte := func(c byte) bool { return !filtered || bytes.IndexByte(lower, c) >= 0 }
	if !filtered || mayHoldAuditCommand(lower) {
		line = redactAuditLine(line)
	}
	if !isJSONDoc && (!filtered || wordBefore(lower, ':', keyWordsBeforeColon, false)) {
		line = redactSensitiveYAMLLine(line)
	}
	if !filtered || hasQuotedCredentialKey(lower, '"') {
		// The unclosed patterns run first: a closed-pattern match on a cut
		// value (taking an escaped quote as the end) would hide the rest.
		line = redactUnclosedTail(line, jsonUnclosedArrayRe, `["[REDACTED]"`)
		line = redactUnclosedTail(line, jsonUnclosedValueRe, `"[REDACTED]`)
		line = jsonSensitiveValueRe.ReplaceAll(line, []byte(`$1"[REDACTED]"`))
		line = jsonSensitiveArrayRe.ReplaceAll(line, []byte(`$1["[REDACTED]"]`))
	}
	if has(`\"`) && hasByte(':') {
		line = jsonEscapedValueRe.ReplaceAll(line, []byte(`${1}[REDACTED]${2}`))
	}
	if !filtered || hasQuotedCredentialKey(lower, '\'') {
		line = jsonSingleQuotedValueRe.ReplaceAll(line, []byte(`$1'[REDACTED]'`))
	}
	if has("authorization") {
		line = redactAuthHeaders(line)
	}
	if has("--") {
		line = cliFlagRe.ReplaceAll(line, []byte("${1}[REDACTED]"))
		line = cliFlagQuotedRe.ReplaceAll(line, []byte("${1}[REDACTED]${2}"))
		line = redactArgvLists(line)
	}
	if has("srt") {
		line = srtTokenRe.ReplaceAll(line, []byte("[REDACTED]"))
	}
	if !filtered || wordBefore(lower, '=', keyWordsBeforeEquals, true) {
		line = redactAssignments(line)
	}
	if has("hvs.") || has("hvb.") || has("hvr.") {
		line = vaultTokenRe.ReplaceAll(line, []byte("[REDACTED]"))
	}
	if has("weka") {
		line = wekaCLIPasswordRe.ReplaceAll(line, []byte("${1}[REDACTED]"))
	}
	if !filtered || mayHoldURLCredentials(line) {
		line = urlCredentialsRe.ReplaceAll(line, []byte("${1}${2}[REDACTED]@"))
	}
	if !filtered || mayHoldToolPassword(lower) {
		line = redactToolPasswords(line)
	}
	return line
}

// looksLikeJSON reports whether b starts with { or [ after whitespace.
func looksLikeJSON(b []byte) bool {
	trimmed := bytes.TrimLeft(b, " \t\r\n")
	return len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')
}

// isJSONDocument reports whether b is one valid JSON document. Only those
// skip the line-based key pass, which would cut JSON structure. Starting with
// { or [ is not enough: kubectl logs --prefix lines start with "[pod/...]",
// dmesg lines with "[   12.3]", and JSON cut short by a timeout or followed
// by a trailer line does not parse; all of these keep the line pass.
func isJSONDocument(b []byte) bool {
	return looksLikeJSON(b) && json.Valid(bytes.TrimLeft(b, " \t\r\n"))
}

// redactSensitive redacts credentials in collected text. Three passes work
// across lines: private key blocks, whole JSON values (join_secret is a
// multi-line array) and name/value pairs. Then every line that contains a
// credential hint gets redactLine (without the line-based key pass for a valid
// JSON document); other lines are copied unchanged, which keeps this fast on
// large logs. Safe to call on arbitrary command output: content without
// sensitive keys is returned unchanged.
func redactSensitive(b []byte) []byte { return guardRedaction(b, redactAll) }

// guardRedaction returns redact(b), or a note in place of the content if
// redact panics: one odd file must not end the whole collection, and its text
// must not be stored as it is.
func guardRedaction(b []byte, redact func([]byte) []byte) (out []byte) {
	defer func() {
		if r := recover(); r != nil {
			out = []byte(fmt.Sprintf("[left out: %d bytes, the redaction failed: %v]\n", len(b), r))
			fmt.Fprintf(os.Stderr, "[WARN]  %s", out)
			fmt.Fprintf(debugLog, "[WARN]  %s", out)
		}
	}()
	return redact(b)
}

func redactAll(b []byte) []byte {
	isJSONDoc := isJSONDocument(b)
	b = redactNameValuePairs(redactSensitiveJSON(redactPEM(b)))
	lower := asciiLower(b)
	out := make([]byte, 0, len(b)) // grows by append when a line gets longer
	start := 0
	for {
		end := bytes.IndexByte(b[start:], '\n')
		last := end < 0
		if last {
			end = len(b)
		} else {
			end += start
		}
		line, lline := b[start:end], lower[start:end]
		if foldsToASCII(line) {
			line = redactLine(line, lline, isJSONDoc, false)
		} else if lineMayHoldSecret(lline) {
			line = redactLine(line, lline, isJSONDoc, true)
		}
		out = append(out, line...)
		if last {
			break
		}
		out = append(out, '\n')
		start = end + 1
	}
	return redactSplitFlagValues(out)
}

// redactText is redactSensitive for a string.
func redactText(s string) string { return string(redactSensitive([]byte(s))) }

// bareCredentialFlagRe is a credential-named flag token with no value.
var bareCredentialFlagRe = regexp.MustCompile(
	`(?i)^` + credentialFlag + `$`)

// quotedElementRe is a line that holds one quoted element of an argument
// list: "x", in JSON, - "x" in YAML. Group 1 is what stands before it, 2 the
// element.
var quotedElementRe = regexp.MustCompile(`^([ \t]*(?:- +)?["'])(.*?)["']?,?[ \t\r]*$`)

// redactSplitFlagValues handles argv printed one element per line, as in
// kubectl describe Args/Command and in JSON and YAML lists: a line whose last
// token is a credential flag without a value ("--api-token") has the next
// line, which holds the whole value (spaces and quotes included), redacted
// unless it is another option. All other patterns stay on one line.
func redactSplitFlagValues(b []byte) []byte {
	if !bytes.Contains(b, []byte("--")) {
		return b
	}
	var out []byte
	last, start := 0, 0 // b[last:] not yet copied to out
	var flagLine []byte // the line before, if it ends in such a flag
	for {
		end := bytes.IndexByte(b[start:], '\n')
		if end < 0 {
			end = len(b)
		} else {
			end += start
		}
		line := b[start:end]
		if flagLine != nil {
			if red, ok := redactArgValue(flagLine, line); ok {
				out = append(out, b[last:start]...)
				out = append(out, red...)
				last = end
			}
		}
		flagLine = nil
		if endsWithBareCredentialFlag(line) {
			flagLine = line
		}
		if end == len(b) {
			break
		}
		start = end + 1
	}
	if out == nil {
		return b
	}
	return append(out, b[last:]...)
}

// endsWithBareCredentialFlag reports whether the last token of line, or the
// quoted list element on it, is a credential flag still waiting for its
// value. A --no-... flag takes none.
func endsWithBareCredentialFlag(line []byte) bool {
	t := bytes.TrimRight(line, " \t\r")
	tok := t[bytes.LastIndexAny(t, " \t")+1:]
	if before := bytes.TrimSpace(t[:len(t)-len(tok)]); len(before) == 0 || string(before) == "-" {
		tok = bytes.Trim(tok, `"',`)
	}
	return bytes.HasPrefix(tok, []byte("--")) && !bytes.HasPrefix(tok, []byte("--no-")) && bareCredentialFlagRe.Match(tok)
}

// redactArgValue replaces the value on line (everything after the indent,
// up to trailing whitespace) with [REDACTED] unless the line is empty, an
// option (-x/--x) or already redacted. An argv element printed on its own
// line can hold spaces and quotes, so the whole line is the value. If the
// flag before it is an element of a JSON or YAML list, so must the value be.
func redactArgValue(flagLine, line []byte) ([]byte, bool) {
	i := len(line) - len(bytes.TrimLeft(line, " \t"))
	j := len(bytes.TrimRight(line, " \t\r"))
	flag := bytes.TrimSpace(flagLine)
	elem, item := bytes.CutPrefix(flag, []byte("- "))
	whole := !bytes.ContainsAny(bytes.TrimSpace(elem), " \t") // the line is just the flag
	item = item && whole
	if item {
		if !bytes.HasPrefix(line[i:], []byte("- ")) {
			return line, false
		}
		i += 2
	}
	option := []byte("-")
	if item || whole && (flag[0] == '"' || flag[0] == '\'') {
		if m := quotedElementRe.FindSubmatchIndex(line); m != nil {
			i, j = m[4], m[5]
			option = []byte("--")
		} else if !item {
			return line, false
		}
	}
	if j <= i || bytes.HasPrefix(line[i:], option) || bytes.HasPrefix(line[i:], []byte("[REDACTED]")) {
		return line, false
	}
	out := append(append(append([]byte{}, line[:i]...), "[REDACTED]"...), line[j:]...)
	return out, true
}

// ─── anonymizer ──────────────────────────────────────────────────────────────
//
// Replaces identifying values in collected content while preserving enough
// structure for support engineers to follow a node across files without
// consulting the mapping key.
//
// Replacement scheme (one consistent level — no light/medium/heavy):
//   hostname  cst1                              → host-1   (trailing digits preserved)
//   hostname  weka-prod-edge-7                  → host-7
//   hostname  mainnode (no digits)              → host-a   (a-z fallback counter)
//   IPv4      10.0.94.110                       → x.x.x.110
//   IPv6      fe80::1c34:daff:fe41:0522         → xxxx::xxxx:xxxx:xxxx:0522
//   MAC       1c:34:da:41:05:22                 → xx:xx:xx:41:05:22
//   cluster   weka-cst                          → weka-cluster
//   GUID      5ebea9ae-d1ed-...                 → xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
//   FQDN      cst.wekaad.net                    → example.invalid
//   NetBIOS   weka-smb                          → cluster-smb
//   user      vragosta (named, non-universal)   → user-1   (counter)
//
// What's deliberately NOT touched: container names (drives0/compute0/...),
// PIDs, drive/node random UIDs, role/status strings.

// Matches a literal IPv4 address in arbitrary text (may overmatch version
// strings like "1.2.3.4" — accepted; they get masked to "x.x.x.4" which is
// harmless).
var ipv4Re = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

// Matches MAC addresses in colon-separated form (lowercase or uppercase hex).
var macRe = regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b`)

// Matches complete IPv6 addresses in three forms so each address is consumed
// in a single match — the previous single-alternative pattern split compressed
// addresses at ::, leaving host-identifier groups after :: unmasked.
//
//	h[:{h}]...::h[:{h}]...  groups before and optionally after ::  (fe80::1, 2001:db8::8a2e:370:7334)
//	::h[:{h}]...             leading :: with trailing groups         (::1, ::ffff:c0a8:1)
//	full form (5-8 groups)   no ::                                   (2001:db8:85a3:0:0:8a2e:370:7334)
//
// The 5-group minimum on the full form keeps timestamps (3 groups) and PCI
// slot IDs (3-4 groups) from matching; those are handled by maskIPv6's guard.
var ipv6Re = regexp.MustCompile(
	`\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6}::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6})?\b` +
		`|` +
		`::[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6}\b` +
		`|` +
		`\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){4,7}\b`)

// trailingDigitsRe extracts the trailing run of digits from a hostname.
var trailingDigitsRe = regexp.MustCompile(`(\d+)$`)

// anonymizer redacts identifying values from collected content. Built once
// per run from cluster discovery and applied at every content-write site.
type anonymizer struct {
	enabled bool

	// Direct literal replacements (hostnames, FQDNs, cluster name, GUID,
	// NetBIOS, AD domain, named users). Built from cluster discovery up-front;
	// applied via a single strings.Replacer pass for speed.
	mapHostnames map[string]string
	mapFQDNs     map[string]string
	mapDomains   map[string]string
	mapNetBIOS   map[string]string
	mapClusterID map[string]string // cluster name + cluster GUID
	mapFSNames   map[string]string // weka filesystem names
	mapUsers     map[string]string // AD admin + S3 service accounts (non-universal only)

	// Lazily-built maps (regex-discovered values seen at write time).
	mapIPs  map[string]string
	mapMACs map[string]string

	// Pre-built fast replacer for fixed mappings (constructed in finalize()).
	replacer *strings.Replacer

	// Counter for hostname collisions (host-1, host-1b, host-1c, ...) and
	// hostnames without trailing digits (host-a, host-b, ...).
	hostCollisionTags map[string]int // base "host-1" → next tag index
	hostLetterIdx     int            // counter for digit-less fallbacks

	// Counters for fs-N and user-N pools.
	fsCollisionTags map[string]int
	fsLetterIdx     int
	userCounter     int

	mu sync.Mutex // protects lazy IP/MAC maps
}

// newAnonymizer creates a disabled anonymizer when enabled=false (Apply
// returns input unchanged) or an empty enabled anonymizer ready to be
// populated by addHostname / addCluster etc.
func newAnonymizer(enabled bool) *anonymizer {
	return &anonymizer{
		enabled:           enabled,
		mapHostnames:      make(map[string]string),
		mapFQDNs:          make(map[string]string),
		mapDomains:        make(map[string]string),
		mapNetBIOS:        make(map[string]string),
		mapClusterID:      make(map[string]string),
		mapFSNames:        make(map[string]string),
		mapUsers:          make(map[string]string),
		mapIPs:            make(map[string]string),
		mapMACs:           make(map[string]string),
		hostCollisionTags: make(map[string]int),
		fsCollisionTags:   make(map[string]int),
	}
}

// addHostname registers a real hostname for masking. Trailing digits are
// preserved (cst1 → host-1); collisions get a letter suffix (host-1b);
// digit-less hostnames fall back to host-a, host-b, ...
func (a *anonymizer) addHostname(real string) string {
	if !a.enabled || real == "" {
		return real
	}
	if existing, ok := a.mapHostnames[real]; ok {
		return existing
	}
	var masked string
	if m := trailingDigitsRe.FindString(real); m != "" {
		base := "host-" + m
		// Resolve collisions deterministically.
		taken := false
		for _, v := range a.mapHostnames {
			if v == base {
				taken = true
				break
			}
		}
		if !taken {
			masked = base
		} else {
			a.hostCollisionTags[base]++
			// First collision gets 'b', second 'c', etc. — the no-suffix
			// "host-1" form is taken by the original.
			masked = base + string(rune('a'+a.hostCollisionTags[base]))
		}
	} else {
		masked = "host-" + string(rune('a'+a.hostLetterIdx))
		a.hostLetterIdx++
	}
	a.mapHostnames[real] = masked
	return masked
}

// addFQDN registers an FQDN. The first label uses the hostname rule; the rest
// is replaced with example.invalid (RFC 2606 reserved — guaranteed unresolvable).
func (a *anonymizer) addFQDN(fqdn string) string {
	if !a.enabled || fqdn == "" || !strings.Contains(fqdn, ".") {
		return fqdn
	}
	if existing, ok := a.mapFQDNs[fqdn]; ok {
		return existing
	}
	first, _, _ := strings.Cut(fqdn, ".")
	masked := a.addHostname(first) + ".example.invalid"
	a.mapFQDNs[fqdn] = masked
	return masked
}

// addDomain registers a bare domain (no host portion) → example.invalid.
// Case is preserved so e.g. CST.WEKAAD.NET → EXAMPLE.INVALID (Kerberos realms).
func (a *anonymizer) addDomain(domain string) string {
	if !a.enabled || domain == "" {
		return domain
	}
	if existing, ok := a.mapDomains[domain]; ok {
		return existing
	}
	masked := "example.invalid"
	if domain == strings.ToUpper(domain) {
		masked = strings.ToUpper(masked)
	}
	a.mapDomains[domain] = masked
	return masked
}

// addNetBIOS registers a NetBIOS name → cluster-smb (constant placeholder).
func (a *anonymizer) addNetBIOS(name string) string {
	if !a.enabled || name == "" {
		return name
	}
	if existing, ok := a.mapNetBIOS[name]; ok {
		return existing
	}
	a.mapNetBIOS[name] = "cluster-smb"
	return "cluster-smb"
}

// addClusterName registers the Weka cluster name → weka-cluster.
func (a *anonymizer) addClusterName(name string) string {
	if !a.enabled || name == "" {
		return name
	}
	if existing, ok := a.mapClusterID[name]; ok {
		return existing
	}
	a.mapClusterID[name] = "weka-cluster"
	return "weka-cluster"
}

// addClusterGUID registers the cluster GUID → fully-masked UUID. Only this
// specific GUID is replaced wherever it appears; random drive/node UIDs are
// not customer-identifying and are left alone.
func (a *anonymizer) addClusterGUID(guid string) string {
	if !a.enabled || guid == "" {
		return guid
	}
	if existing, ok := a.mapClusterID[guid]; ok {
		return existing
	}
	masked := "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
	a.mapClusterID[guid] = masked
	return masked
}

// universalAccounts are usernames that exist on every Linux/AD system and
// are not customer-identifying. Kept as-is when discovered as the AD admin
// or an S3 service account name. Custom names (weka-admin, svc_join,
// pipeline-svc, etc.) get registered like any other user.
var universalAccounts = map[string]bool{
	"administrator": true, "admin": true,
	"root": true, "nobody": true, "daemon": true,
	"systemd-network": true, "systemd-resolve": true, "systemd-timesync": true,
	"sshd": true, "weka": true, "nfsnobody": true, "polkitd": true,
	"chrony": true, "dbus": true, "tcpdump": true, "operator": true,
}

// addFSName registers a Weka filesystem name for masking. Trailing digits
// are preserved (production-2 → fs-2); collisions get a letter suffix
// (fs-2, fs-2b); names without trailing digits fall back to fs-a, fs-b, ...
func (a *anonymizer) addFSName(real string) string {
	if !a.enabled || real == "" {
		return real
	}
	if existing, ok := a.mapFSNames[real]; ok {
		return existing
	}
	var masked string
	if m := trailingDigitsRe.FindString(real); m != "" {
		base := "fs-" + m
		taken := false
		for _, v := range a.mapFSNames {
			if v == base {
				taken = true
				break
			}
		}
		if !taken {
			masked = base
		} else {
			a.fsCollisionTags[base]++
			masked = base + string(rune('a'+a.fsCollisionTags[base]))
		}
	} else {
		masked = "fs-" + string(rune('a'+a.fsLetterIdx))
		a.fsLetterIdx++
	}
	a.mapFSNames[real] = masked
	return masked
}

// addUser registers a username (AD admin or S3 service account) for masking
// unless it's a universal account name (root, administrator, etc., which
// exist on every system and aren't customer-identifying).
func (a *anonymizer) addUser(real string) string {
	if !a.enabled || real == "" {
		return real
	}
	if universalAccounts[strings.ToLower(real)] {
		return real
	}
	if existing, ok := a.mapUsers[real]; ok {
		return existing
	}
	a.userCounter++
	masked := fmt.Sprintf("user-%d", a.userCounter)
	a.mapUsers[real] = masked
	return masked
}

// finalize builds the strings.Replacer from all fixed mappings. Must be
// called once after all add* calls and before Apply.
func (a *anonymizer) finalize() {
	if !a.enabled {
		return
	}
	// Build pairs sorted longest-first so e.g. "cst10" replaces before "cst1"
	// when both exist as keys.
	type pair struct{ k, v string }
	var pairs []pair
	collect := func(m map[string]string) {
		for k, v := range m {
			pairs = append(pairs, pair{k, v})
		}
	}
	collect(a.mapFQDNs) // FQDNs before hostnames so "cst1.wekaad.net" wins over "cst1"
	collect(a.mapHostnames)
	collect(a.mapDomains)
	collect(a.mapNetBIOS)
	collect(a.mapClusterID)
	collect(a.mapFSNames)
	collect(a.mapUsers)
	// Pre-discovered IPs (from cluster commands at startup) — including these
	// in the literal Replacer lets binary-content files get their cluster IPs
	// masked too, since we skip the IPv4 regex pass on binary content.
	collect(a.mapIPs)
	sort.Slice(pairs, func(i, j int) bool {
		return len(pairs[i].k) > len(pairs[j].k)
	})
	flat := make([]string, 0, len(pairs)*2)
	for _, p := range pairs {
		flat = append(flat, p.k, p.v)
	}
	a.replacer = strings.NewReplacer(flat...)
}

// ApplyLiteralOnly runs just the literal-string Replacer pass. Used for
// binary content where the IPv4/MAC regex passes could match incidental byte
// sequences and corrupt data. The Replacer does exact byte-sequence
// substitution so it is safe on any content type — it only replaces values
// it was explicitly told about (hostnames, FQDNs, cluster name, GUID, AD
// domain, and the cluster IPs we pre-discovered at startup).
func (a *anonymizer) ApplyLiteralOnly(content []byte) []byte {
	if !a.enabled || a.replacer == nil || len(content) == 0 {
		return content
	}
	return []byte(a.replacer.Replace(string(content)))
}

// Apply replaces sensitive values in content. Returns input unchanged when
// disabled. Safe to call concurrently — lazy maps are mutex-protected.
func (a *anonymizer) Apply(content []byte) []byte {
	if !a.enabled || len(content) == 0 {
		return content
	}
	// 1. Fixed literal substitutions.
	if a.replacer != nil {
		content = []byte(a.replacer.Replace(string(content)))
	}
	// 2. IPv4: mask first 3 octets, preserve last. Uses a position-aware
	//    walker so values preceded by '-' or '_' (compound version strings
	//    like MLNX_OFED_LINUX-23.10-2.1.8.0) are preserved.
	content = a.maskIPv4InContent(content)
	// 3. MAC: mask first 3 bytes, preserve last 3.
	content = macRe.ReplaceAllFunc(content, a.maskMAC)
	// 4. IPv6: mask all but the last group.
	content = ipv6Re.ReplaceAllFunc(content, a.maskIPv6)
	return content
}

// maskIPv4InContent walks content, applying maskIPv4 only when the IPv4-shaped
// value isn't preceded by '-' or '_'. Those characters mark the value as part
// of a compound version string (OFED, kernel-module versions, etc.) rather
// than an IP address — preserving them keeps useful diagnostic info readable.
func (a *anonymizer) maskIPv4InContent(content []byte) []byte {
	matches := ipv4Re.FindAllIndex(content, -1)
	if len(matches) == 0 {
		return content
	}
	var buf bytes.Buffer
	buf.Grow(len(content) + 64)
	last := 0
	for _, m := range matches {
		start, end := m[0], m[1]
		buf.Write(content[last:start])
		match := content[start:end]
		if start > 0 && (content[start-1] == '-' || content[start-1] == '_') {
			buf.Write(match) // version-suffix context, leave alone
		} else {
			buf.Write(a.maskIPv4(match))
		}
		last = end
	}
	buf.Write(content[last:])
	return buf.Bytes()
}

func (a *anonymizer) maskIPv4(b []byte) []byte {
	s := string(b)
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return b
	}
	// Skip values that look like Weka release version strings rather than
	// IP addresses. Weka major versions live in the 3..9 first-octet range
	// (current is 4.x, historical 3.x); the IPv4 regex matches version
	// strings like "4.4.10.118" identically to an IPv4. Preserving them
	// is much more useful than masking; the trade-off is leaving public
	// IPv4 addresses in 3.0.0.0/8..9.0.0.0/8 unmasked, which are rarely
	// meaningful in customer logs that mostly use RFC1918 ranges.
	if first, err := strconv.Atoi(parts[0]); err == nil && first >= 3 && first <= 9 {
		return b
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if v, ok := a.mapIPs[s]; ok {
		return []byte(v)
	}
	masked := "x.x.x." + parts[3]
	a.mapIPs[s] = masked
	return []byte(masked)
}

func (a *anonymizer) maskIPv6(b []byte) []byte {
	s := string(b)
	parts := strings.Split(s, ":")

	// True IPv6 uses "::" compressed notation (produces an empty part in
	// Split) or has many groups (full form needs 8). Timestamps (HH:MM:SS)
	// and PCI slot IDs (0000:00:1f) have only 3-4 non-empty groups and no
	// "::", so they fall through here and are returned unchanged. Loopback
	// "::1" and link-local "fe80::1" both produce at least one empty part.
	hasEmpty := false
	for _, p := range parts {
		if p == "" {
			hasEmpty = true
			break
		}
	}
	if !hasEmpty && len(parts) < 5 {
		return b
	}
	// Reject matches with no decimal digit: C++ scope expressions (abc::def,
	// dead::beef) consist entirely of hex letters and would otherwise be
	// treated as IPv6. Real IPv6 addresses almost always contain at least one
	// digit (fe80 has '8' and '0'; 2001:db8 has '2','0','0','1','8').
	hasDigit := false
	for _, c := range s {
		if c >= '0' && c <= '9' {
			hasDigit = true
			break
		}
	}
	if !hasDigit {
		return b
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if v, ok := a.mapIPs[s]; ok {
		return []byte(v)
	}
	// Preserve the last group for correlation (same strategy as IPv4).
	last := parts[len(parts)-1]
	if last == "" && len(parts) > 1 {
		last = parts[len(parts)-2]
	}
	masked := "x:x:x:x:x:x:x:" + last
	a.mapIPs[s] = masked
	return []byte(masked)
}

func (a *anonymizer) maskMAC(b []byte) []byte {
	s := string(b)
	a.mu.Lock()
	defer a.mu.Unlock()
	if v, ok := a.mapMACs[s]; ok {
		return []byte(v)
	}
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return b
	}
	masked := "xx:xx:xx:" + strings.Join(parts[3:], ":")
	a.mapMACs[s] = masked
	return []byte(masked)
}

// writeKey writes the mapping JSON to path. The file lives next to the bundle,
// not inside it — customer keeps it at their site to decode references later.
func (a *anonymizer) writeKey(path string) error {
	if !a.enabled {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	type out struct {
		ToolVersion  string            `json:"tool_version"`
		AnonymizedAt string            `json:"anonymized_at"`
		Hostnames    map[string]string `json:"hostnames,omitempty"`
		FQDNs        map[string]string `json:"fqdns,omitempty"`
		Domains      map[string]string `json:"domains,omitempty"`
		NetBIOS      map[string]string `json:"netbios,omitempty"`
		Cluster      map[string]string `json:"cluster,omitempty"`
		Filesystems  map[string]string `json:"filesystems,omitempty"`
		Users        map[string]string `json:"users,omitempty"`
		IPs          map[string]string `json:"ips,omitempty"`
		MACs         map[string]string `json:"macs,omitempty"`
	}
	o := out{
		ToolVersion:  version,
		AnonymizedAt: time.Now().Format(time.RFC3339),
		Hostnames:    a.mapHostnames,
		FQDNs:        a.mapFQDNs,
		Domains:      a.mapDomains,
		NetBIOS:      a.mapNetBIOS,
		Cluster:      a.mapClusterID,
		Filesystems:  a.mapFSNames,
		Users:        a.mapUsers,
		IPs:          a.mapIPs,
		MACs:         a.mapMACs,
	}
	data, err := json.MarshalIndent(o, "", "  ")
	if err != nil {
		return err
	}
	f, err := createPrivate(path)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if fi, statErr := os.Stat(path); err != nil && statErr == nil && fi.Mode().IsRegular() {
		os.Remove(path) // a cut mapping is of no use
	}
	return err
}

// globalAnonymizer is the run-scoped anonymizer applied at every archive write
// site via addBytesToArchive. Default is a disabled instance (no-op). Set once
// in writeArchive / writeMergedArchive before any tar writes happen.
var globalAnonymizer = newAnonymizer(false)

// addAnyHostname registers a hostname in either short or FQDN form. For an
// FQDN, both the full string and the short first-label are recorded so the
// replacer handles paths/files that mention either form.
func (a *anonymizer) addAnyHostname(h string) {
	if !a.enabled || h == "" {
		return
	}
	if strings.Contains(h, ".") {
		short, _, _ := strings.Cut(h, ".")
		a.addHostname(short)
		a.addFQDN(h)
		return
	}
	a.addHostname(h)
}

// sssdAdDomainRe extracts the AD domain from an sssd.conf line like
//
//	ad_domain = cst.wekaad.net
//
// Used as a fallback when `weka smb cluster info -J` returns no domain.
var sssdAdDomainRe = regexp.MustCompile(`(?m)^\s*ad_domain\s*=\s*(\S+)\s*$`)

// buildAnonymizer queries the local Weka cluster to pre-populate fixed
// mappings (hostnames, IPs, cluster name, GUID, AD domain, NetBIOS).
// Best-effort — failures of individual queries do not abort collection;
// the regex-based pass still catches IPs/MACs not in the fixed list.
func buildAnonymizer(enabled bool) *anonymizer {
	a := newAnonymizer(enabled)
	if !enabled {
		a.finalize()
		return a
	}

	query := func(args string) ([]byte, error) {
		if wekaLoginMissing() {
			return nil, errors.New(skipNoLogin)
		}
		res, out := runCommand(CommandSpec{Name: "anonymizer", Cmd: "weka " + args}, wekaQueryTimeout)
		if res.Error != "" {
			return nil, errors.New(truncateCmdError(res.Error))
		}
		return out, nil
	}

	// Cluster name + GUID from `weka status -J`.
	if out, err := query("status -J"); err == nil {
		var s struct {
			Name string `json:"name"`
			GUID string `json:"guid"`
		}
		if json.Unmarshal(out, &s) == nil {
			a.addClusterName(s.Name)
			a.addClusterGUID(s.GUID)
			vlogf("anonymizer: registered cluster name (%d chars) and GUID", len(s.Name))
		} else {
			vlogf("anonymizer: weka status -J returned unparseable JSON")
		}
	} else {
		vlogf("anonymizer: weka status -J failed: %v", err)
	}

	// Hostnames + IPs from `weka cluster container -J` (all containers, not
	// just leaders). The -l flag restricts to the leadership quorum only and
	// would leave non-leader nodes (e.g. cst5 when not in quorum, client nodes)
	// unregistered — causing their hostnames to leak through unanonymized.
	containerHostnames := 0
	if out, err := query("cluster container -J"); err == nil {
		var containers []struct {
			Hostname string   `json:"hostname"`
			HostIP   string   `json:"host_ip"`
			IPs      []string `json:"ips"`
		}
		if json.Unmarshal(out, &containers) == nil {
			// Deterministic order: sort by hostname so collision-tag
			// assignment is stable across runs.
			sort.Slice(containers, func(i, j int) bool {
				return containers[i].Hostname < containers[j].Hostname
			})
			for _, c := range containers {
				if c.Hostname != "" {
					before := len(a.mapHostnames)
					a.addAnyHostname(c.Hostname)
					if len(a.mapHostnames) > before {
						containerHostnames++
					}
				}
				if c.HostIP != "" {
					_ = a.maskIPv4([]byte(c.HostIP)) // pre-populate
				}
				for _, ip := range c.IPs {
					_ = a.maskIPv4([]byte(ip))
				}
			}
		}
	}
	vlogf("anonymizer: registered %d hostnames from weka cluster container", containerHostnames)

	// Local hostname fallback — `weka cluster container -l -J` can omit the
	// orchestrator's own containers, leaving the local hostname unregistered.
	if localHost, err := os.Hostname(); err == nil && localHost != "" {
		before := len(a.mapHostnames)
		a.addAnyHostname(localHost)
		if len(a.mapHostnames) > before {
			vlogf("anonymizer: registered local hostname from os.Hostname()")
		}
	}

	// AD/SMB info from `weka smb cluster info -J` (only present on SMB-W
	// clusters). Falls back to /etc/sssd/sssd.conf parsing when the CLI does
	// not return an ad_domain — keeps coverage on AD-joined nodes even if
	// the SMB-W cluster isn't queryable from the orchestrator.
	adDomain := ""
	if out, err := query("smb cluster info -J"); err == nil {
		var s struct {
			AdConf struct {
				Domain        string `json:"domain"`
				AdminUsername string `json:"adminUsername"`
			} `json:"adConf"`
			DomainNetbiosName string `json:"domainNetbiosName"`
			NetbiosName       string `json:"netbiosName"`
		}
		if json.Unmarshal(out, &s) == nil {
			adDomain = s.AdConf.Domain
			if s.DomainNetbiosName != "" {
				a.addNetBIOS(s.DomainNetbiosName)
			}
			if s.NetbiosName != "" {
				a.addNetBIOS(s.NetbiosName)
			}
			if s.AdConf.AdminUsername != "" {
				a.addUser(s.AdConf.AdminUsername)
			}
			vlogf("anonymizer: weka smb cluster info — domain=%q netbios=%q/%q adminUser=%q", adDomain, s.DomainNetbiosName, s.NetbiosName, s.AdConf.AdminUsername)
		} else {
			vlogf("anonymizer: weka smb cluster info -J returned unparseable JSON")
		}
	} else {
		vlogf("anonymizer: weka smb cluster info -J failed: %v", err)
	}

	// Filesystem names from `weka fs -J`. Customer-named filesystems (e.g.
	// "production_data", "research") are masked to fs-N placeholders.
	fsCount := 0
	if out, err := query("fs -J"); err == nil {
		var fsList []struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(out, &fsList) == nil {
			for _, fs := range fsList {
				if fs.Name != "" {
					a.addFSName(fs.Name)
					fsCount++
				}
			}
		}
	}
	vlogf("anonymizer: registered %d filesystem name(s)", fsCount)

	// S3 service accounts from `weka s3 service-account list -J`. Customer-
	// named accounts (e.g. "pipeline-svc", "analytics-team") are masked to
	// user-N placeholders alongside the AD admin (if any). Universal account
	// names (root, administrator, etc.) pass through unchanged.
	s3UserCount := 0
	if out, err := query("s3 service-account list -J"); err == nil {
		var accounts []struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(out, &accounts) == nil {
			for _, acc := range accounts {
				if acc.Name != "" {
					before := len(a.mapUsers)
					a.addUser(acc.Name)
					if len(a.mapUsers) > before {
						s3UserCount++
					}
				}
			}
		}
	}
	vlogf("anonymizer: registered %d S3 service account(s)", s3UserCount)
	if adDomain == "" {
		if data, rerr := os.ReadFile("/etc/sssd/sssd.conf"); rerr == nil {
			if m := sssdAdDomainRe.FindSubmatch(data); m != nil {
				adDomain = string(m[1])
				vlogf("anonymizer: registered AD domain from /etc/sssd/sssd.conf fallback")
			}
		}
	}
	if adDomain != "" {
		a.addDomain(adDomain)
		// Kerberos realm — same string uppercased — appears in cfgdump etc.
		a.addDomain(strings.ToUpper(adDomain))

		// Register parent domains in the hierarchy. For `cst.wekaad.net` also
		// register `wekaad.net` — some clusters' Kerberos realm and host-local
		// sssd.conf reference the parent rather than the cluster's subdomain.
		// Stop above the TLD so we don't register bare `.net`.
		labelParts := strings.Split(adDomain, ".")
		for i := 1; i < len(labelParts)-1; i++ {
			parent := strings.Join(labelParts[i:], ".")
			a.addDomain(parent)
			a.addDomain(strings.ToUpper(parent))
		}

		// Register the LDAP DN form of every (lowercase) domain. Weka's
		// cfgdump emits AD bindings in the form `dc=cst,dc=wekaad,dc=net`
		// which the plain `cst.wekaad.net` rule does not catch. Snapshot the
		// domain keys first since we mutate mapDomains inside the loop.
		var domainKeys []string
		for d := range a.mapDomains {
			domainKeys = append(domainKeys, d)
		}
		for _, d := range domainKeys {
			if d != strings.ToLower(d) {
				continue // skip the uppercase Kerberos-realm forms here
			}
			labels := strings.Split(d, ".")
			// Lowercase `dc=` form — RFC convention.
			a.mapDomains["dc="+strings.Join(labels, ",dc=")] = "dc=example,dc=invalid"
			// Uppercase `DC=` form — Active Directory convention; appears in
			// LDAP DN strings like `CN=Configuration,DC=cst,DC=wekaad,DC=net`
			// emitted by AD-aware clients (sssd, tsmb, etc.).
			a.mapDomains["DC="+strings.Join(labels, ",DC=")] = "DC=example,DC=invalid"
		}

		// Auto-build FQDNs for every short hostname × every lowercase domain
		// (including parents). References like `cst3.cst.wekaad.net` or
		// `cst8.wekaad.net` get fully masked rather than partially.
		var lowerDomains []string
		for d := range a.mapDomains {
			if d == strings.ToLower(d) && !strings.HasPrefix(d, "dc=") {
				lowerDomains = append(lowerDomains, d)
			}
		}
		for short := range a.mapHostnames {
			if strings.Contains(short, ".") {
				continue
			}
			for _, d := range lowerDomains {
				a.addFQDN(short + "." + d)
			}
		}
	}

	a.finalize()
	vlogf("anonymizer: ready — %d hostnames, %d FQDNs, %d domains, %d netbios, %d cluster IDs, %d fs names, %d users",
		len(a.mapHostnames), len(a.mapFQDNs), len(a.mapDomains), len(a.mapNetBIOS), len(a.mapClusterID), len(a.mapFSNames), len(a.mapUsers))
	return a
}

// isRotatedFile returns true when the filename looks like a rotated log archive.
// Current active log files (syslog.log, output.log, messages) are always collected.
// Rotated files (syslog.log.1, syslog.log.2.gz, messages-20260301) are filtered by mtime.
func isRotatedFile(name string) bool {
	return rotatedFileSuffixRe.MatchString(name)
}

// baseWithoutRotation strips the rotation suffix from a filename so that files
// in the same rotation family share a common key.
// e.g. "syslog.log.1" → "syslog.log", "messages-20260301.gz" → "messages"
func baseWithoutRotation(name string) string {
	return rotatedFileSuffixRe.ReplaceAllString(name, "")
}

// filterByTimeWindow filters file paths to those whose content likely overlaps
// with [from, to]. Files are grouped by rotation family (same dir + base name
// without rotation suffix). Within each family, files are sorted by mtime and
// adjacent mtimes are used to approximate each file's content time range:
//
//	content_start = mtime of the next-older file in the family (zero for oldest)
//	content_end   = mtime of this file
//
// A file is skipped when:
//   - content_end < from  (file was rotated out before window started)
//   - content_start > to  (file started accumulating after window ended)
//
// Active (non-rotated) files are always kept — their content range is unknown.
func filterByTimeWindow(paths []string, from, to time.Time) ([]string, int) {
	if from.IsZero() && to.IsZero() {
		return paths, 0
	}

	type entry struct {
		path    string
		mtime   time.Time
		rotated bool
		statErr bool
	}

	// Group files into rotation families.
	familyKey := func(p string) string {
		return filepath.Dir(p) + "/" + baseWithoutRotation(filepath.Base(p))
	}
	order := []string{} // preserve insertion order for deterministic output
	families := map[string][]entry{}
	for _, p := range paths {
		info, err := os.Stat(p)
		e := entry{path: p, rotated: isRotatedFile(filepath.Base(p))}
		if err != nil {
			e.statErr = true
		} else {
			e.mtime = info.ModTime()
		}
		k := familyKey(p)
		if _, seen := families[k]; !seen {
			order = append(order, k)
		}
		families[k] = append(families[k], e)
	}

	var result []string
	var skipped int
	for _, k := range order {
		files := families[k]
		// Sort oldest-first by mtime so adjacent pairs give content ranges.
		sort.Slice(files, func(i, j int) bool {
			return files[i].mtime.Before(files[j].mtime)
		})
		for i, f := range files {
			if f.statErr {
				result = append(result, f.path)
				continue
			}
			// Non-rotated (current active) log files are always collected regardless
			// of mtime. A file like upgrade.log or syslog.log may not have been
			// written to recently (e.g. no upgrade in the last 8 hours) but still
			// contains relevant state. Time filtering only applies to rotated files
			// (.log.1, .log.2, …) where mtime brackets tell us what content period
			// each file covers.
			if !f.rotated {
				result = append(result, f.path)
				continue
			}
			contentEnd := f.mtime
			// Content start = mtime of the next-older sibling (zero for oldest).
			var contentStart time.Time
			if i > 0 {
				contentStart = files[i-1].mtime
			}
			// Skip: content ended before our window started.
			if !from.IsZero() && contentEnd.Before(from) {
				skipped++
				continue
			}
			// Skip: content started after our window ended.
			if !to.IsZero() && !contentStart.IsZero() && contentStart.After(to) {
				skipped++
				continue
			}
			result = append(result, f.path)
		}
	}
	return result, skipped
}

func parseInputTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if m := relativeTimeRe.FindStringSubmatch(strings.ToLower(s)); m != nil {
		n, _ := strconv.Atoi(m[1])
		unit := m[2]
		var dur time.Duration
		switch {
		case unit == "d" || strings.HasPrefix(unit, "day"):
			dur = time.Duration(n) * 24 * time.Hour
		case unit == "h" || unit == "hr" || strings.HasPrefix(unit, "hour"):
			dur = time.Duration(n) * time.Hour
		case unit == "m" || strings.HasPrefix(unit, "min"):
			dur = time.Duration(n) * time.Minute
		default:
			dur = time.Duration(n) * time.Second
		}
		return time.Now().Add(-dur), nil
	}
	// Absolute with an explicit zone (2026-03-04T10:30:00Z, ...+02:00). The
	// result is converted to local time so that every consumer (journalctl,
	// weka CLI, file mtimes) keeps working in the host's own zone.
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.Local(), nil
		}
	}
	// Absolute without a zone, in local time: YYYY-MM-DDTHH:MM:SS then YYYY-MM-DDTHH:MM
	for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02T15:04"} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("cannot parse time %q: use YYYY-MM-DDTHH:MM[:SS] (local), RFC3339 with a zone (2026-03-04T10:30:00Z, +02:00) or relative like -2h, -30m, -1d", s)
}

// splitCommaList flattens values that may each hold a comma-separated list
// ("drives0,compute0") into individual trimmed, non-empty items.
func splitCommaList(values []string) []string {
	var out []string
	for _, v := range values {
		for _, item := range strings.Split(v, ",") {
			if item = strings.TrimSpace(item); item != "" {
				out = append(out, item)
			}
		}
	}
	return out
}

// oneLine collapses whitespace (including newlines) and truncates s to max bytes.
func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		s = s[:max]
	}
	return s
}

// windowIsEmpty reports whether the collection window [from, to] ends before
// it starts; a zero to means now.
func windowIsEmpty(from, to, now time.Time) bool {
	if from.IsZero() {
		return false
	}
	if to.IsZero() {
		to = now
	}
	return to.Before(from)
}

// remoteTimeArg formats a window bound for a remote --start-time/--end-time:
// UTC RFC3339 with seconds, so the remote host reads the same instant
// whatever its own time zone, without losing the seconds.
func remoteTimeArg(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

// ── collection profiles ───────────────────────────────────────────────────────

// Profile names
const (
	ProfileDefault = "default" // core weka commands + logs, events, cfgdump, journalctl
	ProfilePerf    = "perf"    // + performance stats
	ProfileNFS     = "nfs"     // + ganesha logs and NFS commands
	ProfileS3      = "s3"      // + S3/envoy logs and S3 commands
	ProfileSMBW    = "smbw"    // + SMB logs and pcs status
	ProfileAll     = "all"     // everything
)

var validProfiles = []string{
	ProfileDefault, ProfilePerf,
	ProfileNFS, ProfileS3, ProfileSMBW, ProfileAll,
}

func profileEnabled(selected, check string) bool {
	if selected == ProfileAll {
		return true
	}
	return selected == check
}

// ── command spec ─────────────────────────────────────────────────────────────

// CommandSpec describes a shell command to run and capture.
type CommandSpec struct {
	Name         string // output filename (without extension)
	Cmd          string // shell command
	Profile      string // which profile this belongs to (empty = always run)
	Fatal        bool   // if true, collection fails if this command fails; default non-fatal
	NodeLocal    bool   // if true, output varies per node (weka local *); otherwise cluster-wide
	NodeOptional bool   // if true, failure is expected on some nodes/distros — logged at verbose only, not WARN
	LocalOnly    bool   // if true, needs only the local agent: runs also without a login and when WEKA is down
	// MinTimeout raises the per-command timeout for this command (for slow
	// commands such as weka events with a large --num-results).
	MinTimeout time.Duration
}

// defaultCommands are run on every node that has the weka CLI available.
// These are always included in every profile.
var defaultCommands = []CommandSpec{
	// ── identity & status ──────────────────────────────────────────
	{Name: "weka_version", Cmd: "weka version", LocalOnly: true},
	{Name: "weka_status", Cmd: "weka status"},
	{Name: "weka_status_rebuild", Cmd: "weka status rebuild"},
	{Name: "weka_alerts", Cmd: "weka alerts"},
	{Name: "weka_user", Cmd: "weka user"},
	{Name: "weka_cloud_status", Cmd: "weka cloud status"},
	// ── cluster topology ──────────────────────────────────────────
	{Name: "weka_cluster_servers", Cmd: "weka cluster servers list"},
	// -v keeps the verbose-only columns: container mode / kernel release,
	// process fencing / join-reject / blacklisting reasons, drive serial /
	// firmware (needsPhaseOut on 5.1), bucket fill level.
	{Name: "weka_cluster_container", Cmd: "weka cluster container -v"},
	{Name: "weka_cluster_container_net", Cmd: "weka cluster container net"},
	{Name: "weka_cluster_process", Cmd: "weka cluster process -v"},
	{Name: "weka_cluster_drive", Cmd: "weka cluster drive -v"},
	{Name: "weka_cluster_bucket", Cmd: "weka cluster bucket -v"},
	{Name: "weka_cluster_failure_domain", Cmd: "weka cluster failure-domain"},
	{Name: "weka_cluster_task", Cmd: "weka cluster task"},
	// ── filesystems & snapshots ────────────────────────────────────
	{Name: "weka_fs", Cmd: "weka fs -v"},
	{Name: "weka_fs_group", Cmd: "weka fs group"},
	{Name: "weka_fs_snapshot", Cmd: "weka fs snapshot -v"},
	{Name: "weka_fs_tier_s3", Cmd: "weka fs tier s3 -v"},
	// ── debug & traces ─────────────────────────────────────────────
	{Name: "weka_debug_traces_status", Cmd: "weka debug traces status"},
	{Name: "weka_debug_traces_freeze", Cmd: "weka debug traces freeze show"},
	{Name: "weka_debug_net_links", Cmd: "weka debug net links"},
	{Name: "weka_debug_override_list", Cmd: "weka debug override list"},
	{Name: "weka_debug_blacklist", Cmd: "weka debug blacklist list"},
	{Name: "weka_debug_buckets_dist", Cmd: "weka debug buckets dist"},
	// ── security ───────────────────────────────────────────────────
	{Name: "weka_security_kms", Cmd: "weka security kms"},
	// ── local container info (node-local: different per host) ─────────────
	{Name: "weka_local_ps", Cmd: "weka local ps -v", NodeLocal: true, LocalOnly: true},
	{Name: "weka_local_status", Cmd: "weka local status -v", NodeLocal: true, LocalOnly: true},
	// weka local resources collected dynamically per container in CollectLocal
	// ── events, config dump, network peers (merged from former "full" profile) ──
	// weka_events_major is generated by buildWindowedDefaultCmds with the collection
	// time window. Do NOT add it here — it needs --start-time matching the window.
	{Name: "weka_debug_net_peers", Cmd: "weka debug net peers 1"},
	{Name: "weka_cfgdump", Cmd: "weka local exec -C drives0 -- /weka/cfgdump -S", LocalOnly: true}, // raw exec, no -J
	// ── version detail ────────────────────────────────────────────────────────
	{Name: "weka_version_current", Cmd: "weka version current", LocalOnly: true},
	// ── container / host detail ───────────────────────────────────────────────
	{Name: "weka_client_target_version", Cmd: "weka cluster client-target-version show"},
	{Name: "weka_cluster_leader", Cmd: "weka cluster host --leader --no-header --output id"},
	// ── debug config snapshots ────────────────────────────────────────────────
	{Name: "weka_obs_scarce_mode", Cmd: `weka debug config show "obsBuckets[*]._scarceMode"`},
	{Name: "weka_debug_snapviews", Cmd: "weka debug config show snapViews"},
	{Name: "weka_debug_override_keys", Cmd: "weka debug override list-keys --output key,defaultValue"},
	// ── diagnostic stats (fixed windows — snapshot of current cluster health) ──
	// These use intentionally short fixed windows: they answer "is anything wrong RIGHT NOW?"
	// not "what happened during the collection window". No --per-process — cluster-average
	// is sufficient for anomaly detection and avoids overloading large clusters.
	{Name: "weka_stats_drive_read_ratio", Cmd: "weka stats --show-internal --stat DRIVE_READ_RATIO_PER_SSD_READ --start-time -1h"},
	{Name: "weka_stats_rdma_errors", Cmd: "weka stats --show-internal --stat RDMA_NET_ERR_RETRY_EXCEEDED,RDMA_BINDING_FAILOVERS,RDMA_SERVER_BINDING_RESTARTS,RDMA_COMP_FAILURES,RDMA_WAIT_TIMEOUT --start-time -10m -Z --no-header"},
	{Name: "weka_stats_outliers", Cmd: "weka stats --show-internal --stat PUMPS_TXQ_FULL,BAD_RECV_CSUM,CORRUPT_PACKETS,RDMA_COMP_STATUSES --interval 600"},
	{Name: "weka_stats_obs_errors", Cmd: "weka stats --category object_storage --stat RESPONSE_COUNT_BAD_GATEWAY,RESPONSE_COUNT_GATEWAY_TIMEOUT,RESPONSE_COUNT_HTTP_VERSION_NOT_SUPPORTED,RESPONSE_COUNT_NOT_IMPLEMENTED,RESPONSE_COUNT_SERVER_ERROR,RESPONSE_COUNT_SERVICE_UNAVAILABLE --start-time -30m -Z"},
}

// eventsMaxResults is passed as --num-results to weka events. The CLI default
// is the 50 newest events, which on a busy cluster pushes the incident's
// events out of the window; an explicit large number works on 4.4 and 5.1.
const eventsMaxResults = "100000"

// eventsMinTimeout: weka events pages through Weka Home 1000 events at a time
// and prints nothing until it is done, so a timeout loses all of it.
const eventsMinTimeout = 5 * time.Minute

// buildWindowedDefaultCmds returns default commands whose --start-time must align with
// the collection window. Uses relative offsets (e.g. -9h, -37m) rather than absolute
// timestamps — weka events only reliably accepts relative offsets.
// Contrast with the diagnostic stats in defaultCommands that intentionally use short
// fixed windows (e.g. -10m for RDMA errors) to capture current cluster state.
func buildWindowedDefaultCmds(from, to time.Time) []CommandSpec {
	return buildWindowedDefaultCmdsAt(from, to, time.Now())
}

func buildWindowedDefaultCmdsAt(from, to, now time.Time) []CommandSpec {
	effectiveFrom := from
	if from.IsZero() {
		effectiveFrom = now.Add(-8 * time.Hour)
	}
	// Convert absolute time to a relative offset that weka events accepts.
	// Round up by one hour so we don't miss events right at the window boundary.
	hours := int(now.Sub(effectiveFrom).Hours()) + 1
	if hours < 1 {
		hours = 1
	}
	window := fmt.Sprintf(" --start-time -%dh", hours)
	// End of the window, rounded down to whole minutes (so the window only
	// grows). Omitted when the window ends within the last minute.
	if !to.IsZero() {
		if mins := int(now.Sub(to).Minutes()); mins >= 1 {
			window += fmt.Sprintf(" --end-time -%dm", mins)
		}
	}
	window += " --num-results " + eventsMaxResults
	return []CommandSpec{
		// Events at major+ severity within the collection window.
		{Name: "weka_events_major", Cmd: "weka events --severity major" + window, MinTimeout: eventsMinTimeout},
		// Warning+ within the window: disconnects and other early signs that
		// are not major (a superset of weka_events_major).
		{Name: "weka_events_warning", Cmd: "weka events --severity warning" + window, MinTimeout: eventsMinTimeout},
	}
}

// buildPerfCommands returns the perf-profile command list, translating the
// --start-time/--end-time window into weka stats --start-time/--end-time flags.
func buildPerfCommands(from, to time.Time) []CommandSpec {
	// Three collection modes based on window length:
	//
	// No explicit --start-time (from.IsZero):
	//   Cluster-averaged stats for the last 2h.
	//   weka stats without --start-time returns only ~1min of data (misleading),
	//   so we supply an explicit 2h window. Cluster-average gives a quick health
	//   snapshot without inflating data on large clusters.
	//
	// Explicit --start-time, window ≤ 30min:
	//   --per-process breakdown. Maximum granularity for short incident windows —
	//   one row per process per interval. Safe on large clusters because the short
	//   window caps row count. Also includes --per-role CPU for role-level summary.
	//
	// Explicit --start-time, 30min < window ≤ 2h:
	//   --per-role breakdown. Ideal for incident analysis — shows which role
	//   (DRIVES/COMPUTE/FRONTEND) has elevated latency/CPU. ~100x lighter than
	//   --per-process on large clusters.
	//
	// Explicit --start-time, window > 2h:
	//   Cluster-average with the user's window. Per-role over multi-hour windows
	//   produces excessive data and slow queries on large clusters; cluster-average
	//   is sufficient for trend analysis.

	const (
		perProcessThreshold = 30 * time.Minute
		perRoleThreshold    = 2 * time.Hour
	)

	effectiveFrom := from
	mode := "average"
	if from.IsZero() {
		effectiveFrom = time.Now().Add(-2 * time.Hour)
	} else {
		effectiveTo := to
		if to.IsZero() {
			effectiveTo = time.Now()
		}
		window := effectiveTo.Sub(from)
		switch {
		case window <= perProcessThreshold:
			mode = "per-process"
		case window <= perRoleThreshold:
			mode = "per-role"
		}
	}

	timeFlags := fmt.Sprintf(" --start-time %s", effectiveFrom.Format("2006-01-02T15:04:05"))
	if !to.IsZero() {
		timeFlags += fmt.Sprintf(" --end-time %s", to.Format("2006-01-02T15:04:05"))
	}

	stats := func(name, flags string) CommandSpec {
		return CommandSpec{
			Name:    name,
			Cmd:     "weka stats" + flags + timeFlags,
			Profile: ProfilePerf,
		}
	}

	if mode == "per-process" {
		// --per-process for very short windows (≤ 30min): one row per process per interval.
		// Note: --stat is required in Weka 4.4+; --category alone is rejected.
		return []CommandSpec{
			// CPU — per-process (fine-grained) plus per-role (role summary)
			stats("weka_stats_cpu_per_process", " --show-internal --stat CPU_UTILIZATION --per-process"),
			stats("weka_stats_cpu_per_role", " --show-internal --stat CPU_UTILIZATION --per-role"),
			// SSD / drive latency
			stats("weka_stats_ssd_read_latency", " --show-internal --stat SSD_READ_LATENCY --per-process"),
			stats("weka_stats_ssd_write_latency", " --show-internal --stat SSD_WRITE_LATENCY --per-process"),
			stats("weka_stats_drive_read_latency", " --show-internal --stat DRIVE_READ_LATENCY --per-process"),
			stats("weka_stats_drive_write_latency", " --show-internal --stat DRIVE_WRITE_LATENCY --per-process"),
			// SSD / drive throughput & ops
			stats("weka_stats_ssd_read_reqs", " --show-internal --stat SSD_READ_REQS --per-process"),
			stats("weka_stats_ssd_writes", " --show-internal --stat SSD_WRITES --per-process"),
			stats("weka_stats_ssd_blocks_read", " --show-internal --stat SSD_BLOCKS_READ --per-process"),
			stats("weka_stats_ssd_blocks_written", " --show-internal --stat SSD_BLOCKS_WRITTEN --per-process"),
			stats("weka_stats_drive_read_ops", " --show-internal --stat DRIVE_READ_OPS --per-process"),
			stats("weka_stats_drive_write_ops", " --show-internal --stat DRIVE_WRITE_OPS --per-process"),
			stats("weka_stats_drive_load", " --show-internal --stat DRIVE_LOAD --per-process"),
			stats("weka_stats_drive_active_ios", " --show-internal --stat DRIVE_ACTIVE_IOS --per-process"),
			// Filesystem ops (client-facing)
			stats("weka_stats_ops_reads", " --show-internal --category ops --stat READS --per-process"),
			stats("weka_stats_ops_writes", " --show-internal --category ops --stat WRITES --per-process"),
			stats("weka_stats_read_latency", " --show-internal --category ops --stat READ_LATENCY --per-process"),
			stats("weka_stats_write_latency", " --show-internal --category ops --stat WRITE_LATENCY --per-process"),
			stats("weka_stats_ops_read_bytes", " --show-internal --category ops --stat READ_BYTES --per-process"),
			stats("weka_stats_ops_write_bytes", " --show-internal --category ops --stat WRITE_BYTES --per-process"),
			stats("weka_stats_ops_count", " --show-internal --category ops --stat OPS --per-process"),
			stats("weka_stats_ops_throughput", " --show-internal --category ops --stat THROUGHPUT --per-process"),
			// Driver ops (kernel/DPDK layer)
			stats("weka_stats_ops_driver_reads", " --show-internal --category ops_driver --stat READS --per-process"),
			stats("weka_stats_ops_driver_writes", " --show-internal --category ops_driver --stat WRITES --per-process"),
			stats("weka_stats_ops_driver_read_bytes", " --show-internal --category ops_driver --stat READ_BYTES --per-process"),
			stats("weka_stats_ops_driver_write_bytes", " --show-internal --category ops_driver --stat WRITE_BYTES --per-process"),
			stats("weka_stats_ops_driver_throughput", " --show-internal --category ops_driver --stat THROUGHPUT --per-process"),
			// Network
			stats("weka_stats_goodput_tx", " --show-internal --stat GOODPUT_TX_RATIO --per-process"),
			stats("weka_stats_goodput_rx", " --show-internal --stat GOODPUT_RX_RATIO --per-process"),
			stats("weka_stats_port_tx", " --show-internal --stat PORT_TX_BYTES --per-process"),
			stats("weka_stats_port_rx", " --show-internal --stat PORT_RX_BYTES --per-process"),
			stats("weka_stats_dropped_packets", " --show-internal --stat DROPPED_PACKETS --per-process"),
			stats("weka_stats_corrupt_packets", " --show-internal --stat CORRUPT_PACKETS --per-process"),
			// JRPC
			stats("weka_stats_jrpc_processing_avg", " --show-internal --stat JRPC_SERVER_PROCESSING_AVG --per-process"),
			stats("weka_stats_jrpc_processing_time", " --show-internal --stat JRPC_SERVER_PROCESSING_TIME --per-process"),
			stats("weka_stats_jrpc_calls", " --show-internal --stat JRPC_SERVER_CALLS_CLIENT_SUPPORTS_QOS --per-process"),
			// RPC
			stats("weka_stats_rpc_client_calls", " --show-internal --stat CLIENT_RPC_CALLS --per-process"),
			stats("weka_stats_rpc_roundtrip_avg", " --show-internal --stat CLIENT_ROUNDTRIP_AVG --per-process"),
			stats("weka_stats_rpc_server_calls", " --show-internal --stat SERVER_RPC_CALLS --per-process"),
			stats("weka_stats_rpc_server_processing_avg", " --show-internal --stat SERVER_PROCESSING_AVG --per-process"),
			stats("weka_stats_rpc_timeouts", " --show-internal --stat CLIENT_RECEIVED_TIMEOUTS --per-process"),
			{Name: "weka_stats_realtime", Cmd: "weka stats realtime -s -cpu -o node,hostname,role,mode,writeps,writebps,wlatency,readps,readbps,rlatency,ops,cpu,l6recv,l6send,upload,download", Profile: ProfilePerf},
		}
	}

	if mode == "per-role" {
		// --per-role breakdown for medium incident windows (30min < window ≤ 2h).
		// Note: --stat is required in Weka 4.4+; --category alone is rejected.
		return []CommandSpec{
			// CPU
			stats("weka_stats_cpu_per_role", " --show-internal --stat CPU_UTILIZATION --per-role"),
			// SSD / drive latency
			stats("weka_stats_ssd_read_latency", " --show-internal --stat SSD_READ_LATENCY --per-role"),
			stats("weka_stats_ssd_write_latency", " --show-internal --stat SSD_WRITE_LATENCY --per-role"),
			stats("weka_stats_drive_read_latency", " --show-internal --stat DRIVE_READ_LATENCY --per-role"),
			stats("weka_stats_drive_write_latency", " --show-internal --stat DRIVE_WRITE_LATENCY --per-role"),
			// SSD / drive throughput & ops
			stats("weka_stats_ssd_read_reqs", " --show-internal --stat SSD_READ_REQS --per-role"),
			stats("weka_stats_ssd_writes", " --show-internal --stat SSD_WRITES --per-role"),
			stats("weka_stats_ssd_blocks_read", " --show-internal --stat SSD_BLOCKS_READ --per-role"),
			stats("weka_stats_ssd_blocks_written", " --show-internal --stat SSD_BLOCKS_WRITTEN --per-role"),
			stats("weka_stats_drive_read_ops", " --show-internal --stat DRIVE_READ_OPS --per-role"),
			stats("weka_stats_drive_write_ops", " --show-internal --stat DRIVE_WRITE_OPS --per-role"),
			stats("weka_stats_drive_load", " --show-internal --stat DRIVE_LOAD --per-role"),
			stats("weka_stats_drive_active_ios", " --show-internal --stat DRIVE_ACTIVE_IOS --per-role"),
			// Filesystem ops (client-facing)
			stats("weka_stats_ops_reads", " --show-internal --category ops --stat READS --per-role"),
			stats("weka_stats_ops_writes", " --show-internal --category ops --stat WRITES --per-role"),
			stats("weka_stats_read_latency", " --show-internal --category ops --stat READ_LATENCY --per-role"),
			stats("weka_stats_write_latency", " --show-internal --category ops --stat WRITE_LATENCY --per-role"),
			stats("weka_stats_ops_read_bytes", " --show-internal --category ops --stat READ_BYTES --per-role"),
			stats("weka_stats_ops_write_bytes", " --show-internal --category ops --stat WRITE_BYTES --per-role"),
			stats("weka_stats_ops_count", " --show-internal --category ops --stat OPS --per-role"),
			stats("weka_stats_ops_throughput", " --show-internal --category ops --stat THROUGHPUT --per-role"),
			// Driver ops (kernel/DPDK layer)
			stats("weka_stats_ops_driver_reads", " --show-internal --category ops_driver --stat READS --per-role"),
			stats("weka_stats_ops_driver_writes", " --show-internal --category ops_driver --stat WRITES --per-role"),
			stats("weka_stats_ops_driver_read_bytes", " --show-internal --category ops_driver --stat READ_BYTES --per-role"),
			stats("weka_stats_ops_driver_write_bytes", " --show-internal --category ops_driver --stat WRITE_BYTES --per-role"),
			stats("weka_stats_ops_driver_throughput", " --show-internal --category ops_driver --stat THROUGHPUT --per-role"),
			// Network
			stats("weka_stats_goodput_tx", " --show-internal --stat GOODPUT_TX_RATIO --per-role"),
			stats("weka_stats_goodput_rx", " --show-internal --stat GOODPUT_RX_RATIO --per-role"),
			stats("weka_stats_port_tx", " --show-internal --stat PORT_TX_BYTES --per-role"),
			stats("weka_stats_port_rx", " --show-internal --stat PORT_RX_BYTES --per-role"),
			stats("weka_stats_dropped_packets", " --show-internal --stat DROPPED_PACKETS --per-role"),
			stats("weka_stats_corrupt_packets", " --show-internal --stat CORRUPT_PACKETS --per-role"),
			// JRPC
			stats("weka_stats_jrpc_processing_avg", " --show-internal --stat JRPC_SERVER_PROCESSING_AVG --per-role"),
			stats("weka_stats_jrpc_processing_time", " --show-internal --stat JRPC_SERVER_PROCESSING_TIME --per-role"),
			stats("weka_stats_jrpc_calls", " --show-internal --stat JRPC_SERVER_CALLS_CLIENT_SUPPORTS_QOS --per-role"),
			// RPC
			stats("weka_stats_rpc_client_calls", " --show-internal --stat CLIENT_RPC_CALLS --per-role"),
			stats("weka_stats_rpc_roundtrip_avg", " --show-internal --stat CLIENT_ROUNDTRIP_AVG --per-role"),
			stats("weka_stats_rpc_server_calls", " --show-internal --stat SERVER_RPC_CALLS --per-role"),
			stats("weka_stats_rpc_server_processing_avg", " --show-internal --stat SERVER_PROCESSING_AVG --per-role"),
			stats("weka_stats_rpc_timeouts", " --show-internal --stat CLIENT_RECEIVED_TIMEOUTS --per-role"),
			{Name: "weka_stats_realtime", Cmd: "weka stats realtime -s -cpu -o node,hostname,role,mode,writeps,writebps,wlatency,readps,readbps,rlatency,ops,cpu,l6recv,l6send,upload,download", Profile: ProfilePerf},
		}
	}

	// Cluster-average: used for default 2h rolling window AND long explicit windows (>2h).
	// Note: --stat is required in Weka 4.4+; --category alone is rejected.
	// Category commands are expanded into individual --stat invocations.
	return []CommandSpec{
		// CPU
		stats("weka_stats_cpu", " --show-internal --stat CPU_UTILIZATION"),
		// SSD / drive latency
		stats("weka_stats_ssd_read_latency", " --show-internal --stat SSD_READ_LATENCY"),
		stats("weka_stats_ssd_write_latency", " --show-internal --stat SSD_WRITE_LATENCY"),
		stats("weka_stats_drive_read_latency", " --show-internal --stat DRIVE_READ_LATENCY"),
		stats("weka_stats_drive_write_latency", " --show-internal --stat DRIVE_WRITE_LATENCY"),
		// SSD / drive throughput & ops
		stats("weka_stats_ssd_read_reqs", " --show-internal --stat SSD_READ_REQS"),
		stats("weka_stats_ssd_writes", " --show-internal --stat SSD_WRITES"),
		stats("weka_stats_ssd_blocks_read", " --show-internal --stat SSD_BLOCKS_READ"),
		stats("weka_stats_ssd_blocks_written", " --show-internal --stat SSD_BLOCKS_WRITTEN"),
		stats("weka_stats_drive_read_ops", " --show-internal --stat DRIVE_READ_OPS"),
		stats("weka_stats_drive_write_ops", " --show-internal --stat DRIVE_WRITE_OPS"),
		stats("weka_stats_drive_load", " --show-internal --stat DRIVE_LOAD"),
		stats("weka_stats_drive_active_ios", " --show-internal --stat DRIVE_ACTIVE_IOS"),
		// Filesystem ops (client-facing)
		stats("weka_stats_ops_reads", " --show-internal --category ops --stat READS"),
		stats("weka_stats_ops_writes", " --show-internal --category ops --stat WRITES"),
		stats("weka_stats_read_latency", " --show-internal --category ops --stat READ_LATENCY"),
		stats("weka_stats_write_latency", " --show-internal --category ops --stat WRITE_LATENCY"),
		stats("weka_stats_ops_read_bytes", " --show-internal --category ops --stat READ_BYTES"),
		stats("weka_stats_ops_write_bytes", " --show-internal --category ops --stat WRITE_BYTES"),
		stats("weka_stats_ops_count", " --show-internal --category ops --stat OPS"),
		stats("weka_stats_ops_throughput", " --show-internal --category ops --stat THROUGHPUT"),
		// Driver ops (kernel/DPDK layer)
		stats("weka_stats_ops_driver_reads", " --show-internal --category ops_driver --stat READS"),
		stats("weka_stats_ops_driver_writes", " --show-internal --category ops_driver --stat WRITES"),
		stats("weka_stats_ops_driver_read_bytes", " --show-internal --category ops_driver --stat READ_BYTES"),
		stats("weka_stats_ops_driver_write_bytes", " --show-internal --category ops_driver --stat WRITE_BYTES"),
		stats("weka_stats_ops_driver_throughput", " --show-internal --category ops_driver --stat THROUGHPUT"),
		// Network
		stats("weka_stats_goodput_tx", " --show-internal --stat GOODPUT_TX_RATIO"),
		stats("weka_stats_goodput_rx", " --show-internal --stat GOODPUT_RX_RATIO"),
		stats("weka_stats_port_tx", " --show-internal --stat PORT_TX_BYTES"),
		stats("weka_stats_port_rx", " --show-internal --stat PORT_RX_BYTES"),
		stats("weka_stats_dropped_packets", " --show-internal --stat DROPPED_PACKETS"),
		stats("weka_stats_corrupt_packets", " --show-internal --stat CORRUPT_PACKETS"),
		// JRPC
		stats("weka_stats_jrpc_processing_avg", " --show-internal --stat JRPC_SERVER_PROCESSING_AVG"),
		stats("weka_stats_jrpc_processing_time", " --show-internal --stat JRPC_SERVER_PROCESSING_TIME"),
		stats("weka_stats_jrpc_calls", " --show-internal --stat JRPC_SERVER_CALLS_CLIENT_SUPPORTS_QOS"),
		// RPC
		stats("weka_stats_rpc_client_calls", " --show-internal --stat CLIENT_RPC_CALLS"),
		stats("weka_stats_rpc_roundtrip_avg", " --show-internal --stat CLIENT_ROUNDTRIP_AVG"),
		stats("weka_stats_rpc_server_calls", " --show-internal --stat SERVER_RPC_CALLS"),
		stats("weka_stats_rpc_server_processing_avg", " --show-internal --stat SERVER_PROCESSING_AVG"),
		stats("weka_stats_rpc_timeouts", " --show-internal --stat CLIENT_RECEIVED_TIMEOUTS"),
		{Name: "weka_stats_realtime", Cmd: "weka stats realtime -s -cpu -o node,hostname,role,mode,writeps,writebps,wlatency,readps,readbps,rlatency,ops,cpu,l6recv,l6send,upload,download", Profile: ProfilePerf},
	}
}

// nfsCommands are added for profile "nfs" or "all".
var nfsCommands = []CommandSpec{
	{Name: "weka_nfs_client_group", Cmd: "weka nfs client-group", Profile: ProfileNFS},
	{Name: "weka_nfs_interface_group", Cmd: "weka nfs interface-group", Profile: ProfileNFS},
	{Name: "weka_nfs_permission", Cmd: "weka nfs permission", Profile: ProfileNFS},
	{Name: "weka_nfs_global_config", Cmd: "weka nfs global-config show", Profile: ProfileNFS},
	{Name: "weka_nfs_custom_options", Cmd: "weka nfs custom-options", Profile: ProfileNFS},
	{Name: "showmount", Cmd: "showmount -e", Profile: ProfileNFS, NodeLocal: true},
	{Name: "weka_local_resources_ganesha", Cmd: "weka local resources -C ganesha", Profile: ProfileNFS, NodeLocal: true},
	{Name: "nfs_ganesha_queue", Cmd: "weka local exec --container ganesha cat /proc/wekafs/frontend0/queue", Profile: ProfileNFS, NodeLocal: true},
	{Name: "nfs_ganesha_fds", Cmd: "weka local exec -C ganesha -- dbus-send --print-reply --system --dest=org.ganesha.nfsd /org/ganesha/nfsd/ExportMgr org.ganesha.nfsd.exportstats.ShowCacheInode", Profile: ProfileNFS, NodeLocal: true},
	{Name: "weka_nfs_max_fds", Cmd: "weka debug config show nfsGaneshaConfig.maxOpenFDs", Profile: ProfileNFS},
	{Name: "weka_nfs_custom_global_options", Cmd: "weka debug config show nfsGaneshaConfig.customGlobalOptions", Profile: ProfileNFS},
	{Name: "weka_nfs_ig_assignment", Cmd: "weka nfs interface-group assignment", Profile: ProfileNFS},
	// ops_nfsw: --stat is required in Weka 4.4+; collect the most diagnostic NFS stats.
	{Name: "weka_stats_nfsw_read_ops", Cmd: "weka stats --category ops_nfsw --stat READ_OPS --per-node", Profile: ProfileNFS},
	{Name: "weka_stats_nfsw_read_latency", Cmd: "weka stats --category ops_nfsw --stat READ_LATENCY --per-node", Profile: ProfileNFS},
	{Name: "weka_stats_nfsw_read_bytes", Cmd: "weka stats --category ops_nfsw --stat READ_BYTES --per-node", Profile: ProfileNFS},
	{Name: "weka_stats_nfsw_write_ops", Cmd: "weka stats --category ops_nfsw --stat WRITE_OPS --per-node", Profile: ProfileNFS},
	{Name: "weka_stats_nfsw_write_latency", Cmd: "weka stats --category ops_nfsw --stat WRITE_LATENCY --per-node", Profile: ProfileNFS},
	{Name: "weka_stats_nfsw_write_bytes", Cmd: "weka stats --category ops_nfsw --stat WRITE_BYTES --per-node", Profile: ProfileNFS},
	{Name: "weka_stats_nfsw_throughput", Cmd: "weka stats --category ops_nfsw --stat THROUGHPUT --per-node", Profile: ProfileNFS},
	{Name: "weka_stats_nfsw_ops", Cmd: "weka stats --category ops_nfsw --stat OPS --per-node", Profile: ProfileNFS},
	{Name: "weka_stats_nfsw_getattr", Cmd: "weka stats --category ops_nfsw --stat GETATTR_OPS --per-node", Profile: ProfileNFS},
	{Name: "weka_stats_nfsw_getattr_latency", Cmd: "weka stats --category ops_nfsw --stat GETATTR_LATENCY --per-node", Profile: ProfileNFS},
	{Name: "weka_stats_nfsw_lookup_ops", Cmd: "weka stats --category ops_nfsw --stat LOOKUP_OPS --per-node", Profile: ProfileNFS},
	{Name: "weka_stats_nfsw_lookup_latency", Cmd: "weka stats --category ops_nfsw --stat LOOKUP_LATENCY --per-node", Profile: ProfileNFS},
	{Name: "weka_stats_nfsw_create_ops", Cmd: "weka stats --category ops_nfsw --stat CREATE_OPS --per-node", Profile: ProfileNFS},
	{Name: "weka_stats_nfsw_create_latency", Cmd: "weka stats --category ops_nfsw --stat CREATE_LATENCY --per-node", Profile: ProfileNFS},
	{Name: "weka_stats_nfsw_remove_ops", Cmd: "weka stats --category ops_nfsw --stat REMOVE_OPS --per-node", Profile: ProfileNFS},
	{Name: "weka_stats_nfsw_remove_latency", Cmd: "weka stats --category ops_nfsw --stat REMOVE_LATENCY --per-node", Profile: ProfileNFS},
	{Name: "weka_stats_nfsw_rename_ops", Cmd: "weka stats --category ops_nfsw --stat RENAME_OPS --per-node", Profile: ProfileNFS},
	{Name: "weka_stats_nfsw_commit_latency", Cmd: "weka stats --category ops_nfsw --stat COMMIT_LATENCY --per-node", Profile: ProfileNFS},
	{Name: "netstat_nfs", Cmd: "netstat -tupnl", Profile: ProfileNFS, NodeLocal: true},
}

// s3Commands are added for profile "s3" or "all".
var s3Commands = []CommandSpec{
	{Name: "weka_s3_cluster", Cmd: "weka s3 cluster -v", Profile: ProfileS3},
	{Name: "weka_s3_cluster_status", Cmd: "weka s3 cluster status", Profile: ProfileS3},
	{Name: "weka_s3_bucket_list", Cmd: "weka s3 bucket list -v", Profile: ProfileS3},
	// weka_s3_bucket_lifecycle omitted: requires a bucket name argument; cannot run without one.
	{Name: "weka_s3_policy_list", Cmd: "weka s3 policy list", Profile: ProfileS3},
	{Name: "weka_s3_service_account", Cmd: "weka s3 service-account list", Profile: ProfileS3},
	{Name: "weka_s3_containers_list", Cmd: "weka s3 cluster containers list", Profile: ProfileS3},
	// ops_s3: --stat is required in Weka 4.4+; collect the rate stats (no per-dimension breakdown needed).
	{Name: "weka_stats_s3_bucket_create_ops", Cmd: "weka stats --category ops_s3 --stat TOTAL_BUCKET_CREATE_OPS", Profile: ProfileS3},
	{Name: "weka_stats_s3_bucket_delete_ops", Cmd: "weka stats --category ops_s3 --stat TOTAL_BUCKET_DELETE_OPS", Profile: ProfileS3},
	{Name: "weka_stats_s3_bucket_list_ops", Cmd: "weka stats --category ops_s3 --stat TOTAL_BUCKET_LIST_OPS", Profile: ProfileS3},
	{Name: "s3_cgroup_memory", Cmd: "grep \"\" /sys/fs/cgroup/memory/weka-s3/memory.limit_in_bytes /sys/fs/cgroup/memory/weka-s3/memory.usage_in_bytes 2>/dev/null", Profile: ProfileS3, NodeLocal: true},
	{Name: "netstat_s3", Cmd: "netstat -tuln | grep 9001", Profile: ProfileS3, NodeLocal: true},
}

// smbwCommands are added for profile "smbw" or "all".
var smbwCommands = []CommandSpec{
	{Name: "weka_smb_cluster", Cmd: "weka smb cluster", Profile: ProfileSMBW},
	{Name: "weka_smb_cluster_status", Cmd: "weka smb cluster status", Profile: ProfileSMBW},
	{Name: "weka_smb_domain", Cmd: "weka smb domain", Profile: ProfileSMBW},
	{Name: "weka_smb_share", Cmd: "weka smb share", Profile: ProfileSMBW},
	{Name: "weka_smb_cluster_info", Cmd: "weka debug config show sambaClusterInfo", Profile: ProfileSMBW},
	{Name: "pcs_cluster_status", Cmd: "weka local exec --container smbw /usr/sbin/pcs cluster status", Profile: ProfileSMBW, NodeLocal: true},
	{Name: "pcs_status", Cmd: "weka local exec --container smbw /usr/sbin/pcs status", Profile: ProfileSMBW, NodeLocal: true},
	{Name: "pcs_constraint", Cmd: "weka local exec --container smbw /usr/sbin/pcs constraint", Profile: ProfileSMBW, NodeLocal: true},
	{Name: "sssd_conf", Cmd: "cat /etc/sssd/sssd.conf", Profile: ProfileSMBW, NodeLocal: true},
	{Name: "tsmb_conf", Cmd: "weka local exec -C smbw cat /tmp/smbw-config-fs/.smbw/tsmb.conf", Profile: ProfileSMBW, NodeLocal: true},
	{Name: "tsmb_version", Cmd: "weka local exec -C smbw /usr/local/bin/tsmb-server -v", Profile: ProfileSMBW, NodeLocal: true},
}

// systemCommands run directly on the OS (not via weka CLI).
// These are always collected regardless of profile.
var systemCommands = []CommandSpec{
	// ── identity & hardware ───────────────────────────────────────────────
	{Name: "uname", Cmd: "uname -a"},
	{Name: "os_release", Cmd: "grep \"\" /etc/*release* 2>/dev/null"},
	{Name: "hostname", Cmd: "hostname -f"},
	{Name: "uptime", Cmd: "uptime"},
	{Name: "free_mem", Cmd: "free -h"},
	{Name: "lscpu", Cmd: "lscpu"},
	{Name: "lspci", Cmd: "lspci"},
	{Name: "lsblk", Cmd: "lsblk -o NAME,SIZE,TYPE,ROTA,TRAN,VENDOR,MODEL,SERIAL,STATE,MOUNTPOINT"},
	{Name: "numactl_hardware", Cmd: "numactl -H", NodeOptional: true},
	// ── processes & disk ─────────────────────────────────────────────────
	{Name: "ps_elf", Cmd: "ps -elf"},
	{Name: "df_h", Cmd: "df -h"},
	{Name: "netstat_all", Cmd: "netstat -nap", NodeOptional: true},
	// ── services ─────────────────────────────────────────────────────────
	{Name: "systemctl_failed", Cmd: "systemctl list-units --failed --no-pager"},
	// ── swap (must be disabled on Weka backends) ──────────────────────────
	{Name: "swapon", Cmd: "swapon --show"},
	// ── clock synchronization (critical for Weka cluster consistency) ─────
	// timedatectl works on all systemd distros — always present, always warn if missing
	{Name: "timedatectl", Cmd: "timedatectl status"},
	{Name: "timedatectl_timesync", Cmd: "timedatectl show-timesync --no-pager", NodeOptional: true},
	// systemd-timesyncd (Ubuntu/Debian default)
	{Name: "timesyncd_status", Cmd: "systemctl status systemd-timesyncd --no-pager", NodeOptional: true},
	// ── kernel parameters ─────────────────────────────────────────────────
	// sysctl -a captures all live values including numa_balancing, kernel.panic, etc.
	{Name: "sysctl_all", Cmd: "sysctl -a"},
	// kernel ring buffer with timestamps
	{Name: "dmesg", Cmd: "dmesg -T"},
	// ── NIC / OFED / routing ──────────────────────────────────────────────
	{Name: "lshw_network", Cmd: "lshw -C network -businfo", NodeOptional: true},
	{Name: "ofed_info", Cmd: "ofed_info -s", NodeOptional: true},
	{Name: "lsmod", Cmd: "lsmod"},
	{Name: "modinfo_mlx5_core", Cmd: "modinfo mlx5_core", NodeOptional: true},
	{Name: "modinfo_ice", Cmd: "modinfo ice", NodeOptional: true},
	// ethtool per interface: link speed, duplex, driver, MTU validation
	// NodeOptional: ethtool may not be installed. Skip virtual interfaces (lo, etc.) that
	// have no physical device and cause ethtool -i to exit non-zero.
	{Name: "ethtool_all", Cmd: `for iface in $(ls /sys/class/net/); do [ -e /sys/class/net/$iface/device ] || continue; echo "=== $iface ==="; ethtool "$iface" 2>&1; ethtool -i "$iface" 2>&1; done`, NodeOptional: true},
	{Name: "ip_rule", Cmd: "ip rule"},
	{Name: "ip_neighbor", Cmd: "ip neighbor"},
	{Name: "ip_route_all_tables", Cmd: "ip route show table all"},
	// ── Mellanox firmware settings (ADVANCED_PCI_SETTINGS, PCI_WR_ORDERING) ─
	// mst/mlxconfig only present on nodes with ConnectX NICs + MFT package;
	// fails gracefully on Intel/other NIC nodes
	{Name: "mst_status", Cmd: "mst status -v", NodeOptional: true},
	{Name: "mlxconfig_query", Cmd: `for d in /dev/mst/mt*_pciconf0; do echo "=== $d ==="; mlxconfig -d "$d" query 2>&1; done`, NodeOptional: true},
	// ── SELinux / secure boot ─────────────────────────────────────────────────
	{Name: "sestatus", Cmd: "sestatus", NodeOptional: true},
	{Name: "selinux_config", Cmd: "cat /etc/selinux/config", NodeOptional: true},
	{Name: "secureboot_state", Cmd: "mokutil --sb-state", NodeOptional: true},
	// ── boot configuration ────────────────────────────────────────────────────
	{Name: "proc_cmdline", Cmd: "cat /proc/cmdline"},
	{Name: "iommu_state", Cmd: "ls /sys/class/iommu/ /sys/kernel/iommu_groups/ 2>/dev/null", NodeOptional: true},
	// ── CPU / memory detail ───────────────────────────────────────────────────
	{Name: "proc_cpuinfo", Cmd: "cat /proc/cpuinfo"},
	{Name: "proc_meminfo", Cmd: "cat /proc/meminfo"},
	{Name: "smt_active", Cmd: "cat /sys/devices/system/cpu/smt/active", NodeOptional: true},
	{Name: "numa_meminfo", Cmd: "grep MemTotal /sys/devices/system/node/node*/meminfo", NodeOptional: true},
	{Name: "numa_nodes", Cmd: "ls -d /sys/devices/system/node/node*", NodeOptional: true},
	// ── hugepages ─────────────────────────────────────────────────────────────
	{Name: "hugepages_1g", Cmd: "cat /sys/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages", NodeOptional: true},
	{Name: "hugepages_2m", Cmd: "cat /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages", NodeOptional: true},
	// scoped to weka procs only — avoids scanning all of /proc/*/numa_maps
	{Name: "weka_hugepages_numa_maps", Cmd: "pgrep -f weka | head -1 | xargs -I{} grep -E 'huge' /proc/{}/numa_maps 2>/dev/null", NodeOptional: true},
	// ── firewall (both iptables and nftables — one will produce output per distro) ─
	{Name: "iptables_rules", Cmd: "iptables -L -v -n", NodeOptional: true},
	{Name: "iptables_nat", Cmd: "iptables -L -n -t nat", NodeOptional: true},
	{Name: "iptables_save", Cmd: "iptables-save", NodeOptional: true},
	{Name: "nft_ruleset", Cmd: "nft list ruleset", NodeOptional: true},
	{Name: "firewalld_status", Cmd: "systemctl status firewalld --no-pager", NodeOptional: true},
	// ── mount / filesystem config ─────────────────────────────────────────────
	{Name: "mount", Cmd: "mount"},
	{Name: "fstab", Cmd: "cat /etc/fstab"},
	{Name: "resolv_conf", Cmd: "cat /etc/resolv.conf"},
	// ── package list (rpm on RHEL family, dpkg on Debian/Ubuntu) ─────────────
	{Name: "pkg_list", Cmd: "rpm -qa 2>/dev/null || dpkg -l 2>/dev/null", NodeOptional: true},
	// ── NVMe namespace details ────────────────────────────────────────────────
	{Name: "nvme_list", Cmd: "nvme list", NodeOptional: true},
	{Name: "nvme_id_ns", Cmd: `for dev in /dev/nvme*n*; do [ -e "$dev" ] || continue; echo "=== $dev ==="; nvme id-ns "$dev" 2>&1; done`, NodeOptional: true},
	// ── kernel modules / modprobe ─────────────────────────────────────────────
	{Name: "modprobe_squashfs", Cmd: "grep squashfs /etc/modprobe.d/* 2>/dev/null", NodeOptional: true},
	{Name: "modprobe_d_listing", Cmd: "ls /etc/modprobe.d/"},
	// ── bonding ───────────────────────────────────────────────────────────────
	{Name: "bonding_info", Cmd: `for f in /proc/net/bonding/*; do [ -f "$f" ] || continue; echo "=== $f ==="; cat "$f"; done 2>/dev/null`, NodeOptional: true},
	// ── InfiniBand / network device sysfs ─────────────────────────────────────
	{Name: "net_device_types", Cmd: "grep \"\" /sys/class/net/*/type 2>/dev/null", NodeOptional: true},
	{Name: "ib_device_modes", Cmd: "grep \"\" /sys/class/net/*/mode 2>/dev/null", NodeOptional: true},
	{Name: "ib_lid_values", Cmd: "grep \"\" /sys/class/net/*/device/infiniband/*/ports/*/lid 2>/dev/null", NodeOptional: true},
	{Name: "pci_net_mtu", Cmd: "grep \"\" /sys/bus/pci/devices/*/net/*/mtu 2>/dev/null", NodeOptional: true},
	// ── IP address ───────────────────────────────────────────────────────────
	{Name: "ip_addr", Cmd: "ip addr show"},
	// ── cgroup state ──────────────────────────────────────────────────────────
	{Name: "cgroup_type", Cmd: "stat -fc %T /sys/fs/cgroup", NodeOptional: true},
	{Name: "cgroup_cpuset", Cmd: "grep \"\" /sys/fs/cgroup/weka-*/cpuset.cpus.effective /sys/fs/cgroup/cpuset/weka-*/cpuset.cpus 2>/dev/null", NodeOptional: true},
	// ── software RAID ─────────────────────────────────────────────────────────
	{Name: "mdstat", Cmd: "cat /proc/mdstat", NodeOptional: true},
	{Name: "mdadm_detail", Cmd: `for md in /dev/md*; do [ -b "$md" ] || continue; echo "=== $md ==="; mdadm --detail --test "$md" 2>&1; done`, NodeOptional: true},
	// ── NetworkManager ────────────────────────────────────────────────────────
	{Name: "nm_config", Cmd: "NetworkManager --print-config", NodeOptional: true},
	{Name: "nmcli_dev_status", Cmd: "nmcli dev status", NodeOptional: true},
	// ── Weka-specific system state ────────────────────────────────────────────
	{Name: "weka_agent_enabled", Cmd: "systemctl is-enabled weka-agent", NodeOptional: true},
	{Name: "weka_service_conf", Cmd: "cat /etc/wekaio/service.conf", NodeOptional: true},
	{Name: "weka_release_spec", Cmd: "grep \"\" /opt/weka/dist/release/*.spec 2>/dev/null", NodeOptional: true},
	{Name: "xfs_loop_info", Cmd: "xfs_info /opt/weka/*.loop 2>/dev/null", NodeOptional: true},
	{Name: "weka_hugepage_files", Cmd: "ls -la /opt/weka/data/agent/containers/state/*/huge*/* 2>/dev/null", NodeOptional: true},
	{Name: "wekanode_ps", Cmd: "ps -C wekanode -o pid,ppid,user,rsz,vsz,pcpu,pmem,stat,etime,comm,args", NodeOptional: true},
	{Name: "weka_init_ps", Cmd: "ps -C weka_init -o pid,ppid,user,rsz,vsz,pcpu,pmem,stat,etime,comm,args", NodeOptional: true},
	// ── NFS / IPv6 ────────────────────────────────────────────────────────────
	{Name: "ipv6_interfaces", Cmd: "cat /proc/net/if_inet6", NodeOptional: true},
	{Name: "nfs_tcp_connections", Cmd: "ss -nt 'sport = :2049'", NodeOptional: true},
	// ── security software ─────────────────────────────────────────────────────
	{Name: "falcon_sensor_status", Cmd: "systemctl status falcon-sensor --no-pager", NodeOptional: true},
	// ── shell history ─────────────────────────────────────────────────────────
	{Name: "bash_history", Cmd: "tail -n 1000 /root/.bash_history 2>/dev/null || true", NodeOptional: true},
	// weka-agent journal — collected separately in CollectLocal with time window support
}

// LogFileSpec describes a set of log files to collect.
// Active (non-rotated) files like /var/log/messages, syslog.log, output.log are
// always collected. Rotated variants (messages-20260301, syslog.log.1, *.gz) are
// filtered by mtime against the --start-time/--end-time window — see
// filterByTimeWindow above. Journalctl is windowed separately in CollectLocal.
type LogFileSpec struct {
	// SrcGlob is a shell glob pattern for source files
	SrcGlob string
	// DestDir is the subdirectory inside the archive
	DestDir string
	// Profile — empty means always collect regardless of profile
	Profile string
}

var logFileSpecs = []LogFileSpec{
	// ── system logs — collected in full, all rotated variants ─────────────
	// RHEL/OCI family (/var/log/messages, /var/log/secure, /var/log/cron)
	{SrcGlob: "/var/log/messages", DestDir: "system"},
	{SrcGlob: "/var/log/messages-*", DestDir: "system"},
	{SrcGlob: "/var/log/messages.?", DestDir: "system"},
	{SrcGlob: "/var/log/secure", DestDir: "system"},
	{SrcGlob: "/var/log/secure-*", DestDir: "system"},
	{SrcGlob: "/var/log/cron", DestDir: "system"},
	{SrcGlob: "/var/log/cron-*", DestDir: "system"},
	// Debian/Ubuntu family
	{SrcGlob: "/var/log/syslog", DestDir: "system"},
	{SrcGlob: "/var/log/syslog.*", DestDir: "system"},
	{SrcGlob: "/var/log/kern.log", DestDir: "system"},
	{SrcGlob: "/var/log/kern.log.*", DestDir: "system"},
	// Boot and init
	{SrcGlob: "/var/log/boot.log", DestDir: "system"},
	{SrcGlob: "/var/log/boot.log-*", DestDir: "system"},
	// Cloud-init (important on OCI/AWS instances)
	{SrcGlob: "/var/log/cloud-init.log", DestDir: "system"},
	{SrcGlob: "/var/log/cloud-init-output.log", DestDir: "system"},
	// Audit log
	{SrcGlob: "/var/log/audit/audit.log", DestDir: "system/audit"},
	{SrcGlob: "/var/log/audit/audit.log.*", DestDir: "system/audit"},
	// Package manager logs (useful for kernel/driver upgrade history)
	{SrcGlob: "/var/log/dnf.log", DestDir: "system"},
	{SrcGlob: "/var/log/dnf.log-*", DestDir: "system"},
	{SrcGlob: "/var/log/yum.log", DestDir: "system"},
	{SrcGlob: "/var/log/yum.log-*", DestDir: "system"},
	// Kernel parameter config files (Weka best-practice settings live in 99-weka.conf)
	{SrcGlob: "/etc/sysctl.conf", DestDir: "system/sysctl.d"},
	{SrcGlob: "/etc/sysctl.d/*.conf", DestDir: "system/sysctl.d"},
	{SrcGlob: "/usr/lib/sysctl.d/*.conf", DestDir: "system/sysctl.d"},
	{SrcGlob: "/run/sysctl.d/*.conf", DestDir: "system/sysctl.d"},
	// kdump config (RHEL/Rocky path; Ubuntu uses /etc/default/kdump-tools)
	{SrcGlob: "/etc/kdump.conf", DestDir: "system"},
	{SrcGlob: "/etc/default/kdump-tools", DestDir: "system"},

	// ── weka container logs — broad catch-alls cover the full tree ────────
	//
	// Directory structure (confirmed from live clusters):
	//   /opt/weka/logs/quota.json                        top-level quota snapshot
	//   /opt/weka/logs/<container>/syslog.log*           depth-1 syslog
	//   /opt/weka/logs/<container>/upgrade.log*          depth-1 upgrade log
	//   /opt/weka/logs/<container>/upgrade_local.log     depth-1 upgrade local log
	//   /opt/weka/logs/<container>/upgrade_report_*.json depth-1 upgrade reports
	//   /opt/weka/logs/<container>/traces.txt            depth-1 trace summary
	//   /opt/weka/logs/<container>/weka/output.log*      depth-2 main weka process
	//   /opt/weka/logs/<container>/weka/shelld.log*      depth-2 shell daemon
	//   /opt/weka/logs/<container>/weka/atop.stats*      depth-2 atop perf stats
	//   /opt/weka/logs/<container>/weka/events.log       depth-2 weka events
	//   /opt/weka/logs/<container>/wtracer/              depth-2 wtracer dumps
	//   /opt/weka/logs/<container>/nginx/                depth-2 nginx access/error
	//   /opt/weka/logs/<container>/tmp/atop.stats*       depth-2 atop in tmp/
	//   Containers: drives*, compute*, frontend*, client*, dataserv*, default*
	//
	// Two depth levels cover everything. seenSrcPaths deduplicates overlaps.
	//
	// Core containers are always collected; protocol containers (ganesha*, s3*,
	// envoy*, smbw*) only when the matching profile is active.

	// ── top-level files ───────────────────────────────────────────────────
	{SrcGlob: "/opt/weka/logs/quota.json", DestDir: "weka/containers"},

	// ── core containers (always collected) ───────────────────────────────
	// Covers drives*, compute*, frontend*, client*, dataserv*, default*.
	// Globs that match nothing on a given node are silently skipped.
	{SrcGlob: "/opt/weka/logs/drives*/*.log*", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/drives*/*.json", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/drives*/*.txt", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/drives*/*/*.log*", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/drives*/*/*.stats*", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/compute*/*.log*", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/compute*/*.json", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/compute*/*.txt", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/compute*/*/*.log*", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/compute*/*/*.stats*", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/frontend*/*.log*", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/frontend*/*.json", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/frontend*/*.txt", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/frontend*/*/*.log*", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/frontend*/*/*.stats*", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/client*/*.log*", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/client*/*.json", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/client*/*.txt", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/client*/*/*.log*", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/client*/*/*.stats*", DestDir: "weka/containers"},
	// dataserv* — data server container (present on some cluster configs)
	{SrcGlob: "/opt/weka/logs/dataserv*/*.log*", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/dataserv*/*.json", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/dataserv*/*.txt", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/dataserv*/*/*.log*", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/dataserv*/*/*.stats*", DestDir: "weka/containers"},
	// default — legacy/fallback container name
	{SrcGlob: "/opt/weka/logs/default*/*.log*", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/default*/*.json", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/default*/*.txt", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/default*/*/*.log*", DestDir: "weka/containers"},
	{SrcGlob: "/opt/weka/logs/default*/*/*.stats*", DestDir: "weka/containers"},

	// ── NFS / Ganesha container logs (profile: nfs) ───────────────────────
	{SrcGlob: "/opt/weka/logs/ganesha*/*.log*", DestDir: "weka/containers", Profile: ProfileNFS},
	{SrcGlob: "/opt/weka/logs/ganesha*/*.json", DestDir: "weka/containers", Profile: ProfileNFS},
	{SrcGlob: "/opt/weka/logs/ganesha*/*.conf", DestDir: "weka/containers", Profile: ProfileNFS},
	{SrcGlob: "/opt/weka/logs/ganesha*/*.out", DestDir: "weka/containers", Profile: ProfileNFS},
	{SrcGlob: "/opt/weka/logs/ganesha*/*.stats*", DestDir: "weka/containers", Profile: ProfileNFS},
	{SrcGlob: "/opt/weka/logs/ganesha*/*/*.log*", DestDir: "weka/containers", Profile: ProfileNFS},

	// ── S3 / Envoy container logs (profile: s3) ───────────────────────────
	{SrcGlob: "/opt/weka/logs/s3*/*.log*", DestDir: "weka/containers", Profile: ProfileS3},
	{SrcGlob: "/opt/weka/logs/s3*/*.json", DestDir: "weka/containers", Profile: ProfileS3},
	{SrcGlob: "/opt/weka/logs/s3*/*.stats*", DestDir: "weka/containers", Profile: ProfileS3},
	{SrcGlob: "/opt/weka/logs/s3*/*/*.log*", DestDir: "weka/containers", Profile: ProfileS3},
	{SrcGlob: "/opt/weka/logs/s3*/*/*.stats*", DestDir: "weka/containers", Profile: ProfileS3},
	{SrcGlob: "/opt/weka/logs/envoy*/*.log*", DestDir: "weka/containers", Profile: ProfileS3},
	{SrcGlob: "/opt/weka/logs/envoy*/*/*.log*", DestDir: "weka/containers", Profile: ProfileS3},

	// ── SMB-W / Pacemaker / Corosync container logs (profile: smbw) ──────
	{SrcGlob: "/opt/weka/logs/smbw*/*.log*", DestDir: "weka/containers", Profile: ProfileSMBW},
	{SrcGlob: "/opt/weka/logs/smbw*/*.json", DestDir: "weka/containers", Profile: ProfileSMBW},
	{SrcGlob: "/opt/weka/logs/smbw*/*.stats*", DestDir: "weka/containers", Profile: ProfileSMBW},
	{SrcGlob: "/opt/weka/logs/smbw*/*/*.log*", DestDir: "weka/containers", Profile: ProfileSMBW},

	// ── vendor/driver logs ────────────────────────────────────────────────
	{SrcGlob: "/var/log/mlnx/*.log", DestDir: "vendor/mlnx"},
	{SrcGlob: "/var/log/mlnx/*.log.*", DestDir: "vendor/mlnx"},
	{SrcGlob: "/opt/weka/data/driver/weka-driver/log/*.log", DestDir: "weka/driver"},
	{SrcGlob: "/opt/weka/data/driver/weka-driver/log/*.log.*", DestDir: "weka/driver"},
}

// ── space checking ────────────────────────────────────────────────────────────

// minFreeSpaceMB is the minimum free space (MB) we require on the output
// filesystem and in the temp dir before starting collection. Writing even a
// compressed bundle can temporarily use more than the final size.
var minFreeSpaceMB uint64 = 200

type diskInfo struct {
	AvailMB uint64
	TotalMB uint64
	Path    string
}

func checkDiskSpace(path string) (diskInfo, error) {
	var stat syscall.Statfs_t
	// Walk up to find the mount point if path doesn't exist yet
	dir := path
	for {
		if err := syscall.Statfs(dir, &stat); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return diskInfo{}, fmt.Errorf("could not stat any parent of %s", path)
		}
		dir = parent
	}
	blockSize := uint64(stat.Bsize)
	availMB := (stat.Bavail * blockSize) / (1024 * 1024)
	totalMB := (stat.Blocks * blockSize) / (1024 * 1024)
	return diskInfo{AvailMB: availMB, TotalMB: totalMB, Path: dir}, nil
}

// lowTempSpace says how little space is free in the directory for temporary
// files, or returns "" if it is enough. The host archives of a cluster run and
// the output of trace_extractor go there.
func lowTempSpace() string {
	di, err := checkDiskSpace(os.TempDir())
	if err != nil || di.AvailMB >= minFreeSpaceMB {
		return ""
	}
	return fmt.Sprintf("only %d MB free in the temporary directory %s", di.AvailMB, os.TempDir())
}

// checkRemoteDiskSpace SSHes to sshTarget and returns available space on the
// filesystem containing path, walking up to an existing ancestor if needed.
// Path in the returned diskInfo is the ancestor that was actually checked
// (not the df mount point), so the caller can display a meaningful location.
func checkRemoteDiskSpace(sshTarget, path string) (diskInfo, error) {
	// Walk up to an existing ancestor, run df -m, then echo available + the
	// resolved path. Reporting the resolved path (not the df "Mounted on"
	// column) keeps the display consistent whether or not the directory exists
	// yet: it shows where we checked, not the underlying mount root.
	cmd := fmt.Sprintf(
		`p=%s; while [ ! -e "$p" ] && [ "$p" != "/" ]; do p=$(dirname "$p"); done; avail=$(df -m "$p" | awk 'END{print $(NF-2)}'); echo "$avail $p"`,
		path,
	)
	ssh := groupCommand(runCtx, "ssh", append(sshArgs(), sshTarget, cmd)...)
	var out []byte
	var err error
	step(func() { out, err = ssh.Output() })
	if err = commandError(err); err != nil {
		return diskInfo{}, err
	}
	fields := strings.Fields(strings.TrimSpace(string(out)))
	if len(fields) < 2 {
		return diskInfo{}, fmt.Errorf("unexpected df output: %q", strings.TrimSpace(string(out)))
	}
	avail, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return diskInfo{}, fmt.Errorf("cannot parse available MB %q", fields[0])
	}
	return diskInfo{AvailMB: avail, Path: fields[1]}, nil
}

// ── extra commands ────────────────────────────────────────────────────────────

// extraCommandsFile is the template file shipped with the repo. Users add
// custom commands here; they are collected from the orchestrator node only.
var extraCommandsFile = wlcBaseDir + "/extra-commands"

// blockedBinaries lists command names (matched against the base of the first
// word) that are never permitted in extra-commands — destructive or
// state-changing system utilities.
var blockedBinaries = []string{
	"rm", "rmdir",
	"dd",
	"mkfs",
	"shred", "wipefs",
	"fdisk", "parted", "gdisk", "sgdisk",
	"reboot", "shutdown", "halt", "poweroff",
}

// blockedPrefixes lists full command prefixes that are never permitted.
// Matched against the trimmed command line as: exact match OR prefix+" ".
var blockedPrefixes = []string{
	// Weka state-changing / destructive operations
	"weka cluster stop-io",
	"weka cluster start-io",
	"weka cluster update",
	"weka cluster container deactivate",
	"weka cluster container remove",
	"weka cluster container requested-action",
	"weka cluster container resources", // collected per container by "weka local resources"
	"weka cluster host resources",
	"weka cluster drive deactivate",
	"weka cluster drive remove",
	"weka local stop",
	"weka local restart",
	"weka local reset-data",
	"weka fs remove",
	"weka fs group remove",
	"weka org remove",
	"weka user remove",
	"weka security",
	"weka smb cluster destroy",
	"weka agent uninstall",
	// systemctl state-changing subcommands
	"systemctl stop",
	"systemctl start",
	"systemctl restart",
	"systemctl disable",
	"systemctl enable",
	"systemctl mask",
	"systemctl daemon-reload",
}

// isBlockedCommand returns (true, reason) if the command matches the denylist.
// Checks the binary name (base of first word) and full command prefix, with
// any path and spacing.
// Note: does not catch shell tricks such as piping through a blocked binary or
// a second command after a separator, nor options before the subcommand.
func isBlockedCommand(line string) (bool, string) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return false, ""
	}
	bin := filepath.Base(fields[0])
	for _, b := range blockedBinaries {
		if bin == b {
			return true, fmt.Sprintf("%q is not permitted in extra-commands", b)
		}
	}
	if strings.HasPrefix(bin, "mkfs.") {
		return true, fmt.Sprintf("%q is not permitted in extra-commands", bin)
	}
	line = strings.Join(append([]string{bin}, fields[1:]...), " ")
	for _, prefix := range blockedPrefixes {
		if line == prefix || strings.HasPrefix(line, prefix+" ") {
			return true, fmt.Sprintf("%q is not permitted in extra-commands", prefix)
		}
	}
	return false, ""
}

// loadExtraCommands reads extraCommandsFile, strips blank lines and # comments,
// deduplicates against the built-in command set, and returns CommandSpecs ready
// to run. Each spec gets a stable archive name: NN_<binary>.txt.
func loadExtraCommands(builtinCmds []CommandSpec) []CommandSpec {
	data, err := os.ReadFile(extraCommandsFile)
	if err != nil {
		if !os.IsNotExist(err) {
			warnf("Could not read %s: %v", extraCommandsFile, err)
		}
		return nil
	}

	builtinSet := make(map[string]bool, len(builtinCmds))
	for _, c := range builtinCmds {
		builtinSet[strings.TrimSpace(c.Cmd)] = true
	}

	var cmds []CommandSpec
	seen := make(map[string]bool)
	idx := 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if seen[line] {
			continue
		}
		seen[line] = true
		if builtinSet[line] {
			logf("  extra-commands: skipping %q (already in built-in collection)", line)
			continue
		}
		if blocked, reason := isBlockedCommand(line); blocked {
			warnf("extra-commands: skipping %q — %s", line, reason)
			continue
		}
		idx++
		// Use the binary name (last path component of first word) for readability.
		binName := filepath.Base(strings.Fields(line)[0])
		name := fmt.Sprintf("%02d_%s", idx, binName)
		cmds = append(cmds, CommandSpec{Name: name, Cmd: line})
	}
	return cmds
}

// ── collection result tracking ────────────────────────────────────────────────

// CollectionStatus records what happened during collection.
type CollectionStatus int

const (
	StatusOK      CollectionStatus = iota
	StatusWarning                  // collected but some items missing
	StatusFailed                   // host/command collection failed
)

// CommandResult records the outcome of a single command.
type CommandResult struct {
	Name     string        `json:"name"`
	Command  string        `json:"command"`
	ExitCode int           `json:"exit_code"`
	Duration time.Duration `json:"duration_ms"`
	Error    string        `json:"error,omitempty"`
	Skipped  bool          `json:"skipped,omitempty"`
	SkipNote string        `json:"skip_reason,omitempty"`
	Optional bool          `json:"optional,omitempty"`
}

// FileResult records the outcome of a single log file collection.
type FileResult struct {
	SrcPath   string `json:"src_path"`
	DestPath  string `json:"dest_path"`
	SizeBytes int64  `json:"size_bytes"`
	Error     string `json:"error,omitempty"`
	Skipped   bool   `json:"skipped,omitempty"`
	SkipNote  string `json:"skip_reason,omitempty"`
	Note      string `json:"note,omitempty"` // stored, but not exactly as on the host
}

// HostManifest is written into the archive as collection_manifest.json
// for each host, describing everything that was attempted and what succeeded.
type HostManifest struct {
	Hostname        string          `json:"hostname"`
	CollectedAt     time.Time       `json:"collected_at"`
	Profile         string          `json:"profile"`
	From            *time.Time      `json:"from,omitempty"`
	To              *time.Time      `json:"to,omitempty"`
	WekaVersion     string          `json:"weka_version,omitempty"`
	WekaDown        bool            `json:"weka_down,omitempty"`               // weka status failed
	WekaNoAuth      bool            `json:"weka_no_auth,omitempty"`            // weka status needs a login
	NotRoot         bool            `json:"not_root,omitempty"`                // files only root can see are missing
	ClusterFallback string          `json:"cluster_fallback_reason,omitempty"` // why a cluster run has only this host
	Commands        []CommandResult `json:"commands"`
	Files           []FileResult    `json:"files"`
	Errors          []string        `json:"errors,omitempty"`
	TotalFiles      int             `json:"total_files"`
	CollectedFiles  int             `json:"collected_files"`
	FailedFiles     int             `json:"failed_files"`
	TotalCommands   int             `json:"total_commands"`
	FailedCommands  int             `json:"failed_commands"`
	// SkippedCommands counts the WEKA commands of this node that were not run
	// because of WekaDown or WekaNoAuth.
	SkippedCommands int             `json:"skipped_commands,omitempty"`
	ClusterCommands *clusterCmdInfo `json:"cluster_commands,omitempty"` // --local without --node-only
	JournalOldest   string          `json:"journal_oldest,omitempty"`   // oldest entry of the system journal (UTC)
	Traces          *TraceResult    `json:"traces,omitempty"`
}

// clusterCmdInfo counts the cluster-wide commands and the extra commands. They
// run once per bundle and are not in the counts of a host.
type clusterCmdInfo struct {
	Total      int    `json:"total"`
	Failed     int    `json:"failed"`
	Skipped    int    `json:"skipped,omitempty"`
	SkipReason string `json:"skip_reason,omitempty"`
}

// wekaGap says why WEKA data of a host is missing, or "".
func (m *HostManifest) wekaGap() string {
	switch {
	case m.WekaDown:
		return "WEKA not available"
	case m.SkippedCommands > 0:
		return fmt.Sprintf("no WEKA login, %d commands skipped", m.SkippedCommands)
	}
	return ""
}

// notRoot is set if this process may not see all files of the host. Reading a
// folder without permission gives an empty list, not an error.
var notRoot = runtime.GOOS == "linux" && os.Geteuid() != 0

// TraceResult records what trace collection did on one host. It is written to
// collection_manifest.json and summarised in cluster_summary.json so that a
// skipped, failed or empty trace collection is visible in the bundle.
type TraceResult struct {
	Status        string   `json:"status"` // ok | partial | no_shards | failed | timeout | skipped
	Reason        string   `json:"reason,omitempty"`
	Shards        int      `json:"shards"`
	InWindow      *int     `json:"shards_in_window,omitempty"` // of these, started in the window; nil if not known
	Histograms    int      `json:"histograms"`
	UnparsedFiles int      `json:"unparsed_files,omitempty"` // files trace_extractor could not parse and skipped
	ExitCode      int      `json:"exit_code,omitempty"`
	Duration      string   `json:"duration,omitempty"`
	Archives      []string `json:"archives,omitempty"`
	From          string   `json:"from,omitempty"` // window given to trace_extractor (UTC)
	To            string   `json:"to,omitempty"`
}

// ── progress output ───────────────────────────────────────────────────────────

// verbose controls whether verbose output is printed to stderr.
var verbose bool

// noShellHistory skips collecting /root/.bash_history when true (--no-shell-history).
var noShellHistory bool

// debugLog receives all log output (including verbose) regardless of the
// --verbose flag. It is set to a real file early in main; until then it
// discards writes so the functions are safe to call before main initialises it.
var debugLog io.Writer = io.Discard

// logLine writes one message to the debug log and, if console is set, to
// stderr. It can hold error text of a command or a remote host, so it is
// redacted like the bundle.
func logLine(console bool, msg string) {
	line := redactText(msg) + "\n"
	if console {
		printConsole(line)
	}
	fmt.Fprint(debugLog, line)
}

// printConsole writes to stderr. While the run is being stopped it waits at
// most a second: a terminal that takes no more output must not hold that up.
func printConsole(line string) {
	if runCtx.Err() == nil {
		fmt.Fprint(os.Stderr, line)
		return
	}
	printed := make(chan struct{})
	go func() {
		fmt.Fprint(os.Stderr, line)
		close(printed)
	}()
	select {
	case <-printed:
	case <-time.After(time.Second):
	}
}

func logf(format string, args ...interface{}) {
	logLine(true, fmt.Sprintf(format, args...))
}

func vlogf(format string, args ...interface{}) {
	logLine(verbose, "[verbose] "+fmt.Sprintf(format, args...)) // always written to log file
}

func warnf(format string, args ...interface{}) {
	logLine(true, "[WARN]  "+fmt.Sprintf(format, args...))
}

func errorf(format string, args ...interface{}) {
	logLine(true, "[ERROR] "+fmt.Sprintf(format, args...))
}

func phase(name string) {
	line := fmt.Sprintf("\n==> %s\n", name)
	fmt.Fprint(os.Stderr, line)
	fmt.Fprint(debugLog, line)
}

// ── command runner ────────────────────────────────────────────────────────────

// cmdWorkers is the number of commands run in parallel within a single host collection.
// Commands are weka CLI calls (API calls to the management plane) and OS commands
// that are independent of each other — running them concurrently gives a large
// speedup over sequential execution.
const cmdWorkers = 8

// clusterCmdWorkers controls parallelism for non-stats cluster-wide weka API calls
// (weka cluster container, weka debug config show, etc.). These read cached state and
// are safe to run at full parallelism even on large clusters.
// Configurable via --cluster-cmd-workers.
var clusterCmdWorkers = 8

// statsWorkers is the max concurrent weka stats commands.
// weka stats --per-process aggregates data from every process on every node; on large
// clusters (100+ nodes) running 8 concurrent stats queries has been observed to
// CPU-starve the management process causing it to restart (SIGKILL on all in-flight
// CLI processes). Hard-capped at 2 — not user-configurable because there is no safe
// reason to raise it.
const statsWorkers = 2

// cmdOutput holds the result of a single command execution.
type cmdOutput struct {
	result CommandResult
	out    []byte
}

// runCommandsParallel runs specs concurrently (up to cmdWorkers at a time) and
// commandFileContent builds the bytes written to a collected output file.
// Always prepends "# command: <cmd>\n" so the file is self-documenting.
// If the command failed, "# error: <msg>\n" is added to the header.
// commandFileContent is the saved file for one command: header lines, then its
// output. Command output is text, so NUL bytes are removed from the error
// text and replaced by spaces in the output (WEKA 5.1.50's CLI ends its error
// text with one).
// JSON output is redacted here, because the archiver no longer sees it as a
// JSON document once the header is in front.
func commandFileContent(spec CommandSpec, out []byte, errStr string) []byte {
	header := "# command: " + spec.Cmd + "\n"
	if errStr != "" {
		header += "# error: " + strings.ReplaceAll(errStr, "\x00", "") + "\n"
	}
	return append([]byte(header), bytes.ReplaceAll(out, []byte{0}, []byte(" "))...)
}

// returns results in the same order as specs. It is safe to call from a single
// goroutine; tar writes happen after this returns.
// workers controls the max concurrency; use cmdWorkers for per-node commands and
// clusterCmdWorkers for cluster-wide API calls.
func runCommandsParallel(specs []CommandSpec, timeout time.Duration, workers int) []cmdOutput {
	outputs := make([]cmdOutput, len(specs))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, spec := range specs {
		i, spec := i, spec
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			result, out := runCommand(spec, timeout)
			outputs[i] = cmdOutput{result, out}
		}()
	}
	wg.Wait()
	return outputs
}

// runCommand executes a shell command with a timeout and returns its output.
// It is always non-fatal: errors are captured in the returned CommandResult.
// truncateCmdError shortens noisy multi-line error messages to one line.
// Weka CLI prints the full valid-event-types list on an invalid --type-list
// argument (exit 3); we only need the first line.
func truncateCmdError(msg string) string {
	if first := strings.SplitN(msg, "\n", 2)[0]; len(first) < len(msg) {
		return strings.TrimSpace(first) + " (truncated)"
	}
	return msg
}

func runCommand(spec CommandSpec, timeout time.Duration) (CommandResult, []byte) {
	if spec.MinTimeout > timeout {
		timeout = spec.MinTimeout
	}
	start := time.Now()
	result := CommandResult{
		Name:     spec.Name,
		Command:  redactText(spec.Cmd),
		Optional: spec.NodeOptional,
	}

	ctx, cancel := context.WithTimeout(runCtx, timeout)
	defer cancel()

	cmd := groupCommand(ctx, "sh", "-c", spec.Cmd)
	var out []byte
	var err error
	step(func() { out, err = cmd.Output() })
	result.Duration = time.Since(start)

	if err = commandError(err); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			result.ExitCode = exitErr.ExitCode()
			// Include stderr in output for diagnosis. WEKA 5.1.50's CLI ends
			// its error text with a NUL byte; drop NULs so the text prints
			// cleanly and the command file is not taken for binary.
			if len(exitErr.Stderr) > 0 {
				result.Error = strings.TrimSpace(strings.ReplaceAll(string(exitErr.Stderr), "\x00", ""))
			} else {
				result.Error = err.Error()
			}
		} else {
			result.Error = err.Error()
		}
		if ctx.Err() == context.DeadlineExceeded {
			why := "timed out after " + timeout.String()
			if exitErr, ok := err.(*exec.ExitError); ok && len(exitErr.Stderr) > 0 {
				why += ": " + result.Error
			}
			result.Error = why
		}
		// Here, because the text goes to the console, the debug log, the
		// manifest and the header of the output file.
		result.Error = redactText(result.Error)
		vlogf("  command %q: exit %d: %s", spec.Name, result.ExitCode, result.Error)
	} else {
		vlogf("  command %q: OK (%s, %d bytes)", spec.Name, result.Duration.Round(time.Millisecond), len(out))
	}
	return result, out
}

// wekaStatus runs "weka status" once per run, to avoid repeated status calls.
// It tells whether WEKA answers and whether there is a login.
var wekaStatus = sync.OnceValues(runWekaStatus)

const wekaStatusTimeout = 30 * time.Second

func runWekaStatus() (CommandResult, []byte) {
	res, out := runCommand(CommandSpec{Name: "weka status", Cmd: "weka status"}, wekaStatusTimeout)
	if res.ExitCode == wekaExitNoLogin {
		warnf("There is %s: what needs one is skipped. To include it, run 'weka user login' first (as root if you use sudo).", skipNoLogin)
	}
	return res, out
}

// wekaExitNoLogin is the exit code of the weka CLI when it needs a login.
const wekaExitNoLogin = 41

// Why WEKA commands are not run.
const (
	skipNoLogin  = "no WEKA login on this host"
	skipWekaDown = "WEKA not available on this host"
)

// wekaLoginMissing reports whether commands that talk to the cluster would
// only fail for lack of a login.
func wekaLoginMissing() bool {
	res, _ := wekaStatus()
	return res.ExitCode == wekaExitNoLogin
}

// wekaSkipReason says why commands that talk to the cluster are not run on this
// host, or returns "". If "weka status" failed it is asked once more: WEKA may
// only have been busy at the start of the run.
var wekaSkipReason = sync.OnceValue(findWekaSkipReason)

func findWekaSkipReason() string {
	res, _ := wekaStatus()
	if res.Error != "" && res.ExitCode != wekaExitNoLogin {
		res, _ = runWekaStatus()
	}
	switch {
	case res.ExitCode == wekaExitNoLogin:
		return skipNoLogin
	case res.Error != "":
		return skipWekaDown
	}
	return ""
}

// journalctlWithWindow runs journalctl filtered to the collection time window.
func journalctlWithWindow(from, to time.Time, timeout time.Duration) (CommandResult, []byte) {
	var cmd string
	switch {
	case !from.IsZero() && !to.IsZero():
		cmd = fmt.Sprintf("journalctl --no-pager -S '%s' -U '%s'",
			from.Format("2006-01-02 15:04:05"),
			to.Format("2006-01-02 15:04:05"))
	case !from.IsZero():
		cmd = fmt.Sprintf("journalctl --no-pager -S '%s'",
			from.Format("2006-01-02 15:04:05"))
	default:
		cmd = "journalctl --no-pager -n 10000"
	}
	return runCommand(CommandSpec{Name: "journalctl", Cmd: cmd}, timeout)
}

// journalOldest returns the time of the oldest entry of the system journal, or
// the zero time. The journals of users are left out: they can be much older.
func journalOldest(timeout time.Duration) time.Time {
	_, out := runCommand(CommandSpec{Name: "journalctl_oldest", Cmd: "journalctl --system --no-pager -q -o short-unix | head -n 1"}, timeout)
	stamp, _, _ := strings.Cut(string(out), ".")
	secs, err := strconv.ParseInt(strings.TrimSpace(stamp), 10, 64)
	if err != nil {
		return time.Time{}
	}
	return time.Unix(secs, 0)
}

// ── log file collector ────────────────────────────────────────────────────────

// globBase returns the static prefix of a glob pattern — everything before the
// first wildcard character. Used to strip the base from matched paths so that
// directory structure is preserved in the archive.
//
// Examples:
//
//	/opt/weka/logs/*/syslog.log   → "/opt/weka/logs/"
//	/var/log/messages             → "/var/log/"
//	/opt/weka/logs/smbw/pacemaker/pacemaker.log → "/opt/weka/logs/smbw/pacemaker/"
func globBase(pattern string) string {
	idx := strings.IndexAny(pattern, "*?[")
	if idx < 0 {
		// No wildcard — use the directory containing the file.
		return filepath.Dir(pattern) + "/"
	}
	// Use the directory that *contains* the first wildcard component.
	// e.g. /var/log/messages-*  → /var/log/   (not /var/log/messages-)
	// e.g. /opt/weka/logs/*/syslog.log → /opt/weka/logs/
	// e.g. /var/log/audit/audit.log.*  → /var/log/audit/
	return filepath.Dir(pattern[:idx]) + "/"
}

// maxUnpackedLog limits the size of an unpacked .gz, which is held in memory.
var maxUnpackedLog int64 = 512 << 20

// compressedLogFormats are recognised by file name or by the first bytes.
var compressedLogFormats = []struct{ ext, magic string }{
	{".gz", "\x1f\x8b"},
	{".xz", "\xfd7zXZ\x00"},
	{".zst", "\x28\xb5\x2f\xfd"},
	{".bz2", "BZh91AY&SY"},
}

// unpackLog returns what to archive for a log file with the given content and
// archive name. Compressed content cannot be redacted, so a .gz is unpacked
// (which also lets the bundle compress all logs together) and other formats
// are left out: then skip says why. note says how content differs from the
// file. taken means that there is also a file with the name without .gz.
func unpackLog(data []byte, dest string, taken bool) (content []byte, name, note, skip string) {
	content, name = data, dest
	for _, f := range compressedLogFormats {
		if !bytes.HasPrefix(data, []byte(f.magic)) && (!strings.HasSuffix(dest, f.ext) || isLikelyText(data)) {
			continue
		}
		if f.ext != ".gz" {
			return nil, dest, "", f.ext + " data is not unpacked and cannot be redacted"
		}
		var err error
		if content, note, err = gunzipLog(data); err != nil {
			return nil, dest, "", fmt.Sprintf("damaged .gz (%v), nothing could be unpacked", err)
		}
		name = strings.TrimSuffix(dest, ".gz")
		if taken {
			name += ".unpacked"
		}
		break
	}
	if n := bytes.Count(content, []byte{0}); n > 0 && isLikelyText(content) {
		nulNote := fmt.Sprintf("%d NUL bytes in the text, each run stored as one space", n)
		note = strings.TrimPrefix(note+"; "+nulNote, "; ")
	}
	return content, name, note, ""
}

// gunzipLog unpacks a .gz in memory. Of a damaged or very large one it keeps
// the start, up to the last complete line: redaction may not recognise a
// value that is cut.
func gunzipLog(data []byte) (out []byte, note string, err error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, "", err
	}
	out, err = io.ReadAll(io.LimitReader(gz, maxUnpackedLog+1))
	switch {
	case int64(len(out)) > maxUnpackedLog:
		out = out[:maxUnpackedLog]
		note = fmt.Sprintf("only the first %d MB of the unpacked .gz are kept", maxUnpackedLog>>20)
	case err != nil && len(out) == 0:
		return nil, "", err
	case err != nil:
		note = fmt.Sprintf("damaged .gz (%v): only the part that could be unpacked is kept", err)
	default:
		return out, "", nil
	}
	if i := bytes.LastIndexByte(out, '\n'); i >= 0 {
		out = out[:i+1]
	}
	return out, note, nil
}

// collectLogFile adds a single log file to the tar writer.
// destPath is the full path inside the archive (archiveRoot already included).
// Compressed files are handled by unpackLog.
// Returns a FileResult describing success or failure.
func collectLogFile(tw *tar.Writer, srcPath, destPath string) FileResult {
	result := FileResult{
		SrcPath:  srcPath,
		DestPath: destPath,
	}

	f, err := os.Open(srcPath)
	if err != nil {
		result.Error = fmt.Sprintf("open: %v", err)
		vlogf("  file %s: SKIP: %s", srcPath, result.Error)
		result.Skipped = true
		return result
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		result.Error = fmt.Sprintf("stat: %v", err)
		result.Skipped = true
		return result
	}

	// The content is read into memory so that it can be redacted and (with
	// --anonymize) anonymized. LimitReader guards against live-growing files.
	data, readErr := io.ReadAll(io.LimitReader(f, info.Size()))
	if readErr != nil {
		result.Error = fmt.Sprintf("read: %v", readErr)
		return result
	}
	taken := false
	if plain, ok := strings.CutSuffix(srcPath, ".gz"); ok {
		_, err := os.Lstat(plain)
		taken = err == nil
	}
	data, result.DestPath, result.Note, result.SkipNote = unpackLog(data, destPath, taken)
	if result.SkipNote != "" {
		result.Skipped = true
		return result
	}
	result.SizeBytes = int64(len(data))
	if err := addBytesToArchiveWithMtime(tw, result.DestPath, data, info.ModTime()); err != nil {
		result.Error = fmt.Sprintf("tar write: %v", err)
		return result
	}
	vlogf("  file %s: OK (%d bytes)", srcPath, len(data))
	return result
}

// addBytesToArchiveWithMtime is like addBytesToArchive but preserves the
// source file's mtime — used for log files whose timestamps callers care about.
func addBytesToArchiveWithMtime(tw *tar.Writer, name string, data []byte, mtime time.Time) error {
	if globalAnonymizer.enabled {
		name = string(globalAnonymizer.Apply([]byte(name)))
	}
	data = archiveContent(data)
	hdr := &tar.Header{
		Name:    name,
		Mode:    0644,
		Size:    int64(len(data)),
		ModTime: mtime,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

// archiveContent returns data as it is stored in the bundle: text redacted
// and anonymized, binary data (atop files, trace archives) with only the
// anonymizer's exact replacements, because the patterns could match and
// corrupt it. A run of NUL bytes in text becomes one space, so that it cannot
// separate a credential's name from its value.
func archiveContent(data []byte) []byte {
	if !isLikelyText(data) {
		return globalAnonymizer.ApplyLiteralOnly(data)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		data = squeezeNULs(data)
	}
	return globalAnonymizer.Apply(redactSensitive(data))
}

// squeezeNULs replaces every run of NUL bytes with one space.
func squeezeNULs(b []byte) []byte {
	var out []byte
	for {
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			return append(out, b...)
		}
		out = append(append(out, b[:i]...), ' ')
		b = bytes.TrimLeft(b[i:], "\x00")
	}
}

// isLikelyText reports whether b is text. Without NUL bytes near the start it
// is. With them it still can be, because a log can hold a long run of them
// after a crash or a rotation: then the first 64 KB of other bytes decide.
// Text has almost no other control characters; in compressed or binary data 7%
// or more of the bytes are. Tab to carriage return, backspace, escape (colours)
// and the group separator (audit records) do occur in text. UTF-16 text (byte
// order mark at the start) is not changed, so it counts as binary.
func isLikelyText(b []byte) bool {
	if bytes.IndexByte(b[:min(len(b), 8<<10)], 0) < 0 {
		return true
	}
	if bytes.HasPrefix(b, []byte("\xff\xfe")) || bytes.HasPrefix(b, []byte("\xfe\xff")) {
		return false
	}
	seen, control := 0, 0
	for _, c := range b {
		if c == 0 {
			continue
		}
		if c < 0x20 && (c < '\b' || c > '\r') && c != 0x1b && c != 0x1d || c == 0x7f {
			control++
		}
		if seen++; seen == 64<<10 {
			break
		}
	}
	return control <= 8 || control*100 <= seen*3
}

// addBytesToArchive adds in-memory bytes as a file in the tar archive.
// The content is redacted and anonymized by archiveContent. The archive path
// (name) is always run through
// the full anonymizer when enabled, so directory structure does not leak
// hostnames or IPs.
func addBytesToArchive(tw *tar.Writer, name string, data []byte) error {
	if globalAnonymizer.enabled {
		name = string(globalAnonymizer.Apply([]byte(name)))
	}
	data = archiveContent(data)
	hdr := &tar.Header{
		Name:    name,
		Mode:    0644,
		Size:    int64(len(data)),
		ModTime: time.Now(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

// ── process snapshot ─────────────────────────────────────────────────────────
//
// collectProcessSnapshot reads /proc/<pid>/* for every visible process and
// writes hosts/<hostname>/system/process_snapshot.json. It captures data that
// ps cannot supply: FD type breakdown, resource limits (open-file and memlock),
// OOM score/adj, voluntary and involuntary context switches, per-process I/O
// accounting, all 7 namespace IDs, and CPU affinity.
//
// CPU% is the lifetime average (total CPU ticks / elapsed seconds) — a single
// snapshot cannot produce an instantaneous figure without two samples.

// procFDs holds open-FD count, type breakdown, and the per-process limits.
type procFDs struct {
	Total     int    `json:"total"`
	Files     int    `json:"files"`      // regular file paths
	Sockets   int    `json:"sockets"`    // socket:[]
	Pipes     int    `json:"pipes"`      // pipe:[]
	Other     int    `json:"other"`      // anon_inode:[eventfd], etc.
	LimitSoft string `json:"limit_soft"` // "unlimited" or integer string
	LimitHard string `json:"limit_hard"`
	Error     string `json:"error,omitempty"` // set if /proc/PID/fd unreadable
}

// procMemory holds resident, virtual, peak, locked memory, and memlock limits.
type procMemory struct {
	RSSKB       int64  `json:"rss_kb"`
	VSZKB       int64  `json:"vsz_kb"`
	PeakVSZKB   int64  `json:"peak_vsz_kb"`
	LockedKB    int64  `json:"locked_kb"`
	MemlockSoft string `json:"memlock_limit_soft"` // "unlimited" or bytes string
	MemlockHard string `json:"memlock_limit_hard"`
}

// procOOM holds the kernel OOM score and the user-configurable adj value.
type procOOM struct {
	Score int `json:"score"`
	Adj   int `json:"adj"`
}

// procCtx holds voluntary and involuntary context-switch counts.
type procCtx struct {
	Voluntary   int64 `json:"voluntary"`
	Involuntary int64 `json:"involuntary"`
}

// procIO holds per-process I/O accounting from /proc/PID/io.
type procIO struct {
	RChar               int64 `json:"rchar"`
	WChar               int64 `json:"wchar"`
	SyscR               int64 `json:"syscr"`
	SyscW               int64 `json:"syscw"`
	ReadBytes           int64 `json:"read_bytes"`
	WriteBytes          int64 `json:"write_bytes"`
	CancelledWriteBytes int64 `json:"cancelled_write_bytes"`
}

// procSnap is one entry in the process snapshot JSON array.
type procSnap struct {
	PID         int               `json:"pid"`
	PPID        int               `json:"ppid"`
	User        string            `json:"user"`
	UID         int               `json:"uid"`
	State       string            `json:"state"`   // R/S/D/Z/T/…
	Threads     int               `json:"threads"` // total thread count (nlwp)
	CPUPct      float64           `json:"cpu_pct"` // lifetime average
	MEMPct      float64           `json:"mem_pct"`
	Comm        string            `json:"comm"`         // short name from /proc/PID/status
	Cmdline     string            `json:"cmdline"`      // full argv; "[comm]" for kernel threads
	StartTime   string            `json:"start_time"`   // RFC3339 UTC
	ElapsedSecs int64             `json:"elapsed_secs"` // seconds since start
	CPUAffinity string            `json:"cpu_affinity"` // e.g. "0-3,8-11"
	Namespaces  map[string]string `json:"namespaces"`   // ns-type → "type:[inode]"
	FDs         procFDs           `json:"fds"`
	Memory      procMemory        `json:"memory"`
	OOM         procOOM           `json:"oom"`
	CtxSwitches procCtx           `json:"context_switches"`
	IO          procIO            `json:"io"`
}

// procKBField parses a /proc/PID/status value like "12345 kB" → int64.
func procKBField(v string) int64 {
	fields := strings.Fields(v)
	if len(fields) == 0 {
		return 0
	}
	n, _ := strconv.ParseInt(fields[0], 10, 64)
	return n
}

// scanProcFDs counts and classifies open file descriptors by reading the
// symlinks under /proc/PID/fd/.
func scanProcFDs(fdDir string) procFDs {
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return procFDs{Error: err.Error()}
	}
	fds := procFDs{Total: len(entries)}
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join(fdDir, e.Name()))
		if err != nil {
			fds.Other++
			continue
		}
		switch {
		case strings.HasPrefix(target, "socket:"):
			fds.Sockets++
		case strings.HasPrefix(target, "pipe:"):
			fds.Pipes++
		case strings.HasPrefix(target, "/"):
			fds.Files++
		default:
			fds.Other++ // anon_inode:[eventfd], memfd:, etc.
		}
	}
	return fds
}

// parseProcLimits extracts "Max open files" and "Max locked memory" limits
// from /proc/PID/limits and writes them into snap.
func parseProcLimits(data []byte, snap *procSnap) {
	for _, line := range strings.Split(string(data), "\n") {
		// Limits file columns: <Name tokens…> <Soft> <Hard> [<Units>]
		// "Max open files            65536   65536   files"  → 3 name tokens
		// "Max locked memory         unlimited unlimited bytes" → 3 name tokens
		fields := strings.Fields(line)
		switch {
		case strings.HasPrefix(line, "Max open files") && len(fields) >= 5:
			snap.FDs.LimitSoft = fields[3]
			snap.FDs.LimitHard = fields[4]
		case strings.HasPrefix(line, "Max locked memory") && len(fields) >= 5:
			snap.Memory.MemlockSoft = fields[3]
			snap.Memory.MemlockHard = fields[4]
		}
	}
}

// scanProcNamespaces reads /proc/PID/ns/ symlinks and returns a map of
// namespace type → "type:[inode]" (e.g. "net:[4026531992]").
func scanProcNamespaces(nsDir string) map[string]string {
	entries, err := os.ReadDir(nsDir)
	if err != nil {
		return nil
	}
	ns := make(map[string]string, len(entries))
	for _, e := range entries {
		if target, err := os.Readlink(filepath.Join(nsDir, e.Name())); err == nil {
			ns[e.Name()] = target
		}
	}
	return ns
}

// collectProcessSnapshot reads /proc for every PID and writes a rich JSON
// snapshot to hosts/<hostname>/system/process_snapshot.json.
func collectProcessSnapshot(tw *tar.Writer, hostRoot string) {
	// ── system-wide constants needed for calculations ─────────────────────

	var uptimeSecs float64
	var bootTimeUnix int64

	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		if fields := strings.Fields(string(data)); len(fields) > 0 {
			uptimeSecs, _ = strconv.ParseFloat(fields[0], 64)
		}
	}
	if data, err := os.ReadFile("/proc/stat"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "btime ") {
				if fields := strings.Fields(line); len(fields) >= 2 {
					bootTimeUnix, _ = strconv.ParseInt(fields[1], 10, 64)
				}
				break
			}
		}
	}
	var memTotalKB int64
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "MemTotal:") {
				if fields := strings.Fields(line); len(fields) >= 2 {
					memTotalKB, _ = strconv.ParseInt(fields[1], 10, 64)
				}
				break
			}
		}
	}

	// USER_HZ: clock ticks per second — always 100 on Linux/amd64.
	const clkTck float64 = 100

	// UID → username cache to avoid repeated nsswitch/LDAP calls.
	uidCache := make(map[int]string)
	lookupUID := func(uid int) string {
		if name, ok := uidCache[uid]; ok {
			return name
		}
		name := strconv.Itoa(uid)
		if u, err := user.LookupId(name); err == nil {
			name = u.Username
		}
		uidCache[uid] = name
		return name
	}

	// ── iterate /proc ─────────────────────────────────────────────────────

	entries, err := os.ReadDir("/proc")
	if err != nil {
		warnf("process_snapshot: cannot read /proc: %v", err)
		return
	}

	var snaps []procSnap
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue // not a PID directory
		}

		base := fmt.Sprintf("/proc/%d", pid)
		snap := procSnap{PID: pid}

		// /proc/PID/status — most scalar fields live here.
		statusData, err := os.ReadFile(base + "/status")
		if err != nil {
			continue // process exited between ReadDir and now
		}
		for _, line := range strings.Split(string(statusData), "\n") {
			kv := strings.SplitN(line, ":", 2)
			if len(kv) != 2 {
				continue
			}
			k, v := strings.TrimSpace(kv[0]), strings.TrimSpace(kv[1])
			switch k {
			case "Name":
				snap.Comm = v
			case "State":
				if len(v) > 0 {
					snap.State = string(v[0]) // "S (sleeping)" → "S"
				}
			case "PPid":
				snap.PPID, _ = strconv.Atoi(v)
			case "Uid":
				if fields := strings.Fields(v); len(fields) > 0 {
					uid, _ := strconv.Atoi(fields[0])
					snap.UID = uid
					snap.User = lookupUID(uid)
				}
			case "Threads":
				snap.Threads, _ = strconv.Atoi(v)
			case "VmPeak":
				snap.Memory.PeakVSZKB = procKBField(v)
			case "VmSize":
				snap.Memory.VSZKB = procKBField(v)
			case "VmRSS":
				snap.Memory.RSSKB = procKBField(v)
			case "VmLck":
				snap.Memory.LockedKB = procKBField(v)
			case "voluntary_ctxt_switches":
				snap.CtxSwitches.Voluntary, _ = strconv.ParseInt(v, 10, 64)
			case "nonvoluntary_ctxt_switches":
				snap.CtxSwitches.Involuntary, _ = strconv.ParseInt(v, 10, 64)
			case "Cpus_allowed_list":
				snap.CPUAffinity = v
			}
		}
		if memTotalKB > 0 && snap.Memory.RSSKB > 0 {
			snap.MEMPct = float64(snap.Memory.RSSKB) / float64(memTotalKB) * 100
		}

		// /proc/PID/cmdline — NUL-separated argv; empty for kernel threads.
		if cmdData, err := os.ReadFile(base + "/cmdline"); err == nil && len(cmdData) > 0 {
			snap.Cmdline = procCmdline(cmdData)
		}
		if snap.Cmdline == "" {
			snap.Cmdline = "[" + snap.Comm + "]" // kernel thread
		}

		// /proc/PID/stat — starttime (field 22) and CPU ticks (fields 14+15).
		// Skip past comm (in parens, may contain spaces/parens) by finding last ')'.
		if statData, err := os.ReadFile(base + "/stat"); err == nil {
			statStr := string(statData)
			if idx := strings.LastIndex(statStr, ")"); idx >= 0 {
				// After ')': [0]=state [1]=ppid … [11]=utime [12]=stime … [19]=starttime
				fields := strings.Fields(statStr[idx+1:])
				if len(fields) > 19 {
					utime, _ := strconv.ParseInt(fields[11], 10, 64)
					stime, _ := strconv.ParseInt(fields[12], 10, 64)
					startTicks, _ := strconv.ParseInt(fields[19], 10, 64)
					startSecs := float64(startTicks) / clkTck
					if bootTimeUnix > 0 {
						snap.StartTime = time.Unix(bootTimeUnix+int64(startSecs), 0).
							UTC().Format(time.RFC3339)
					}
					if uptimeSecs > startSecs {
						elapsed := uptimeSecs - startSecs
						snap.ElapsedSecs = int64(elapsed)
						snap.CPUPct = float64(utime+stime) / clkTck / elapsed * 100
					}
				}
			}
		}

		// /proc/PID/fd/ — count and classify open file descriptors.
		snap.FDs = scanProcFDs(base + "/fd")

		// /proc/PID/limits — FD and memlock ceilings.
		if limData, err := os.ReadFile(base + "/limits"); err == nil {
			parseProcLimits(limData, &snap)
		}

		// /proc/PID/oom_score and oom_score_adj.
		if data, err := os.ReadFile(base + "/oom_score"); err == nil {
			snap.OOM.Score, _ = strconv.Atoi(strings.TrimSpace(string(data)))
		}
		if data, err := os.ReadFile(base + "/oom_score_adj"); err == nil {
			snap.OOM.Adj, _ = strconv.Atoi(strings.TrimSpace(string(data)))
		}

		// /proc/PID/io — I/O accounting (requires root or same UID).
		if ioData, err := os.ReadFile(base + "/io"); err == nil {
			for _, line := range strings.Split(string(ioData), "\n") {
				kv := strings.SplitN(line, ":", 2)
				if len(kv) != 2 {
					continue
				}
				k, v := strings.TrimSpace(kv[0]), strings.TrimSpace(kv[1])
				val, _ := strconv.ParseInt(v, 10, 64)
				switch k {
				case "rchar":
					snap.IO.RChar = val
				case "wchar":
					snap.IO.WChar = val
				case "syscr":
					snap.IO.SyscR = val
				case "syscw":
					snap.IO.SyscW = val
				case "read_bytes":
					snap.IO.ReadBytes = val
				case "write_bytes":
					snap.IO.WriteBytes = val
				case "cancelled_write_bytes":
					snap.IO.CancelledWriteBytes = val
				}
			}
		}

		// /proc/PID/ns/ — namespace inode IDs (net, pid, mnt, uts, ipc, user, cgroup).
		snap.Namespaces = scanProcNamespaces(base + "/ns")

		snaps = append(snaps, snap)
	}

	sort.Slice(snaps, func(i, j int) bool { return snaps[i].PID < snaps[j].PID })

	data, err := json.MarshalIndent(snaps, "", "  ")
	if err != nil {
		warnf("process_snapshot: marshal failed: %v", err)
		return
	}
	dest := filepath.Join(hostRoot, "system", "process_snapshot.json")
	if err := addBytesToArchive(tw, dest, data); err != nil {
		warnf("process_snapshot: archive write failed: %v", err)
		return
	}
	logf("  process_snapshot: collected %d processes", len(snaps))
}

// procCmdline turns /proc/PID/cmdline into one redacted line. It is redacted
// here because the snapshot is stored as JSON, where the rule for "name: value"
// lines does not apply.
func procCmdline(data []byte) string {
	args := strings.FieldsFunc(string(data), func(r rune) bool { return r == 0 })
	return redactText(strings.Join(args, " "))
}

// ── local collection ──────────────────────────────────────────────────────────

// CollectLocal collects all logs and command outputs from the local host and
// writes them into the provided tar.Writer under archiveRoot.
// When nodeOnly is true, cluster-wide weka commands (those with NodeLocal==false
// in defaultCommands and profile command slices) are skipped — they will be run
// once by the cluster orchestrator instead.
// Returns a HostManifest describing what was collected.
func CollectLocal(tw *tar.Writer, archiveRoot, profile string, from, to time.Time, cmdTimeout time.Duration, nodeOnly bool, containerNames []string, extraCmds []CommandSpec) HostManifest {
	hostname, _ := os.Hostname()
	// pathHostname is the value used to construct archive paths
	// (hosts/<pathHostname>/...). When --anonymize is on we route it through
	// the replacer so the tar directory tree does not leak real hostnames.
	pathHostname := hostname
	if globalAnonymizer.enabled {
		pathHostname = string(globalAnonymizer.Apply([]byte(hostname)))
	}
	manifest := HostManifest{
		Hostname:    pathHostname,
		CollectedAt: time.Now(),
		Profile:     profile,
	}
	if !from.IsZero() {
		t := from
		manifest.From = &t
	}
	if !to.IsZero() {
		t := to
		manifest.To = &t
	}
	if notRoot {
		manifest.NotRoot = true
		warnf("[%s] not running as root: logs and command output that only root can read are missing, often without an error. Use sudo to include them.", hostname)
	}

	hostRoot := filepath.Join(archiveRoot, "hosts", pathHostname)

	// ── phase: system commands (parallel) ────────────────────────────────
	activeSysCmds := systemCommands
	if noShellHistory {
		activeSysCmds = make([]CommandSpec, 0, len(systemCommands))
		for _, s := range systemCommands {
			if s.Name != "bash_history" {
				activeSysCmds = append(activeSysCmds, s)
			}
		}
	}
	phase(fmt.Sprintf("[%s] System commands (%d parallel)", hostname, cmdWorkers))
	sysOutputs := runCommandsParallel(activeSysCmds, cmdTimeout, cmdWorkers)
	for i, spec := range activeSysCmds {
		co := sysOutputs[i]
		manifest.Commands = append(manifest.Commands, co.result)
		if co.result.Error != "" {
			if spec.NodeOptional {
				vlogf("[%s] command %q failed (exit %d): %s", hostname, spec.Name, co.result.ExitCode, co.result.Error)
			} else {
				warnf("[%s] command %q failed (exit %d): %s", hostname, spec.Name, co.result.ExitCode, truncateCmdError(co.result.Error))
			}
		}
		content := commandFileContent(spec, co.out, co.result.Error)
		dest := filepath.Join(hostRoot, "system", spec.Name+".txt")
		if err := addBytesToArchive(tw, dest, content); err != nil {
			warnf("[%s] could not add %s to archive: %v", hostname, spec.Name, err)
		}
	}

	// ── phase: process snapshot ──────────────────────────────────────────
	phase(fmt.Sprintf("[%s] Process snapshot", hostname))
	collectProcessSnapshot(tw, hostRoot)

	// ── phase: weka CLI commands (parallel) ───────────────────────────────
	phase(fmt.Sprintf("[%s] Weka commands (profile: %s, %d parallel)", hostname, profile, cmdWorkers))

	switch wekaSkipReason() {
	case skipNoLogin:
		manifest.WekaNoAuth = true
	case skipWekaDown:
		manifest.WekaDown = true
		status, _ := wekaStatus()
		warnf("[%s] WEKA is not available (weka status: %s). Only 'weka local' commands and log files are collected.", hostname, truncateCmdError(status.Error))
	}

	allWekaCmds := append(append(append([]CommandSpec{}, defaultCommands...), buildWindowedDefaultCmds(from, to)...), buildProfileCommands(profile, from, to)...)

	var wekaToRun []CommandSpec
	var skippedClusterCmds int
	for _, spec := range allWekaCmds {
		if nodeOnly && !spec.NodeLocal {
			skippedClusterCmds++
			continue
		}
		if (manifest.WekaDown || manifest.WekaNoAuth) && !spec.LocalOnly {
			manifest.SkippedCommands++
			continue
		}
		wekaToRun = append(wekaToRun, spec)
	}
	if skippedClusterCmds > 0 {
		vlogf("  [%s] skipping %d cluster-wide commands (--node-only)", hostname, skippedClusterCmds)
	}
	if manifest.SkippedCommands > 0 {
		vlogf("  [%s] skipping %d commands that need a running WEKA and a login", hostname, manifest.SkippedCommands)
	}
	logf("  [%s] running %d weka commands", hostname, len(wekaToRun))
	wekaOutputs := runCommandsParallel(wekaToRun, cmdTimeout, cmdWorkers)
	for i, spec := range wekaToRun {
		co := wekaOutputs[i]
		manifest.Commands = append(manifest.Commands, co.result)
		if co.result.Error != "" {
			if spec.Profile != "" || spec.NodeOptional {
				// Protocol-specific or node-optional command — failure is expected on
				// some nodes/distros. Log to verbose/debug only, not as a WARN.
				vlogf("[%s] command %q failed (exit %d): %s", hostname, spec.Name, co.result.ExitCode, co.result.Error)
			} else {
				warnf("[%s] command %q failed (exit %d): %s", hostname, spec.Name, co.result.ExitCode, truncateCmdError(co.result.Error))
			}
		}
		content := commandFileContent(spec, co.out, co.result.Error)
		wekaSubdir := "weka"
		if spec.Profile == ProfilePerf {
			wekaSubdir = "weka/perf"
		}
		dest := filepath.Join(hostRoot, wekaSubdir, spec.Name+".txt")
		if err := addBytesToArchive(tw, dest, content); err != nil {
			warnf("[%s] could not add %s to archive: %v", hostname, spec.Name, err)
		}
		if spec.Name == "weka_version" && len(co.out) > 0 {
			manifest.WekaVersion = strings.TrimSpace(string(co.out))
		}
	}

	// ── phase: weka local resources (dynamic, per container) ─────────────
	// Parse weka local ps output to discover which containers exist on this
	// node (differs between backends: drives0/compute0/frontend0, and clients:
	// client), then collect resources for each.
	// weka local ps/resources talk to the local agent only — run regardless of
	// cluster auth availability.
	//
	// activeContainerDirs is populated here and re-used in the log-file phase
	// to skip stale /opt/weka/logs/<old-container>/ directories that remain on
	// disk after a container is removed or renamed.
	activeContainerDirs := map[string]bool{}
	{
		// Run weka local ps -J separately for container discovery — the collected
		// weka_local_ps command runs without -J for human readability and cannot
		// be reused here.
		var containers []struct {
			Name string `json:"name"`
		}
		res, localPSJSON := runCommand(CommandSpec{Name: "container list", Cmd: "weka local ps -v -J"}, cmdTimeout)
		if res.Error == "" {
			if err := json.Unmarshal(localPSJSON, &containers); err != nil {
				res.Error = "output is not as expected: " + err.Error()
			}
		}
		if res.Error != "" {
			warnf("[%s] could not list the local containers, their resources are not collected: %s", hostname, truncateCmdError(res.Error))
		}
		for _, c := range containers {
			activeContainerDirs[c.Name] = true
		}

		// addLocalCmd runs a single node-local command and appends it to the archive.
		addLocalCmd := func(spec CommandSpec, ext string) {
			result, out := runCommand(spec, cmdTimeout)
			manifest.Commands = append(manifest.Commands, result)
			if result.Error != "" {
				vlogf("[%s] %s failed: %s", hostname, spec.Name, result.Error)
			}
			content := commandFileContent(spec, out, result.Error)
			dest := filepath.Join(hostRoot, "weka", spec.Name+ext)
			if err := addBytesToArchive(tw, dest, content); err != nil {
				warnf("[%s] could not add %s to archive: %v", hostname, spec.Name, err)
			}
		}

		// protocol containers that may have wekafs mounts
		protocolContainers := map[string]bool{"ganesha": true, "smbw": true, "s3": true, "envoy": true}

		for _, c := range containers {
			name := c.Name

			// base resources
			addLocalCmd(CommandSpec{
				Name:      "weka_local_resources_" + name,
				Cmd:       "weka local resources -C " + name,
				NodeLocal: true,
			}, ".txt")

			// net --stable: per-container network device details with gateway, PCI ID.
			addLocalCmd(CommandSpec{
				Name:      "weka_local_resources_net_" + name,
				Cmd:       "weka local resources -C " + name + " net --stable",
				NodeLocal: true,
			}, ".txt")

			// --stable: container resource config — detects auto-core allocation.
			addLocalCmd(CommandSpec{
				Name:      "weka_local_resources_stable_" + name,
				Cmd:       "weka local resources -C " + name + " --stable",
				NodeLocal: true,
			}, ".txt")

			// protocol container mounts: detects writecache usage on protocol containers.
			if protocolContainers[name] {
				addLocalCmd(CommandSpec{
					Name:      "weka_protocol_mounts_" + name,
					Cmd:       "weka local exec --container " + name + " mount -t wekafs",
					NodeLocal: true,
				}, ".txt")
			}
		}
	}

	// ── phase: journalctl ────────────────────────────────────────────────
	phase(fmt.Sprintf("[%s] Journalctl (time-windowed)", hostname))
	result, out := journalctlWithWindow(from, to, 2*cmdTimeout)
	manifest.Commands = append(manifest.Commands, result)
	if result.Error != "" {
		warnf("[%s] journalctl failed: %s", hostname, result.Error)
	} else {
		oldest := journalOldest(cmdTimeout)
		at := oldest.UTC().Format(time.RFC3339)
		if !oldest.IsZero() {
			manifest.JournalOldest = at
		}
		empty := len(bytes.TrimSpace(out)) == 0 || bytes.HasSuffix(bytes.TrimSpace(out), []byte("-- No entries --"))
		switch {
		case oldest.IsZero() && empty:
			warnf("[%s] no journal could be read", hostname)
		case oldest.IsZero(): // not every journalctl can tell its time
		case oldest.After(from) && !from.IsZero():
			warnf("[%s] the journal starts at %s, after the start of the window", hostname, at)
		case empty:
			warnf("[%s] the journal has no entries for the window (its oldest entry is from %s)", hostname, at)
		}
	}
	jctlSpec := CommandSpec{Name: "journalctl", Cmd: result.Command}
	_ = addBytesToArchive(tw, filepath.Join(hostRoot, "system", "journalctl.txt"), commandFileContent(jctlSpec, out, result.Error))

	// weka-agent journal: scoped to the --start-time/--end-time window when given,
	// capped at 50k lines otherwise. The line cap is a safety net — earlier
	// versions allowed unbounded collection which caused OOM on memory-constrained
	// nodes; today's 8h default makes that unlikely but the cap is kept defensively.
	{
		var agentCmd string
		switch {
		case !from.IsZero() && !to.IsZero():
			agentCmd = fmt.Sprintf("journalctl -u weka-agent --no-pager -S '%s' -U '%s'",
				from.Format("2006-01-02 15:04:05"), to.Format("2006-01-02 15:04:05"))
		case !from.IsZero():
			agentCmd = fmt.Sprintf("journalctl -u weka-agent --no-pager -S '%s'",
				from.Format("2006-01-02 15:04:05"))
		default:
			agentCmd = "journalctl -u weka-agent --no-pager -n 50000"
		}
		agentSpec := CommandSpec{Name: "journalctl_weka_agent", Cmd: agentCmd}
		agentResult, agentOut := runCommand(agentSpec, 2*cmdTimeout)
		manifest.Commands = append(manifest.Commands, agentResult)
		if agentResult.Error != "" {
			warnf("[%s] journalctl weka-agent failed: %s", hostname, agentResult.Error)
		}
		_ = addBytesToArchive(tw, filepath.Join(hostRoot, "system", "journalctl_weka_agent.txt"), commandFileContent(agentSpec, agentOut, agentResult.Error))
	}

	// ── phase: log files ──────────────────────────────────────────────────
	// seenSrcPaths prevents the same source file being added twice when
	// multiple glob specs overlap (e.g. specific spec + catch-all).
	seenSrcPaths := map[string]bool{}

	phase(fmt.Sprintf("[%s] Log files", hostname))
	for _, spec := range logFileSpecs {
		if spec.Profile != "" && !profileEnabled(profile, spec.Profile) {
			vlogf("[%s] skipping log spec %s (profile %s not active)", hostname, spec.SrcGlob, spec.Profile)
			continue
		}
		matches, err := filepath.Glob(spec.SrcGlob)
		if err != nil {
			warnf("[%s] glob %s failed: %v", hostname, spec.SrcGlob, err)
			continue
		}
		if len(matches) == 0 {
			vlogf("[%s] no files match %s", hostname, spec.SrcGlob)
			continue
		}
		var skipped int
		matches, skipped = filterByTimeWindow(matches, from, to)
		if len(matches) == 0 {
			vlogf("[%s] no files in time window for %s (%d skipped)", hostname, spec.SrcGlob, skipped)
			continue
		}
		if skipped > 0 {
			vlogf("[%s] %s: %d file(s) skipped (outside time window)", hostname, spec.SrcGlob, skipped)
		}
		for _, srcPath := range matches {
			if seenSrcPaths[srcPath] {
				vlogf("[%s] skip duplicate %s", hostname, srcPath)
				continue
			}
			// For /opt/weka/logs/<container>/... paths, restrict collection to
			// containers that are either explicitly requested (--container-name) or
			// currently registered with the weka local agent (weka local ps).
			// This prevents collecting stale log dirs from removed containers.
			// Top-level files like /opt/weka/logs/quota.json are not filtered.
			if strings.HasPrefix(srcPath, "/opt/weka/logs/") {
				rest := srcPath[len("/opt/weka/logs/"):]
				parts := strings.SplitN(rest, "/", 2)
				if len(parts) == 2 { // has a container directory component
					containerDir := parts[0]
					if len(containerNames) > 0 {
						// --container-name flag takes precedence over discovery
						allowed := false
						for _, name := range containerNames {
							if containerDir == name {
								allowed = true
								break
							}
						}
						if !allowed {
							vlogf("[%s] skipping container log (not in scope): %s", hostname, srcPath)
							continue
						}
					} else if len(activeContainerDirs) > 0 && !activeContainerDirs[containerDir] {
						// Filter by active containers from weka local ps
						vlogf("[%s] skipping stale container log dir %q: %s", hostname, containerDir, srcPath)
						continue
					}
				}
			}
			seenSrcPaths[srcPath] = true
			vlogf("  [%s] collecting: %s", hostname, srcPath)
			// Preserve directory structure relative to the glob base so that
			// e.g. /opt/weka/logs/compute0/syslog.log ends up at
			// hosts/<host>/weka/containers/compute0/syslog.log, not
			// hosts/<host>/weka/containers/syslog.log (which would overwrite
			// the same filename from drives0, frontend0, etc.)
			base := globBase(spec.SrcGlob)
			relPath := strings.TrimPrefix(srcPath, base)
			destPath := filepath.Join(archiveRoot, "hosts", pathHostname, spec.DestDir, relPath)
			fr := collectLogFile(tw, srcPath, destPath)
			manifest.Files = append(manifest.Files, fr)
			switch {
			case fr.Error != "":
				warnf("[%s] file %s: %s", hostname, srcPath, fr.Error)
			case fr.SkipNote != "":
				warnf("[%s] file %s not collected: %s", hostname, srcPath, fr.SkipNote)
			case fr.Note != "":
				warnf("[%s] file %s: %s", hostname, srcPath, fr.Note)
			}
		}
	}

	// ── phase: extra commands (orchestrator only, never on remote nodes) ──
	if !nodeOnly && len(extraCmds) > 0 {
		hostRoot := filepath.Join(archiveRoot, "hosts", pathHostname)
		phase(fmt.Sprintf("[%s] Extra commands (%d)", hostname, len(extraCmds)))
		extraOutputs := runCommandsParallel(extraCmds, cmdTimeout, cmdWorkers)
		for i, spec := range extraCmds {
			co := extraOutputs[i]
			manifest.Commands = append(manifest.Commands, co.result)
			if co.result.Error != "" {
				warnf("[%s] extra command %q failed (exit %d): %s", hostname, spec.Cmd, co.result.ExitCode, co.result.Error)
			}
			dest := filepath.Join(hostRoot, "extra", spec.Name+".txt")
			if err := addBytesToArchive(tw, dest, commandFileContent(spec, co.out, co.result.Error)); err != nil {
				warnf("[%s] could not add %s to archive: %v", hostname, spec.Name, err)
			}
		}
	}

	// ── tally results ─────────────────────────────────────────────────────
	manifest.TotalCommands = len(manifest.Commands)
	for _, r := range manifest.Commands {
		if r.Error != "" && !r.Optional {
			manifest.FailedCommands++
		}
	}
	manifest.TotalFiles = len(manifest.Files)
	for _, r := range manifest.Files {
		if r.Error != "" {
			manifest.FailedFiles++
		} else if !r.Skipped {
			manifest.CollectedFiles++
		}
	}
	return manifest
}

// buildProfileCommands returns the additional commands for a given profile.
func buildProfileCommands(profile string, from, to time.Time) []CommandSpec {
	var cmds []CommandSpec
	addIfProfile := func(list []CommandSpec, p string) {
		if profileEnabled(profile, p) {
			cmds = append(cmds, list...)
		}
	}
	if profileEnabled(profile, ProfilePerf) {
		cmds = append(cmds, buildPerfCommands(from, to)...)
	}
	addIfProfile(nfsCommands, ProfileNFS)
	addIfProfile(s3Commands, ProfileS3)
	addIfProfile(smbwCommands, ProfileSMBW)
	return cmds
}

// buildClusterWideCmds returns all commands (default + profile) that produce
// identical output on every node and should be run exactly once by the orchestrator.
// These are commands with NodeLocal==false.
func buildClusterWideCmds(profile string, from, to time.Time) []CommandSpec {
	all := append(append(append([]CommandSpec{}, defaultCommands...), buildWindowedDefaultCmds(from, to)...), buildProfileCommands(profile, from, to)...)
	var cmds []CommandSpec
	for _, spec := range all {
		if !spec.NodeLocal {
			cmds = append(cmds, spec)
		}
	}
	return cmds
}

// ── multi-host SSH collection ─────────────────────────────────────────────────

// HostResult is the outcome of collecting from a single remote host.
type HostResult struct {
	Host     string
	Manifest *HostManifest
	TempFile string // path to temp .tar.gz on disk; caller must os.Remove when done
	Err      error
	Stderr   string // remote stderr when the run failed (written to COLLECTION_FAILED.txt)
	keep     func() // TempFile stays when the run ends early (see removeOnInterrupt)
}

// runOnNode runs command, a node's collection with the time limit limit, over
// ssh. It returns the node's stderr and why the run failed. ssh itself gets 3
// minutes more, for a node that does not even react to its limit. With stdout
// set, the node's bundle goes there, and the node notices when we are gone
// (see watchStdin). Unless ssh itself failed, the host is no longer active.
func runOnNode(host, command string, limit time.Duration, stdout *os.File) (stderr string, err error) {
	ctx, cancel := context.WithTimeout(runCtx, limit+3*time.Minute)
	defer cancel()
	cmd := groupCommand(ctx, "ssh", append(sshArgs(), sshTarget(host), command)...)
	var buf bytes.Buffer
	cmd.Stderr = &buf
	if stdout != nil {
		cmd.Stdout = stdout
		_, _ = cmd.StdinPipe() // open until ssh ends
	}
	start := time.Now()
	step(func() { err = cmd.Run() })
	if cmd.ProcessState != nil {
		switch code := cmd.ProcessState.ExitCode(); {
		case code == 137: // the collector was killed, its extractor can still run
			cleanRemoteHost(host)
		case code >= 0 && code != 255:
			activeRemoteHosts.Delete(host)
		}
	}
	stderr = redactText(strings.TrimSpace(buf.String()))
	if err = commandError(err); err != nil {
		err = remoteRunError(err, stderr, time.Since(start), limit)
	}
	return stderr, err
}

// remoteRunError says why a node's run failed that took this long. timeout(1)
// exits 124 at the limit, or 137 if it had to kill the collector after that.
func remoteRunError(runErr error, stderr string, took, limit time.Duration) error {
	exitErr, ok := runErr.(*exec.ExitError)
	if !ok {
		return fmt.Errorf("SSH error: %v", runErr)
	}
	code := exitErr.ExitCode() // -1: ssh was killed on this host
	switch {
	case code == 124, (code == 137 || code == -1) && took >= limit:
		return fmt.Errorf("timed out after %s, try --start-time to reduce the collection size", limit)
	case code == 137:
		left := ""
		if collectTraces {
			left = " (it may have left a folder /tmp/wlc-traces-* there)"
		}
		return fmt.Errorf("process killed on the remote host, probably out of memory%s, try --start-time to reduce the collection size: %s", left, remoteErrorSummary(stderr))
	case code == -1:
		return fmt.Errorf("SSH error: %v", runErr)
	}
	return remoteFailure(code, stderr)
}

// remoteFailure turns a failed remote run into a short error: ssh's own
// failures (exit 255) as such, otherwise the node's last [ERROR] line (or
// last line), not its whole collection log.
func remoteFailure(exitCode int, stderr string) error {
	stderr = strings.TrimSpace(stderr)
	if exitCode == 255 {
		// ssh prints no reason when it loses a session (LogLevel=ERROR).
		if stderr == "" {
			return errors.New("ssh connection lost")
		}
		if strings.Contains(stderr, "weka-log-collector "+version) {
			return fmt.Errorf("ssh connection lost, last output: %s", lastNonEmptyLine(stderr))
		}
		return fmt.Errorf("SSH failed (exit 255): %s", lastNonEmptyLine(stderr))
	}
	return fmt.Errorf("remote run failed (exit %d): %s", exitCode, remoteErrorSummary(stderr))
}

// remoteErrorSummary picks the line that names the cause in a node's stderr:
// the first [ERROR] line that is not a "Tip:" or an indented continuation,
// else a Go panic line, else the last line.
func remoteErrorSummary(stderr string) string {
	var firstErr string
	for _, raw := range strings.Split(stderr, "\n") {
		if !strings.HasPrefix(raw, "[ERROR]") {
			continue
		}
		rest := strings.TrimPrefix(raw, "[ERROR]")
		msg := strings.TrimSpace(rest)
		if firstErr == "" {
			firstErr = msg
		}
		// errorf writes "[ERROR] msg"; continuation lines are indented further.
		if msg != "" && !strings.HasPrefix(msg, "Tip:") && !strings.HasPrefix(rest, "  ") {
			return msg
		}
	}
	if firstErr != "" {
		return firstErr
	}
	for _, raw := range strings.Split(stderr, "\n") {
		if l := strings.TrimSpace(raw); strings.HasPrefix(l, "panic:") {
			return l
		}
	}
	return lastNonEmptyLine(stderr)
}

// activeRemoteHosts holds the hosts that have our binaries or a running
// collector, from the deploy to the end of the host's run.
// Key: host IP (string), Value: remote binary path (string).
// cleanRemoteHosts works through it.
var activeRemoteHosts sync.Map

// sshUserOverride is set by the --ssh-user flag. Empty means "use the default".
var sshUserOverride string

// trace collection state — set once in main() and read by writeArchive,
// deployToHost, collectFromHost, and uploadFromHost.
var (
	collectTraces              bool
	traceFilters               []string // values from --trace-filter; empty → pass --all to trace_extractor
	resolvedTraceExtractorPath string   // validated binary path, set after findTraceExtractor succeeds
	traceTimeout               = defaultTraceTimeout
	// traceExtractorSource is the extractor that was found; it differs from
	// resolvedTraceExtractorPath when a non-executable file is run from a copy.
	traceExtractorSource string
	// traceSkipReason explains why --collect-traces was requested but will not
	// run on this node; recorded in the host manifest so the skip is visible.
	traceSkipReason string
	// traceDeployFailed records hosts (key: host) where copying trace_extractor
	// failed (value: error text). Those hosts collect logs without traces.
	traceDeployFailed sync.Map
)

// traceUploadAllowance is extra remote time in --upload mode when traces are
// collected. It matches what the node's own uploadBundle waits for a ~1 GB
// archive (4 s per MB, about 68 minutes, plus 2), so the outer timeout does
// not cut off an upload the node would still have waited for.
const traceUploadAllowance = 75 * time.Minute

// minTraceStreamAllowance is the least extra remote time in merged cluster
// mode for what follows the trace step: --trace-timeout bounds only the
// extractor run, and its archives (several GB on a busy backend) are then
// added to the host stream and the bundle is finished.
const minTraceStreamAllowance = 10 * time.Minute

// maxTraceTimeout caps --trace-timeout, which is doubled in remoteRunTimeout.
const maxTraceTimeout = 24 * time.Hour

// remoteRunTimeout is the timeout(1) limit for a node's remote run: base for
// the logs, plus, when the node collects traces, room for the trace step and
// for what follows it. Merged mode streams the extractor's output back, given
// as long again as the extractor had (at least minTraceStreamAllowance);
// --upload uploads the larger bundle (traceUploadAllowance). This is room,
// not a bound: streaming time depends on the archive size and the link, and
// a node still over the limit is killed and its partial bundle discarded.
func remoteRunTimeout(base time.Duration, host string, upload bool) time.Duration {
	if !tracesEnabledForHost(host) {
		return base
	}
	if upload {
		return base + traceTimeout + traceUploadAllowance
	}
	return base + traceTimeout + max(traceTimeout, minTraceStreamAllowance)
}

// remoteRun returns the remote time limit for a node's run and the shell
// command that runs collectionCmd under it (see remoteRunTimeout).
func remoteRun(host, remoteBin, collectionCmd string, base time.Duration, upload bool) (time.Duration, string) {
	limit := remoteRunTimeout(base, host, upload)
	return limit, remoteShellCommand(host, remoteBin, collectionCmd, limit)
}

// collectRemoteCommand builds a merged-mode node run: the remote time limit
// and the shell command. --node-only skips cluster-wide commands (run once
// by the orchestrator); the bundle is streamed back on stdout. Traces run
// after log collection under their own --trace-timeout, so the limit leaves
// room for them and for streaming them back.
func collectRemoteCommand(host, remoteBin, profile string, from, to time.Time, containerNames []string, cmdTimeout time.Duration) (time.Duration, string) {
	collectionCmd := shellJoin(append([]string{
		remoteBin,
		"--local",
		"--node-only",
		"--profile", profile,
		"--output", "-",
		"--stop-on-stdin-eof",
		"--cmd-timeout", cmdTimeout.String(),
	}, remoteNodeArgs(host, from, to, containerNames)...))
	return remoteRun(host, remoteBin, collectionCmd, 5*cmdTimeout+2*wekaStatusTimeout, false)
}

// uploadRemoteCommand builds a node run with --upload: the node collects
// and uploads its own bundle. The limit leaves room for the trace step and
// for uploading its archive, which can be much larger than the logs.
func uploadRemoteCommand(host, remoteBin, profile string, from, to time.Time, containerNames []string, sessionID int64, compression string, cmdTimeout time.Duration) (time.Duration, string) {
	args := []string{remoteBin, "--local", "--node-only", "--upload", "--profile", profile,
		"--upload-session-id", strconv.FormatInt(sessionID, 10), "--cmd-timeout", cmdTimeout.String()}
	if compression != "" && compression != "gzip" {
		args = append(args, "--compression", compression)
	}
	args = append(args, remoteNodeArgs(host, from, to, containerNames)...)
	return remoteRun(host, remoteBin, shellJoin(args), 10*cmdTimeout+2*wekaStatusTimeout, true)
}

// validateTraceTimeout checks --trace-timeout: positive and at most
// maxTraceTimeout, so the remote limit cannot overflow.
func validateTraceTimeout(d time.Duration) error {
	if d <= 0 || d > maxTraceTimeout {
		return fmt.Errorf("--trace-timeout must be positive and at most %s", maxTraceTimeout)
	}
	return nil
}

// traceWindowTolerance is the slack allowed on top of traceMaxWindow.
const traceWindowTolerance = time.Minute

// exitCleanups holds local cleanups (temp files) that must also run when the
// process ends through os.Exit, which skips deferred calls: exitProcess runs
// them.
var (
	exitCleanupsMu sync.Mutex
	exitCleanups   []func()
)

// addExitCleanup registers f to run in exitProcess.
func addExitCleanup(f func()) {
	exitCleanupsMu.Lock()
	exitCleanups = append(exitCleanups, f)
	exitCleanupsMu.Unlock()
}

// runExitCleanups runs the registered cleanups, the last one first, like defer
// (on a snapshot, so a cleanup registered concurrently cannot race it).
func runExitCleanups() {
	exitCleanupsMu.Lock()
	fs := append([]func(){}, exitCleanups...)
	exitCleanupsMu.Unlock()
	for i := len(fs) - 1; i >= 0; i-- {
		fs[i]()
	}
}

// runCtx ends when the run is being stopped. The commands and ssh sessions of
// a run belong to it.
var runCtx, cancelRun = context.WithCancel(context.Background())

// activeSteps counts the calls of step that are at work.
var activeSteps atomic.Int32

// step runs f: a command, or the creation of a file together with the
// registration of its cleanup. Stopping the run waits for the steps that have
// begun. From then on step does not return, so that nothing more is started,
// reported or written.
func step(f func()) {
	activeSteps.Add(1)
	if runCtx.Err() == nil {
		f()
	}
	activeSteps.Add(-1)
	stopIfInterrupted()
}

// stopIfInterrupted parks the caller for good when the run is being stopped.
func stopIfInterrupted() {
	if runCtx.Err() != nil {
		select {}
	}
}

// groupCommand returns a command that is killed when ctx ends, together with
// everything it has started. A Ctrl-C in the terminal does not reach it,
// because it has its own process group: exitProcess stops it.
func groupCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if err == syscall.ESRCH {
			return os.ErrProcessDone // it has just ended by itself
		}
		return err
	}
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

// commandError is the error of a groupCommand. That something the command has
// started in the background still held the output open is none: the command
// itself has ended with 0.
func commandError(err error) error {
	if errors.Is(err, exec.ErrWaitDelay) {
		return nil
	}
	return err
}

// exiting is taken once, by whoever ends the process, and never given back.
var exiting sync.Mutex

// exitProcess ends the run: it stops the steps that are at work, runs the exit
// cleanups and exits. Only the first caller gets through, so the main flow and
// the signal handler cannot cut each other short. Used instead of os.Exit once
// a cleanup can be registered. Bare os.Exit calls elsewhere in this file are
// only on paths before that: early flag parsing, subcommand dispatch and
// argument validation.
func exitProcess(code int) {
	exiting.Lock()
	cancelRun()
	// 3 s, because a process that hangs in the kernel cannot be killed.
	for i := 0; i < 60 && activeSteps.Load() > 0; i++ {
		time.Sleep(50 * time.Millisecond)
	}
	runExitCleanups()
	os.Exit(code)
}

// removeOnInterrupt registers an exit cleanup that removes the output file
// at path if the run ends (interrupt, termination, error exit) before the
// archive is finished: an empty or truncated .tar.gz is worse than none.
// Call the returned func once the archive is complete.
func removeOnInterrupt(path string) (done func()) {
	var finished atomic.Bool
	addExitCleanup(func() {
		if finished.Load() {
			return
		}
		// Not a device or pipe given as --output.
		if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() {
			os.Remove(path)
		}
	})
	return func() { finished.Store(true) }
}

// createOutput creates the file of a bundle; see createPrivate and
// removeOnInterrupt.
func createOutput(path string) (f *os.File, done func(), err error) {
	step(func() {
		if f, err = createPrivate(path); err == nil {
			done = removeOnInterrupt(path)
		}
	})
	return f, done, err
}

// terminationSignals are the signals that stop a run: interrupt,
// SIGTERM (the orchestrator's pkill of a node run, timeout(1)) and SIGHUP (a
// closed terminal or dropped ssh session). SIGHUP is left out when the run
// was started with it ignored (nohup), so handling it does not undo nohup.
// SIGPIPE stops a run only if its output is gone, see outputGone.
func terminationSignals() []os.Signal {
	sigs := []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGPIPE}
	if !signal.Ignored(syscall.SIGHUP) {
		sigs = append(sigs, syscall.SIGHUP)
	}
	return sigs
}

// startSignalHandler makes the terminationSignals stop the run through
// exitProcess. It is the only handler, from the start of a run to its end.
func startSignalHandler() {
	ch := make(chan os.Signal, 8)
	signal.Notify(ch, terminationSignals()...)
	go func() {
		for sig := range ch {
			if sig != syscall.SIGPIPE {
				stopRun(sig.String())
				continue
			}
			go func() { // its write can block, and Ctrl-C must still work then
				if outputGone() {
					stopRun("nobody reads its output any more")
				}
			}()
		}
	}()
}

// gzipToStdout is set when this process itself writes the bundle to stdout.
var gzipToStdout atomic.Bool

// outputGone reports, after a SIGPIPE, whether stdout or stderr has lost its
// reader. The only other pipe is the input of xz: when xz dies, the run goes
// on and finishBundle returns the error of xz.
func outputGone() bool {
	if gzipToStdout.Load() {
		return true
	}
	_, err := fmt.Fprintln(os.Stderr, "[WARN]  xz has ended early, the bundle will be incomplete")
	return err != nil
}

// watchStdin stops the run when stdin is closed. The host that collects from
// this node holds it open, so this also works when it gets no chance to clean
// up here, for example when it is killed or its ssh session breaks.
func watchStdin() {
	_, _ = io.Copy(io.Discard, os.Stdin)
	stopRun("the host that collects from this node is gone")
}

// stopRun stops the run before its end and says why.
func stopRun(why string) {
	cancelRun()
	errorf("Stopping the run: %s", why)
	exitProcess(1)
}

// traceWindowEnd is the end of the trace window when no --end-time was given:
// the time at which the 60-minute cap was checked.
var traceWindowEnd time.Time

// defaultTraceTimeout bounds one trace_extractor run (--trace-timeout).
const defaultTraceTimeout = 15 * time.Minute

// sshUser returns the username to use for SSH connections.
// Priority: --ssh-user flag > current OS user > "root" (fallback).
func sshUser() string {
	if sshUserOverride != "" {
		return sshUserOverride
	}
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return "root"
}

// sshTarget returns the host argument for SSH commands.
// IPv6 addresses are passed bare (no brackets) — exec.Command bypasses the
// shell so colons are not interpreted. SSH receives the raw address and
// connects directly without attempting DNS resolution of a bracketed string.
func sshTarget(host string) string {
	return host
}

// scpRemote returns the remote path spec for SCP destination arguments.
// IPv6 addresses are wrapped in brackets so SCP can distinguish the host:path
// colon from the colons in the address. SCP strips the brackets itself before
// invoking SSH, so SSH always receives a bare IPv6 address.
func scpRemote(host, path string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + path
	}
	return host + ":" + path
}

// sshArgs returns the common SSH/SCP option flags used for all SSH/SCP calls.
// User is passed via -o User= so the host argument can be a bare address with
// no user@ prefix — this avoids SSH's failure to resolve bracketed IPv6 in
// the user@[IPv6] compound argument form.
//
// LogLevel=ERROR drops ssh's own notices such as "Warning: Permanently added
// ... to the list of known hosts" (printed on every connection when the
// user's config does not keep known hosts), which otherwise became the first
// line, and so the reported reason, of every failure. Errors ("Permission
// denied", "Connection timed out") and remote output are kept.
func sshArgs() []string {
	return []string{
		"-o", "StrictHostKeyChecking=no",
		"-o", "ConnectTimeout=30",
		"-o", "BatchMode=yes",
		"-o", "LogLevel=ERROR",
		// ssh ends 2 minutes after the host has vanished, instead of waiting
		// for hours.
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=8",
		"-o", "User=" + sshUser(),
	}
}

// probeSSHAccess runs a no-op SSH command on host with a short timeout to
// check whether passwordless access is available before committing to the
// full deploy+collect cycle. Returns nil if access works, otherwise a
// descriptive error (permission denied, wrong user, unreachable, etc.).
func probeSSHAccess(host string) error {
	args := []string{
		"-o", "StrictHostKeyChecking=no",
		"-o", "ConnectTimeout=5",
		"-o", "BatchMode=yes",
		"-o", "LogLevel=ERROR",
		"-o", "User=" + sshUser(),
		sshTarget(host), "true",
	}
	out, err := sshOutput("ssh", args...)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

// sshOutput runs ssh or scp until it ends or the run is stopped.
func sshOutput(name string, args ...string) (out []byte, err error) {
	cmd := groupCommand(runCtx, name, args...)
	step(func() { out, err = cmd.CombinedOutput() })
	return out, commandError(err)
}

// remoteBinPath returns the path used for the self-deployed binary on remote hosts.
// The PID suffix ensures the orchestrator (when also a cluster node) never overwrites
// its own running binary.
func remoteBinPath() string {
	return fmt.Sprintf("%s/weka-log-collector-%d", wlcBaseDir, os.Getpid())
}

// remoteTraceExtractorPath is where this run deploys trace_extractor on each
// host. Like remoteBinPath it carries the orchestrator's PID, so deploying to
// the orchestrator itself can never overwrite or delete the source copy (for
// example when wlc lives in wlcBaseDir), and concurrent runs do not collide.
func remoteTraceExtractorPath() string {
	return fmt.Sprintf("%s/%s-%d", wlcBaseDir, traceExtractorBin, os.Getpid())
}

// pkillSelfSafePattern wraps the first letter of a path's base name in [ ]
// (weka-log-collector-1 -> [w]eka-log-collector-1). As a pkill -f regex it
// still matches the process, and as a shell glob it still names the file,
// but the text itself does not match the pattern — so a cleanup command that
// spells every name this way can never pkill its own sh -c / sudo process.
func pkillSelfSafePattern(p string) string {
	dir, base := filepath.Split(p)
	if base == "" {
		return p
	}
	return dir + "[" + base[:1] + "]" + base[1:]
}

// remoteNeedsSudo reports whether remote SSH commands need sudo.
// When the SSH user is not root, weka commands and writes to /opt/weka/
// require privilege escalation. Assumes passwordless sudo (standard on
// Weka cloud nodes: OCI ubuntu, EC2 ubuntu/ec2-user, etc.).
func remoteNeedsSudo() bool {
	return sshUser() != "root"
}

// maybeRemoteSudo prefixes cmd with "sudo " when the SSH user is not root.
func maybeRemoteSudo(cmd string) string {
	if remoteNeedsSudo() {
		return "sudo " + cmd
	}
	return cmd
}

// maybeRemoteSudoShell is maybeRemoteSudo for a cmd with globs in wlcBaseDir:
// a root shell expands them, because the SSH user may not be able to read it.
// cmd must not contain double quotes.
func maybeRemoteSudoShell(cmd string) string {
	if remoteNeedsSudo() {
		return `sudo sh -c "` + cmd + `"`
	}
	return cmd
}

// bundledTraceExtractorNames returns the trace_extractor file names to look for
// next to the wlc binary, most specific first. The repo ships
// trace_extractor-amd64 and trace_extractor-arm64 (Linux). The plain
// trace_extractor is the older build, left untouched so that "git pull" keeps
// working on nodes where an earlier wlc chmod'ed it in place; it is only a
// fallback (or a user-placed copy). A non-Linux wlc (macOS) only orchestrates
// remote hosts, which are x86_64 in the common case, so it uses the amd64 build.
func bundledTraceExtractorNames(goos, goarch string) []string {
	if goos == "linux" && goarch == "arm64" {
		return []string{traceExtractorBin + "-arm64", traceExtractorBin}
	}
	return []string{traceExtractorBin + "-amd64", traceExtractorBin}
}

// executableTraceExtractor returns path if it is executable, otherwise a 0755
// copy in the temp dir (and a cleanup func). wlc never chmods the file in
// place: inside a git checkout that would make the next "git pull" refuse.
func executableTraceExtractor(path string) (string, func(), error) {
	noop := func() {}
	fi, err := os.Stat(path)
	if err != nil {
		return "", noop, err
	}
	if fi.Mode()&0111 != 0 {
		return path, noop, nil
	}
	// Prefer wlcBaseDir (outside any git checkout, on /opt, which is not
	// mounted noexec the way a hardened /tmp can be), then the temp dir, so
	// a full /opt still works.
	var dirs []string
	if fi, err := os.Stat(wlcBaseDir); err == nil && fi.IsDir() {
		dirs = append(dirs, wlcBaseDir)
	}
	dirs = append(dirs, "")
	var lastErr error
	for _, dir := range dirs {
		p, err := copyExecutable(path, dir)
		if err == nil {
			return p, func() { os.Remove(p) }, nil
		}
		lastErr = err
	}
	return "", noop, lastErr
}

// copyExecutable copies src into a new 0755 file in dir ("" = temp dir) and
// returns its path; on any error nothing is left behind.
func copyExecutable(src, dir string) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	dst, err := os.CreateTemp(dir, "wlc-trace_extractor-*")
	if err != nil {
		return "", err
	}
	name := dst.Name()
	_, err = io.Copy(dst, in)
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(name, 0755)
	}
	if err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

// findTraceExtractor locates the trace_extractor binary. Discovery order:
//  1. override (--trace-extractor-path flag)
//  2. Same directory as the running wlc binary (the copy bundled in the git
//     repo, whose version is known), arch-specific name first
//  3. PATH (which trace_extractor)
//  4. wlcBaseDir/trace_extractor (where older versions deployed it)
func findTraceExtractor(override string) (string, error) {
	if override != "" {
		if _, err := os.Stat(override); err != nil {
			return "", fmt.Errorf("%s: %w", override, err)
		}
		return override, nil
	}
	if self, err := os.Executable(); err == nil {
		for _, name := range bundledTraceExtractorNames(runtime.GOOS, runtime.GOARCH) {
			p := filepath.Join(filepath.Dir(self), name)
			if _, err := os.Stat(p); err == nil {
				return p, nil
			}
		}
	}
	if p, err := exec.LookPath(traceExtractorBin); err == nil {
		return p, nil
	}
	if _, err := os.Stat(legacyTraceExtractorPath); err == nil {
		return legacyTraceExtractorPath, nil
	}
	return "", fmt.Errorf("trace_extractor binary not found; place %s alongside the wlc binary or use --trace-extractor-path",
		strings.Join(bundledTraceExtractorNames(runtime.GOOS, runtime.GOARCH), " or "))
}

// addRawFileToArchive streams a file into the tar without loading it into memory.
// The archive path is run through the anonymizer (path only); file content is not
// processed, making it safe for binary blobs like trace archives.
func addRawFileToArchive(tw *tar.Writer, destPath, srcPath string) error {
	if globalAnonymizer.enabled {
		destPath = string(globalAnonymizer.Apply([]byte(destPath)))
	}
	f, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	hdr := &tar.Header{
		Name:    destPath,
		Mode:    0644,
		Size:    fi.Size(),
		ModTime: fi.ModTime(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	return copyEntry(tw, f, fi.Size())
}

// copyEntry copies the size bytes of an entry from r to tw. If r ends early,
// the rest is filled with zeros, because otherwise every later entry of the
// bundle would be lost too, and the error of r is returned.
func copyEntry(tw *tar.Writer, r io.Reader, size int64) error {
	n, err := io.CopyN(tw, r, size)
	if err == nil {
		return nil
	}
	if _, fillErr := io.CopyN(tw, zeroReader{}, size-n); fillErr != nil {
		return fillErr
	}
	return fmt.Errorf("only %d of %d bytes could be read, the rest is filled with zeros: %w", n, size, err)
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

var (
	reExtractorShards     = regexp.MustCompile(`(?m)^\s+(\d+) shards\s*$`)
	reExtractorHistograms = regexp.MustCompile(`(?m)^\s+(\d+) histogram files\s*$`)
	reExtractorUnparsed   = regexp.MustCompile(`(?m): (\d+) skipped \(parse\)`)
	reExtractorDirWarning = regexp.MustCompile(`(?m)^warning: cannot read trace directory .*$`)
	reExtractorShardGlob  = regexp.MustCompile(`(?m): (\d+) files match glob \*\.shard\s*$`)
	reExtractorWindow     = regexp.MustCompile(`(?m)^verbose: (.*): time range .*: (\d+) in-range \+ (\d+) prev-per-group = `)
	reExtractorParseSkip  = regexp.MustCompile(`(?m)^verbose: (.*): (\d+) skipped \(parse\)`)
)

// parseExtractorOutput fills the shard, histogram and unparsed-file counts from
// trace_extractor's stderr (its "Collecting:" summary and --verbose lines).
// It returns how many *.shard files the extractor saw in the trace directory
// (-1 if its output does not say) and how many of those it could not parse.
func parseExtractorOutput(out string, r *TraceResult) (shardsSeen, shardsUnparsed int) {
	shardsSeen = -1
	if m := reExtractorShardGlob.FindStringSubmatch(out); m != nil {
		shardsSeen, _ = strconv.Atoi(m[1])
	}
	for _, m := range reExtractorParseSkip.FindAllStringSubmatch(out, -1) {
		if !strings.HasSuffix(m[1], "/histograms") {
			n, _ := strconv.Atoi(m[2])
			shardsUnparsed += n
		}
	}
	if m := reExtractorShards.FindStringSubmatch(out); m != nil {
		r.Shards, _ = strconv.Atoi(m[1])
	}
	if m := reExtractorHistograms.FindStringSubmatch(out); m != nil {
		r.Histograms, _ = strconv.Atoi(m[1])
	}
	for _, m := range reExtractorUnparsed.FindAllStringSubmatch(out, -1) {
		n, _ := strconv.Atoi(m[1])
		r.UnparsedFiles += n
	}
	if m := reExtractorDirWarning.FindString(out); m != "" && r.Reason == "" {
		r.Reason = m
	}
	return shardsSeen, shardsUnparsed
}

// traceShardLength is how long WEKA writes to one shard.
const traceShardLength = 15 * time.Minute

// checkTraceWindow sets the status to partial if the collected shards show that
// data for the window is missing. The extractor always adds the last shard of
// each group from before the window, because it may reach into it.
func checkTraceWindow(out string, from time.Time, tmpDir string, r *TraceResult) {
	for _, m := range reExtractorWindow.FindAllStringSubmatch(out, -1) {
		if strings.HasSuffix(m[1], "/histograms") {
			continue
		}
		in, _ := strconv.Atoi(m[2])
		r.InWindow = &in
		if in > 0 {
			if m[3] == "0" {
				r.Status = "partial"
				r.Reason = "no trace data from before the window, its beginning may be missing"
			}
			return
		}
		if last := newestShard(tmpDir, r.Archives); !last.IsZero() && last.Add(traceShardLength).Before(from) {
			r.Status = "partial"
			r.Reason = "no trace data for the window, the newest shard is from " + last.UTC().Format(time.RFC3339)
		}
		return
	}
}

// newestShard returns the time of the newest shard in trace_extractor's
// archives, or the zero time if that cannot be read. It is the time of the last
// write, or of the first one if the trace dumper was stopped while it wrote.
func newestShard(dir string, archives []string) (newest time.Time) {
	for _, name := range archives {
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			return time.Time{}
		}
		defer f.Close()
		gr, err := gzip.NewReader(f)
		if err != nil {
			return time.Time{}
		}
		tr := tar.NewReader(gr)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return time.Time{}
			}
			if strings.Contains(hdr.Name, "/shards/") && hdr.ModTime.After(newest) {
				newest = hdr.ModTime
			}
		}
	}
	return newest
}

// traceResultLine renders a TraceResult as one summary line.
func traceResultLine(r *TraceResult) string {
	line := fmt.Sprintf("%s, %d shards", r.Status, r.Shards)
	if r.UnparsedFiles > 0 {
		line += fmt.Sprintf(", %d unparsed files skipped", r.UnparsedFiles)
	}
	if r.Reason != "" && r.Status != "ok" {
		line += ": " + r.Reason
	}
	return line
}

// fileSHA256 returns the hex SHA-256 of a file, or "" if it cannot be read.
// Recorded in extractor.log so a bundle shows exactly which build ran.
func fileSHA256(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// lastNonEmptyLine returns the last non-blank line of s, for short error text.
func lastNonEmptyLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			return l
		}
	}
	return ""
}

// runTraceExtractor invokes trace_extractor for the local node and adds its
// output archive(s) into the bundle under hosts/<hostname>/traces/, together
// with extractor.log (command, timing, exit status and the extractor's
// --verbose output). It returns the outcome for the host manifest.
// Uses the package-level resolvedTraceExtractorPath, traceFilters and
// traceTimeout globals.
func runTraceExtractor(tw *tar.Writer, archiveRoot, pathHostname string, from, to time.Time) *TraceResult {
	res := &TraceResult{}
	args := []string{"--verbose"}
	if len(traceFilters) == 0 {
		args = append(args, "--all")
	} else {
		for _, f := range traceFilters {
			args = append(args, "--filter", f)
		}
	}
	// RFC3339 with seconds and zone: trace_extractor honours the zone, and
	// minute precision would cut up to 59 s off the end of the window.
	if !from.IsZero() {
		args = append(args, "--from", from.Format(time.RFC3339))
	}
	end := to
	if end.IsZero() {
		end = traceWindowEnd
	}
	if !end.IsZero() {
		args = append(args, "--to", end.Format(time.RFC3339))
	}
	// The window the extractor was given; with --local and no --end-time the
	// manifest's own "to" stays empty ("now"), so record it here.
	if !from.IsZero() {
		res.From = from.UTC().Format(time.RFC3339)
	}
	if !end.IsZero() {
		res.To = end.UTC().Format(time.RFC3339)
	}

	if low := lowTempSpace(); low != "" {
		warnf("[traces] not collected: %s", low)
		res.Status = "failed"
		res.Reason = low
		return res
	}
	// Several hundred MB per node, so an interrupted run must remove it.
	var tmpDir string
	var err error
	step(func() {
		if tmpDir, err = os.MkdirTemp("", "wlc-traces-*"); err == nil {
			addExitCleanup(func() { os.RemoveAll(tmpDir) })
		}
	})
	if err != nil {
		warnf("[traces] could not create temp dir: %v", err)
		res.Status = "failed"
		res.Reason = fmt.Sprintf("could not create temp dir: %v", err)
		return res
	}
	defer os.RemoveAll(tmpDir)

	logf("[traces] running trace_extractor %s", displayArgs(args))
	ctx, cancel := context.WithTimeout(runCtx, traceTimeout)
	defer cancel()
	cmd := groupCommand(ctx, resolvedTraceExtractorPath, args...)
	cmd.Dir = tmpDir
	var outBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &outBuf, &outBuf
	start := time.Now()
	var runErr error
	step(func() { runErr = cmd.Run() })
	out := outBuf.Bytes()
	res.Duration = time.Since(start).Round(time.Second).String()
	shardFilesSeen, shardFilesUnparsed := parseExtractorOutput(string(out), res)

	exitDesc := "0"
	switch {
	case runErr != nil && ctx.Err() == context.DeadlineExceeded:
		res.Status = "timeout"
		res.ExitCode = -1
		res.Reason = fmt.Sprintf("trace_extractor did not finish within %s (--trace-timeout)", traceTimeout)
		exitDesc = "killed after timeout"
	case runErr != nil:
		res.Status = "failed"
		res.ExitCode = -1
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			res.ExitCode = exitErr.ExitCode()
		}
		res.Reason = runErr.Error()
		if l := lastNonEmptyLine(string(out)); l != "" {
			res.Reason += ": " + redactText(l)
		}
		exitDesc = runErr.Error()
	}
	if res.Status != "" {
		if low := lowTempSpace(); low != "" {
			res.Reason += " (" + low + ")"
		}
		// Nothing was added to the bundle: report no shards, and say how
		// many the extractor had selected (explains most timeouts).
		if res.Shards > 0 {
			res.Reason += fmt.Sprintf(" (%d shards had been selected)", res.Shards)
		}
		res.Shards, res.Histograms = 0, 0
	}

	logHeader := fmt.Sprintf("command: %s %s\n", resolvedTraceExtractorPath, displayArgs(args))
	if traceExtractorSource != "" && traceExtractorSource != resolvedTraceExtractorPath {
		logHeader += fmt.Sprintf("source: %s (run from a copy: not executable)\n", traceExtractorSource)
	}
	if sum := fileSHA256(resolvedTraceExtractorPath); sum != "" {
		logHeader += "sha256: " + sum + "\n"
	}
	logHeader += fmt.Sprintf("started: %s\nduration: %s\nexit: %s\n\n",
		start.UTC().Format(time.RFC3339), res.Duration, exitDesc)
	logDest := filepath.Join(archiveRoot, "hosts", pathHostname, "traces", "extractor.log")
	if err := addBytesToArchive(tw, logDest, append([]byte(logHeader), out...)); err != nil {
		warnf("[traces] could not add extractor.log to archive: %v", err)
	}

	if res.Status != "" {
		warnf("[traces] %s: %s (details in traces/extractor.log)", res.Status, res.Reason)
		return res
	}

	entries, readErr := os.ReadDir(tmpDir)
	if readErr != nil {
		warnf("[traces] could not list output dir: %v", readErr)
		res.Status = "failed"
		res.Reason = fmt.Sprintf("could not list output dir: %v", readErr)
		res.Shards, res.Histograms = 0, 0
		return res
	}

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tar.gz") {
			continue
		}
		srcPath := filepath.Join(tmpDir, e.Name())
		destPath := filepath.Join(archiveRoot, "hosts", pathHostname, "traces", e.Name())
		if err := addRawFileToArchive(tw, destPath, srcPath); err != nil {
			warnf("[traces] could not add %s to archive: %v", e.Name(), err)
		} else {
			logf("[traces] added %s", e.Name())
			res.Archives = append(res.Archives, e.Name())
		}
	}

	switch {
	case len(res.Archives) == 0:
		res.Status = "failed"
		res.Reason = "trace_extractor ran but no archive was added"
		if res.Shards > 0 {
			res.Reason += fmt.Sprintf(" (%d shards had been selected)", res.Shards)
		}
		res.Shards, res.Histograms = 0, 0
		warnf("[traces] trace_extractor ran but produced no output files")
	case res.Shards == 0:
		res.Status = "no_shards"
		switch {
		case res.Reason != "": // e.g. trace directory not readable
		case shardFilesSeen == 0:
			res.Reason = "no shard files in the trace directory"
		case shardFilesSeen > 0 && shardFilesUnparsed >= shardFilesSeen:
			res.Reason = fmt.Sprintf("none of the %d shard files had a name trace_extractor could parse", shardFilesSeen)
		default:
			res.Reason = "no shard files matched the time window and filter"
		}
		warnf("[traces] 0 shards collected: %s", res.Reason)
	default:
		res.Status = "ok"
		logf("[traces] %d shards, %d histogram files in %s", res.Shards, res.Histograms, res.Duration)
		checkTraceWindow(string(out), from, tmpDir, res)
		if res.Status != "ok" {
			warnf("[traces] %s: %s", res.Status, res.Reason)
		}
	}
	if res.UnparsedFiles > 0 {
		warnf("[traces] %d trace file(s) had names trace_extractor could not parse and were skipped (see traces/extractor.log)", res.UnparsedFiles)
	}
	return res
}

// scpFileToRemote copies localPath to sshTarget:remotePath using the standard
// sudo/non-sudo logic. Non-root SSH users stage via /tmp then sudo-move; root
// users SCP directly. The suffix is appended to the /tmp staging name to keep
// concurrent deploys of different files from colliding.
func scpFileToRemote(target, localPath, remotePath string) error {
	dest := remotePath
	if remoteNeedsSudo() {
		dest = fmt.Sprintf("%s-%s", remoteDeployPrefix(), filepath.Base(remotePath))
	}
	if out, err := sshOutput("scp", append(sshArgs(), localPath, scpRemote(target, dest))...); err != nil {
		_, _ = sshOutput("ssh", append(sshArgs(), target, "rm -f "+dest)...)
		return fmt.Errorf("scp: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if dest == remotePath {
		return nil
	}
	installCmd := fmt.Sprintf("sudo mv %s %s && sudo chmod +x %s", dest, remotePath, remotePath)
	if out, err := sshOutput("ssh", append(sshArgs(), target, installCmd)...); err != nil {
		_, _ = sshOutput("ssh", append(sshArgs(), target, "rm -f "+dest)...)
		return fmt.Errorf("install %s: %v: %s", remotePath, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// remoteDeployPrefix is the start of the names under which a non-root ssh user
// copies files to a node.
func remoteDeployPrefix() string {
	return fmt.Sprintf("/tmp/wlc-deploy-%d", os.Getpid())
}

// deployToHost copies the running binary to a remote host via SCP.
// When the SSH user is non-root, it copies to /tmp first then sudo-moves
// into place, since /opt/weka/weka-log-collector/ is root-owned.
// When --collect-traces is active, trace_extractor is also deployed.
func deployToHost(host, selfPath string) error {
	target := sshTarget(host)
	remoteBin := remoteBinPath()

	mkdirArgs := append(sshArgs(), target, maybeRemoteSudo("mkdir -p "+wlcBaseDir))
	if out, err := sshOutput("ssh", mkdirArgs...); err != nil {
		return fmt.Errorf("mkdir %s: %v: %s", wlcBaseDir, err, strings.TrimSpace(string(out)))
	}

	activeRemoteHosts.Store(host, remoteBin)
	if err := scpFileToRemote(target, selfPath, remoteBin); err != nil {
		activeRemoteHosts.Delete(host)
		return err
	}

	if collectTraces && resolvedTraceExtractorPath != "" {
		if err := scpFileToRemote(target, resolvedTraceExtractorPath, remoteTraceExtractorPath()); err != nil {
			traceDeployFailed.Store(host, err.Error())
			warnf("[%s] trace_extractor deploy failed; collecting logs without traces on this node: %v", host, err)
		}
	}
	return nil
}

// deployWorkers is the number of concurrent SCP operations during the deploy phase.
// Higher than collection workers because SCP is lightweight — just file transfer.
const deployWorkers = 20

// deployAll copies the running binary to all hosts in parallel.
// Returns the subset of hosts that were successfully deployed to.
// Errors are collected and printed as a grouped summary after all attempts
// complete, deduplicating identical messages to avoid repeating the same
// error N times when all hosts share the same root cause.
//
// If all hosts reject the current SSH user with a "Please login as user X"
// message (common on OCI/EC2 where root SSH is blocked), deployAll
// automatically retries once with the suggested user.
//
// It returns the hosts that were deployed and, for every other host, the
// deploy error text.
func deployAll(hosts []string, displayNames map[string]string, selfPath string) ([]string, map[string]string) {
	return deployAllInner(hosts, displayNames, selfPath, false)
}

func deployAllInner(hosts []string, displayNames map[string]string, selfPath string, isRetry bool) ([]string, map[string]string) {
	type deployErr struct {
		host    string
		display string
		msg     string
	}
	sem := make(chan struct{}, deployWorkers)
	var mu sync.Mutex
	var succeeded []string
	var failures []deployErr
	var wg sync.WaitGroup

	for _, host := range hosts {
		host := host
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			display := displayNames[host]
			if display == "" {
				display = host
			}
			if err := deployToHost(host, selfPath); err != nil {
				mu.Lock()
				failures = append(failures, deployErr{host, display, err.Error()})
				mu.Unlock()
				return
			}
			mu.Lock()
			succeeded = append(succeeded, host)
			mu.Unlock()
		}()
	}
	wg.Wait()

	failedMsgs := make(map[string]string, len(failures))
	for _, f := range failures {
		failedMsgs[f.host] = f.msg
	}
	if len(failures) == 0 {
		return succeeded, failedMsgs
	}

	// Check whether all failures are SSH user rejections pointing to the same user.
	loginHintRe := regexp.MustCompile(`(?i)please login as the user "([^"]+)"`)
	suggestedUsers := map[string]struct{}{}
	for _, f := range failures {
		if m := loginHintRe.FindStringSubmatch(f.msg); m != nil {
			suggestedUsers[m[1]] = struct{}{}
		}
	}

	// Auto-retry: if every failure is a user-rejection pointing to one user,
	// switch to that user and try again — no manual --ssh-user flag needed.
	if !isRetry && len(suggestedUsers) == 1 && len(succeeded) == 0 {
		var autoUser string
		for u := range suggestedUsers {
			autoUser = u
		}
		warnf("SSH rejected '%s' on all hosts — retrying as '%s' (sudo will be used for privileged ops)", sshUser(), autoUser)
		sshUserOverride = autoUser
		return deployAllInner(hosts, displayNames, selfPath, true)
	}

	// Group failures by error message so N identical errors print as one line.
	byMsg := make(map[string][]string)
	var msgOrder []string
	for _, f := range failures {
		if _, seen := byMsg[f.msg]; !seen {
			msgOrder = append(msgOrder, f.msg)
		}
		byMsg[f.msg] = append(byMsg[f.msg], f.display)
	}
	for _, msg := range msgOrder {
		displays := byMsg[msg]
		errorf("  Deploy failed on %d host(s): %s\n    %s", len(displays), msg, strings.Join(displays, ", "))
	}
	if len(suggestedUsers) > 0 {
		users := make([]string, 0, len(suggestedUsers))
		for u := range suggestedUsers {
			users = append(users, u)
		}
		sort.Strings(users)
		warnf("SSH user rejected — re-run with: --ssh-user %s", strings.Join(users, " or "))
	}
	return succeeded, failedMsgs
}

// deployFailureResults turns deploy failures into HostResults so that hosts
// which never ran a collection still appear in the bundle (COLLECTION_FAILED.txt),
// in the host counts and in the failed-host list.
func deployFailureResults(hosts []string, failed map[string]string) []HostResult {
	var out []HostResult
	for _, h := range hosts {
		if msg, ok := failed[h]; ok {
			out = append(out, HostResult{Host: h, Err: fmt.Errorf("deploy failed: %s", msg)})
		}
	}
	return out
}

// remoteKillCommand builds the cleanup that is run on each active host: stop
// the deployed wlc (and trace_extractor), wait until they are gone and remove
// what the deploy has copied. It fails if one is still running after 20 s, or if
// the host has no pkill.
// Every name is written in pkillSelfSafePattern form (the rm paths as shell
// globs), so the pkill cannot match the cleanup shell's own command line.
func remoteKillCommand(remoteBin string) string {
	// "( |$)" anchors the end of the name so ...-123 does not match ...-1234.
	procs := pkillSelfSafePattern(filepath.Base(remoteBin)) + "( |$)"
	// The copies in /tmp first: an unfinished install can still move one.
	files := remoteDeployPrefix() + "-* " + pkillSelfSafePattern(remoteBin)
	if collectTraces && resolvedTraceExtractorPath != "" {
		te := pkillSelfSafePattern(remoteTraceExtractorPath())
		procs += "|" + te + "( |$)"
		files += " " + te
	}
	args := []string{"sh", "-c", fmt.Sprintf(`p='%[1]s'; command -v pkill >/dev/null || { rm -f %[2]s; echo "no pkill on this host"; exit 1; }; `+
		`pkill -f "$p"; n=40; `+
		`while [ $n -gt 0 ] && pgrep -f "$p" >/dev/null; do sleep 0.5; n=$((n-1)); done; `+
		`rm -f %[2]s; if pgrep -f "$p" >/dev/null; then echo "still running"; exit 1; fi`, procs, files)}
	if remoteNeedsSudo() {
		args = append([]string{"sudo"}, args...)
	}
	return shellJoin(args)
}

// remoteCleanupLimit bounds the cleanup of one host.
const remoteCleanupLimit = time.Minute

// cleanRemoteHosts runs cleanRemoteHost for every active host.
func cleanRemoteHosts() {
	var hosts []string
	activeRemoteHosts.Range(func(k, _ interface{}) bool {
		hosts = append(hosts, k.(string))
		return true
	})
	if len(hosts) > 0 && runCtx.Err() != nil {
		logf("Cleaning up %d host(s), this can take up to %s", len(hosts), remoteCleanupLimit)
	}
	var wg sync.WaitGroup
	for _, host := range hosts {
		host := host
		wg.Add(1)
		go func() {
			defer wg.Done()
			cleanRemoteHost(host)
		}()
	}
	wg.Wait()
}

// cleanRemoteHost runs remoteKillCommand on host and says so if it failed. It
// does not depend on runCtx.
func cleanRemoteHost(host string) {
	ctx, cancel := context.WithTimeout(context.Background(), remoteCleanupLimit)
	defer cancel()
	var out []byte
	var err error
	// Twice, because a second Ctrl-C can hit an ssh that is just being started
	// and does not have its own process group yet.
	for try := 0; try < 2; try++ {
		cmd := groupCommand(ctx, "ssh", append(sshArgs(), sshTarget(host), remoteKillCommand(remoteBinPath()))...)
		out, err = cmd.CombinedOutput()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != -1 || ctx.Err() != nil { // nil: ssh did not start; -1: killed by a signal
			break
		}
	}
	activeRemoteHosts.Delete(host)
	err = commandError(err)
	if ctx.Err() != nil {
		err = fmt.Errorf("no answer within %s", remoteCleanupLimit)
	}
	if err != nil {
		errorf("[%s] could not be cleaned up, a collector may still run there: %v: %s", host, err, lastNonEmptyLine(string(out)))
	}
}

// tracesEnabledForHost reports whether the remote run on host should collect
// traces: --collect-traces is on and trace_extractor was copied successfully.
func tracesEnabledForHost(host string) bool {
	if !collectTraces || resolvedTraceExtractorPath == "" {
		return false
	}
	_, failed := traceDeployFailed.Load(host)
	return !failed
}

// remoteNodeArgs returns the flags shared by every remote --local --node-only
// invocation (collection and upload): time window, verbosity, privacy,
// container scoping and trace collection.
func remoteNodeArgs(host string, from, to time.Time, containerNames []string) []string {
	var extra []string
	if !from.IsZero() {
		extra = append(extra, "--start-time", remoteTimeArg(from))
	}
	if !to.IsZero() {
		extra = append(extra, "--end-time", remoteTimeArg(to))
	}
	if verbose {
		extra = append(extra, "--verbose")
	}
	if noShellHistory {
		extra = append(extra, "--no-shell-history")
	}
	for _, name := range containerNames {
		extra = append(extra, "--container-name", name)
	}
	if !collectTraces && traceSkipReason != "" {
		// The whole run skipped traces (no --start-time, window too long):
		// record it in every node's manifest, also in --upload mode.
		extra = append(extra, "--trace-skip-reason", oneLine(traceSkipReason, 300))
	}
	if v, failed := traceDeployFailed.Load(host); failed && collectTraces && resolvedTraceExtractorPath != "" {
		// Let the node record why its bundle has no traces (also in --upload
		// mode, where the orchestrator never sees the node's manifest).
		extra = append(extra, "--trace-skip-reason", oneLine("trace_extractor deploy failed: "+v.(string), 300))
	}
	if tracesEnabledForHost(host) {
		extra = append(extra, "--collect-traces")
		extra = append(extra, "--trace-extractor-path", remoteTraceExtractorPath())
		extra = append(extra, "--trace-timeout", traceTimeout.String())
		for _, f := range traceFilters {
			extra = append(extra, "--trace-filter", f)
		}
	}
	return extra
}

// remoteShellCommand wraps a remote collection command: chmod the deployed
// binaries, remove them on exit (also on failure or a dropped connection) and
// bound the run with timeout(1) so no orphan is left behind.
func remoteShellCommand(host, remoteBin, collectionCmd string, timeout time.Duration) string {
	chmodSetup := maybeRemoteSudo("chmod +x " + remoteBin)
	cleanup := "rm -f " + remoteBin
	if collectTraces && resolvedTraceExtractorPath != "" {
		cleanup += " " + remoteTraceExtractorPath()
		if tracesEnabledForHost(host) {
			chmodSetup += "; " + maybeRemoteSudo("chmod +x "+remoteTraceExtractorPath())
		}
	}
	return fmt.Sprintf(
		"%s; trap '%s' EXIT; %s",
		chmodSetup,
		maybeRemoteSudo(cleanup),
		// sudo in front: timeout(1) of a normal user cannot stop a root process.
		maybeRemoteSudo(fmt.Sprintf("timeout -k 60 %d %s", int(timeout.Seconds()), collectionCmd)),
	)
}

// collectFromHost SSHs into a host, runs weka-log-collector --local (binary already
// deployed by deployAll), streams the tar.gz back, then removes the deployed binary on exit.
// The caller prints start/completion lines with progress counters; this function is silent.
func collectFromHost(host, displayName, selfPath, profile string, from, to time.Time, cmdTimeout time.Duration, containerNames []string) HostResult {
	result := HostResult{Host: host}
	if displayName == "" {
		displayName = host
	}

	remoteBin := remoteBinPath()

	// ── build the remote command ───────────────────────────────────────────
	// trap cleans up the binary even if collection fails or connection drops.
	// timeout kills the process if it exceeds the SSH timeout, preventing orphans
	// when the orchestrator can no longer wait (e.g. after SSH connection drops).
	// --node-only skips cluster-wide commands (run once by the orchestrator locally).
	sshTimeout, remoteShellCmd := collectRemoteCommand(host, remoteBin, profile, from, to, containerNames, cmdTimeout)

	// ── run collection via SSH, streaming output to a temp file ──────────
	// Streaming to disk (not RAM) prevents accumulating 200-400 MB per host
	// in memory simultaneously when collecting a large cluster in parallel.
	var tmpFile *os.File
	var err error
	step(func() {
		if tmpFile, err = os.CreateTemp("", "wlc-host-*.tar.gz"); err == nil {
			result.keep = removeOnInterrupt(tmpFile.Name())
		}
	})
	if err != nil {
		result.Err = fmt.Errorf("create temp file: %w", err)
		return result
	}
	tmpPath := tmpFile.Name()

	stderr, runErr := runOnNode(host, remoteShellCmd, sshTimeout, tmpFile)
	tmpFile.Close()

	if runErr != nil {
		low := lowTempSpace() // before the partial archive is gone
		os.Remove(tmpPath)
		result.Err, result.Stderr = runErr, stderr
		if low != "" {
			result.Err = fmt.Errorf("%s on this host: %w", low, result.Err)
		}
		return result
	}

	result.TempFile = tmpPath
	return result
}

// clusterNode represents a physical host in the Weka cluster.
// IDs holds all container IDs running on this host; ID is the representative (lowest) one.
type clusterNode struct {
	ID       int
	IDs      []int
	IP       string
	Mode     string // "backend", "client"
	Hostname string
}

// nodeDisplay returns "hostname (ip)" when a hostname is known, otherwise just the IP.
func nodeDisplay(n clusterNode) string {
	if n.Hostname != "" {
		return fmt.Sprintf("%s (%s)", n.Hostname, n.IP)
	}
	return n.IP
}

// wekaQueryTimeout bounds the weka commands whose output only steers the run.
const wekaQueryTimeout = 2 * time.Minute

// discoverClusterNodes discovers Weka cluster hosts by issuing four separate
// clean 2-field queries (id,ips  id,hostname  id,status  id,mode), joining
// the results by container ID, aggregating containers per hostname, and
// filtering to hosts that have at least one UP container.
//
// Using separate queries avoids the parsing ambiguity in --output id,ips,mode
// where Weka formats multi-IP HA addresses as "172.x.x.x, 172.x.x.x" (space
// after comma), causing fields to be misaligned.  It also avoids silently
// dropping standard container modes (drives, compute, frontend) that the old
// code did not recognise.
//
// If includeClients is true, client-mode hosts are included alongside backends.
// Hosts without an UP container are returned in down, under the same condition.
func discoverClusterNodes(includeClients bool) (nodes, down []clusterNode, err error) {
	if wekaLoginMissing() {
		return nil, nil, errors.New(skipNoLogin)
	}
	// Helper: run a 2-field query and return map[containerID]value.
	query2 := func(col string) (map[int]string, error) {
		res, out := runCommand(CommandSpec{Name: "container " + col, Cmd: "weka cluster container --no-header --output id," + col}, wekaQueryTimeout)
		if res.Error != "" {
			return nil, errors.New(truncateCmdError(res.Error))
		}
		m := map[int]string{}
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) < 2 {
				continue
			}
			id, err := strconv.Atoi(fields[0])
			if err != nil {
				continue
			}
			m[id] = fields[1]
		}
		return m, nil
	}

	// id,ips: first IP for each container (take everything up to first comma).
	ipsOut, err := query2("ips")
	if err != nil {
		return nil, nil, fmt.Errorf("weka cluster container failed: %v", err)
	}
	hostOut, _ := query2("hostname") // best-effort
	statusOut, _ := query2("status") // best-effort; missing → treated as UP
	modeOut, _ := query2("mode")     // best-effort; missing → treated as backend

	// Normalise IPs: strip trailing comma/space artifacts from multi-IP columns.
	for id, v := range ipsOut {
		ipsOut[id] = strings.SplitN(strings.TrimRight(v, ", "), ",", 2)[0]
	}

	// Collect all container IDs so we can iterate deterministically.
	var allIDs []int
	for id := range ipsOut {
		allIDs = append(allIDs, id)
	}
	sort.Ints(allIDs)
	if len(allIDs) == 0 {
		return nil, nil, errors.New("weka cluster container listed no containers")
	}

	// Aggregate containers per hostname (fall back to IP when hostname unknown).
	type hostEntry struct {
		ip         string
		hostname   string
		ids        []int
		hasUp      bool
		hasBackend bool // any non-client container present
		isClient   bool // at least one client container present
	}
	byHost := map[string]*hostEntry{} // keyed by hostname (or IP)
	for _, id := range allIDs {
		ip := ipsOut[id]
		if ip == "" {
			continue
		}
		hostname := hostOut[id] // may be ""
		key := hostname
		if key == "" {
			key = ip
		}
		e, ok := byHost[key]
		if !ok {
			e = &hostEntry{ip: ip, hostname: hostname}
			byHost[key] = e
		}
		e.ids = append(e.ids, id)
		// Treat unknown status as UP: if the status query failed or the column
		// is absent (e.g. older weka versions), include the node rather than
		// silently dropping it.
		if st := strings.ToUpper(statusOut[id]); st == "UP" || st == "" {
			e.hasUp = true
		}
		m := strings.ToLower(modeOut[id])
		if m == "client" {
			e.isClient = true
		} else {
			// "backend", or any unrecognised mode (including empty when the query
			// failed) counts as non-client workload. Weka v4.x backend nodes run
			// both "backend" and "client" containers on the same host; hasBackend
			// prevents them from being misclassified as client-only nodes.
			e.hasBackend = true
		}
	}

	// Build the clusterNode lists, filtered by mode.
	for _, e := range byHost {
		// A host is client-only when it has no backend/compute/drives/frontend
		// containers. Weka v4.x backend nodes run a "client" container alongside
		// their backend containers, so the presence of any non-client container
		// is what determines the host's role.
		mode := "backend"
		if e.isClient && !e.hasBackend {
			mode = "client"
		}
		if mode == "client" && !includeClients {
			continue
		}
		sort.Ints(e.ids)
		n := clusterNode{
			ID:       e.ids[0],
			IDs:      e.ids,
			IP:       e.ip,
			Mode:     mode,
			Hostname: e.hostname,
		}
		if e.hasUp {
			nodes = append(nodes, n)
		} else {
			down = append(down, n) // dead or repurposed
		}
	}
	for _, l := range [][]clusterNode{nodes, down} {
		sort.Slice(l, func(i, j int) bool { return l[i].IP < l[j].IP })
	}
	return nodes, down, nil
}

// skippedDownHosts are the hosts that a cluster run leaves out because none of
// their containers is UP. Set once in main, for the end of the run.
var skippedDownHosts []string

// downHostsText says how many skippedDownHosts there are and names the first
// ones, or returns "".
func downHostsText() string {
	names, more := skippedDownHosts, ""
	if len(names) == 0 {
		return ""
	}
	if len(names) > 10 {
		names, more = names[:10], fmt.Sprintf(" and %d more", len(names)-10)
	}
	return fmt.Sprintf("%d host(s) without a container that is UP: %s%s", len(skippedDownHosts), strings.Join(names, ", "), more)
}

// clusterFallbackReason says why a cluster run collects only this host.
var clusterFallbackReason string

// filterNodesByContainerID returns only nodes that have at least one container
// ID in the given set. A node may host multiple containers (drives0, compute0,
// frontend0 …); any matching ID is sufficient to select the host.
// If ids is empty, all nodes are returned unchanged.
func filterNodesByContainerID(nodes []clusterNode, ids []int) []clusterNode {
	if len(ids) == 0 {
		return nodes
	}
	idSet := make(map[int]bool, len(ids))
	for _, id := range ids {
		idSet[id] = true
	}
	var out []clusterNode
	for _, n := range nodes {
		for _, id := range n.IDs {
			if idSet[id] {
				out = append(out, n)
				break
			}
		}
	}
	return out
}

// resolveContainerNames maps container IDs to their names (e.g. 36 → "drives0").
// Uses a separate --output id,container query — clean 2-field output, no parsing ambiguity.
// Returns an empty map on failure; callers treat missing entries as "collect all".
func resolveContainerNames(ids []int) map[int]string {
	if wekaLoginMissing() {
		return nil
	}
	res, out := runCommand(CommandSpec{Name: "container names", Cmd: "weka cluster container --no-header --output id,container"}, wekaQueryTimeout)
	if res.Error != "" {
		return nil
	}
	idSet := make(map[int]bool, len(ids))
	for _, id := range ids {
		idSet[id] = true
	}
	result := make(map[int]string)
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		id, err := strconv.Atoi(fields[0])
		if err != nil {
			continue
		}
		if idSet[id] {
			result[id] = fields[1]
		}
	}
	return result
}

// filterClientNodes returns only nodes with mode "client".
func filterClientNodes(nodes []clusterNode) []clusterNode {
	var out []clusterNode
	for _, n := range nodes {
		if n.Mode == "client" {
			out = append(out, n)
		}
	}
	return out
}

// nodeIPs extracts the IP from each clusterNode, preserving order.
func nodeIPs(nodes []clusterNode) []string {
	ips := make([]string, len(nodes))
	for i, n := range nodes {
		ips[i] = n.IP
	}
	return ips
}

// isLocalIP returns true if ip matches any local network interface address.
// Used to identify the orchestrator node in the cluster host list so we can
// run full local collection (with cluster-wide commands) instead of SSH.
func isLocalIP(ip string) bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var a net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				a = v.IP
			case *net.IPAddr:
				a = v.IP
			}
			if a != nil && a.String() == ip {
				return true
			}
		}
	}
	return false
}

// getClusterName returns the Weka cluster name by parsing `weka status`.
// Falls back to the local hostname if weka is unavailable or the output
// cannot be parsed.
// ── concurrency lock ─────────────────────────────────────────────────────────
//
// A PID-file lock at wlcRunLock prevents two concurrent collection runs on the
// same node from colliding on remote SSH state, disk space pre-checks, and
// signal-handler cleanups (where one run's Ctrl+C would pkill the other run's
// remote weka-log-collector processes). The lock contains the running PID and
// start timestamp so the failure message is actionable.

// isPIDAlive returns true if a process with the given PID exists.
// On POSIX systems, signal 0 probes for existence without delivering anything.
func isPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return proc.Signal(syscall.Signal(0)) == nil
}

// acquireRunLock attempts to acquire the run lock by writing the current PID
// and start time to wlcRunLock. Returns an error describing the existing run
// when a live lock is present and force is false. A stale lock (PID not alive)
// is silently overwritten.
func acquireRunLock(force bool) error {
	if data, err := os.ReadFile(wlcRunLock); err == nil {
		lines := strings.SplitN(strings.TrimSpace(string(data)), "\n", 2)
		if len(lines) > 0 {
			if pid, perr := strconv.Atoi(strings.TrimSpace(lines[0])); perr == nil && isPIDAlive(pid) {
				if !force {
					startedAt := "(unknown start time)"
					if len(lines) > 1 && lines[1] != "" {
						startedAt = "started " + lines[1]
					}
					return fmt.Errorf("another weka-log-collector run is in progress (PID %d, %s) — pass --force to override if you're certain the other run is hung", pid, startedAt)
				}
				warnf("Overriding live run lock (PID %d) — --force was passed", pid)
			}
		}
	}
	_ = os.MkdirAll(wlcBaseDir, 0755)
	content := fmt.Sprintf("%d\n%s\n", os.Getpid(), time.Now().Format(time.RFC3339))
	if err := os.WriteFile(wlcRunLock, []byte(content), 0666); err != nil {
		// Lock is a safety net, not a hard requirement. If we can't write it
		// (e.g. stale file owned by another user, restricted /tmp), warn and
		// continue — the collection still works, just without concurrency protection.
		warnf("Cannot write run lock %s: %v — skipping lock (concurrent runs not protected)", wlcRunLock, err)
	}
	return nil
}

// releaseRunLock removes the lock file. Safe to call when no lock was acquired
// (idempotent — best-effort cleanup; missing or already-removed file is fine).
func releaseRunLock() {
	_ = os.Remove(wlcRunLock)
}

func getClusterName() string {
	if res, out := wekaStatus(); res.Error == "" {
		// Look for a line like:  "       cluster: CST-LTS (uuid)"
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "cluster:") {
				// "cluster: CST-LTS (8cfb113b-...)"
				rest := strings.TrimPrefix(line, "cluster:")
				rest = strings.TrimSpace(rest)
				// Take everything before the first '(' (the UUID part).
				// idx==0 means the cluster has no human name (bare UUID like "(18c13bfb-...)"),
				// in which case rest[:0]="" and we fall through to the hostname fallback.
				if idx := strings.IndexByte(rest, '('); idx >= 0 {
					rest = strings.TrimSpace(rest[:idx])
				}
				if rest != "" {
					return sanitizeHostname(rest)
				}
			}
		}
	}
	// Fallback: use local hostname
	h, _ := os.Hostname()
	return sanitizeHostname(h)
}

// ── upload to Weka Home ───────────────────────────────────────────────────────

// checkCloudEnabled verifies that weka cloud is registered and the uploader
// daemon is active on at least one host.
// checkCloudEnabled verifies that weka cloud is registered and the uploader
// daemon is active on at least one host. Returns the configured cloud URL so
// the caller can distinguish Local Weka Home from Cloud Weka Home.
func checkCloudEnabled() (cloudURL string, err error) {
	if wekaLoginMissing() {
		return "", fmt.Errorf("could not check cloud status: %s", skipNoLogin)
	}
	res, out := runCommand(CommandSpec{Name: "cloud status", Cmd: "weka cloud status"}, wekaQueryTimeout)
	if res.Error != "" {
		return "", fmt.Errorf("could not check cloud status: %s", truncateCmdError(res.Error))
	}
	var hasURL, isRegistered bool
	totalHosts, disabledHosts := 0, 0
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "url:") {
			u := strings.TrimSpace(strings.TrimPrefix(trimmed, strings.SplitN(trimmed, ":", 2)[0]+":"))
			if u != "" {
				hasURL = true
				cloudURL = u
			}
		}
		if strings.HasPrefix(lower, "registration:") && strings.Contains(lower, "registered") {
			isRegistered = true
		}
		// Count per-host uploader status lines (e.g. "HostId<0>   DISABLED")
		if strings.Contains(trimmed, "HostId<") {
			totalHosts++
			if strings.HasSuffix(strings.ToUpper(trimmed), "DISABLED") {
				disabledHosts++
			}
		}
	}
	if !hasURL || !isRegistered {
		return "", fmt.Errorf("weka cloud is not registered — run 'weka cloud enable' first")
	}
	if totalHosts > 0 && totalHosts == disabledHosts {
		return "", fmt.Errorf("weka uploader daemon is DISABLED on all hosts — check 'weka cloud status' and ensure the uploader is active before using --upload")
	}
	return cloudURL, nil
}

// findSupportDirs returns all writable /opt/weka/*/support directories.
// Prefers known backend container names (drives0, compute0, frontend0).
func findSupportDirs() ([]string, error) {
	preferred := []string{"drives0", "compute0", "frontend0"}
	candidates := []string{}
	for _, name := range preferred {
		candidates = append(candidates, fmt.Sprintf("/opt/weka/%s/support", name))
	}
	if matches, _ := filepath.Glob("/opt/weka/*/support"); len(matches) > 0 {
		known := map[string]bool{}
		for _, c := range candidates {
			known[c] = true
		}
		for _, m := range matches {
			if !known[m] {
				candidates = append(candidates, m)
			}
		}
	}
	var result []string
	for _, dir := range candidates {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		probe := filepath.Join(dir, ".wlc_probe")
		f, err := os.Create(probe)
		if err != nil {
			continue
		}
		f.Close()
		os.Remove(probe)
		result = append(result, dir)
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("no writable weka support directory found under /opt/weka/*/support — is this a backend node with weka running?")
	}
	return result, nil
}

// cleanStaleSymlinks removes leftover wlc-* / wlc:* symlinks from supportDir.
// Removes any symlink whose target is missing (broken), and any wlc- (dash)
// format symlinks regardless — the uploader requires wlc:<id>:<host>:<file>
// format and silently ignores the old dash format.
func cleanStaleSymlinks(supportDir string) {
	entries, err := os.ReadDir(supportDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "wlc-") && !strings.HasPrefix(name, "wlc:") {
			continue
		}
		stalePath := filepath.Join(supportDir, name)
		target, err := os.Readlink(stalePath)
		if err != nil {
			continue
		}
		// Always remove old wlc- (dash) format: uploader won't process them.
		// Also remove any symlink whose target no longer exists.
		broken := func() bool { _, err := os.Stat(target); return err != nil }()
		if strings.HasPrefix(name, "wlc-") || broken {
			if removeErr := os.Remove(stalePath); removeErr == nil {
				logf("Removed leftover upload symlink: %s", name)
			}
		}
	}
}

// uploadBundle symlinks the archive into a weka support directory and waits
// for the weka background uploader daemon to process it.
//
// sessionID is the shared nanosecond timestamp used in the wlc:<id>:… symlink
// name. When all nodes in a distributed upload share the same sessionID, Weka
// Home groups their archives under a single session entry. Pass 0 to generate
// a fresh ID (standalone / single-node uploads).
//
// The weka uploader (inside wekanode) watches support/ via inotify and uploads
// each file to Weka Home. If a container's uploader is in FAILURE state (as
// shown by 'weka cloud status') it will not respond; we try each available
// container in sequence, moving on after a per-dir timeout.
// validateUploadFile checks that path is safe to upload:
//   - resolves to an absolute path under wlcBaseDir
//   - is a regular file (not a symlink or directory)
//   - does not exceed uploadFileMaxSize (50 MB)
//   - has an allowed extension (.tar.gz, .log, .txt, .json)
func validateUploadFile(path string) (string, error) {
	// Accept bare filename — resolve relative to wlcBaseDir.
	if !filepath.IsAbs(path) {
		path = filepath.Join(wlcBaseDir, path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("cannot resolve path: %w", err)
	}
	// Hard path restriction: must be inside wlcBaseDir.
	allowed := filepath.Clean(wlcBaseDir) + "/"
	if !strings.HasPrefix(filepath.Clean(abs)+"/", allowed) {
		return "", fmt.Errorf("file must be under %s (got %s)", wlcBaseDir, abs)
	}
	// Must be a regular file.
	fi, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("file not found: %s", abs)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", abs)
	}
	// Size check.
	if fi.Size() > uploadFileMaxSize {
		return "", fmt.Errorf("file is %d MB, exceeds the %d MB limit", fi.Size()/(1024*1024), uploadFileMaxSize/(1024*1024))
	}
	// Extension allowlist.
	name := fi.Name()
	allowed_exts := []string{".tar.gz", ".tar.xz", ".log", ".txt", ".json", ".out"}
	ok := false
	for _, ext := range allowed_exts {
		if strings.HasSuffix(name, ext) {
			ok = true
			break
		}
	}
	if !ok {
		return "", fmt.Errorf("file extension not allowed (must be one of: %s)", strings.Join(allowed_exts, ", "))
	}
	return abs, nil
}

// stageArchive makes the archive reachable for all container uploaders: they
// have /opt/weka/ bind-mounted, but not /tmp/. It puts a hard link into dir, or
// a copy if dir is on another filesystem, and returns its path and a function
// that removes it. An archive that is in dir already is used as it is.
func stageArchive(archive, dir string, sessionID int64) (path string, unstage func()) {
	name := filepath.Base(archive)
	staged := filepath.Join(dir, name)
	src, err := os.Stat(archive)
	if there, statErr := os.Lstat(staged); statErr == nil {
		if err == nil && os.SameFile(src, there) {
			return staged, func() {}
		}
		// Another file of that name is not ours to replace.
		staged = filepath.Join(dir, fmt.Sprintf("%d-%s", sessionID, name))
	}
	step(func() {
		if err = os.Link(archive, staged); err == nil {
			addExitCleanup(func() { os.Remove(staged) })
		}
	})
	if err != nil {
		if src != nil {
			logf("Hard-link not possible (cross-filesystem), copying %d MB to %s...", src.Size()/(1024*1024), dir)
		}
		if err := copyPrivate(archive, staged); err != nil {
			warnf("Could not stage archive under %s (%v); uploader may not be able to access it", dir, err)
			return archive, func() {}
		}
	}
	return staged, func() { os.Remove(staged) }
}

func uploadBundle(archivePath string, sessionID int64) error {
	phase("Uploading to Weka Home")

	cloudURL, err := checkCloudEnabled()
	if err != nil {
		return err
	}

	logf("Target: %s", cloudURL)

	supportDirs, err := findSupportDirs()
	if err != nil {
		return err
	}

	absArchive, err := filepath.Abs(archivePath)
	if err != nil {
		return fmt.Errorf("resolve archive path: %w", err)
	}

	filename := filepath.Base(archivePath)
	// The weka uploader daemon requires the structured format wlc:<id>:<host>:<file>
	// to recognize and process the file. A plain prefix like "wlc-" is ignored.
	// Use the caller-supplied sessionID so all nodes in a cluster upload share
	// the same ID and appear as one session in Weka Home.
	if sessionID == 0 {
		sessionID = time.Now().UnixNano()
	}
	hostname, _ := os.Hostname()
	linkName := fmt.Sprintf("wlc:%d:%s:%s", sessionID, hostname, filename)

	absArchive, unstage := stageArchive(absArchive, filepath.Dir(supportDirs[0]), sessionID)
	defer unstage()

	info, _ := os.Stat(absArchive)
	var sizeMB int64
	if info != nil {
		sizeMB = info.Size() / (1024 * 1024)
	}
	estMins := sizeMB / 30

	// A healthy uploader picks up inotify events nearly immediately and moves
	// the symlink to .uploaded/ when done. Allow at least 5 min per container
	// (network to Weka Home can be slow); also scale by file size at ~0.5 MB/s
	// to handle large archives. If nothing happens in that window the uploader
	// for that container is likely broken (e.g. HostId FAILURE in cloud status).
	perDirTimeout := time.Duration(max(600, sizeMB*4)) * time.Second

	for i, supportDir := range supportDirs {
		containerName := filepath.Base(filepath.Dir(supportDir))
		if len(supportDirs) > 1 {
			logf("Trying uploader via container %s (%d/%d)...", containerName, i+1, len(supportDirs))
		}

		cleanStaleSymlinks(supportDir)

		linkPath := filepath.Join(supportDir, linkName)
		uploadedPath := filepath.Join(supportDir, ".uploaded", linkName)

		step(func() {
			if err = os.Symlink(absArchive, linkPath); err == nil {
				addExitCleanup(func() { os.Remove(linkPath); os.Remove(uploadedPath) })
			}
		})
		if err != nil {
			warnf("Could not create symlink in %s: %v", supportDir, err)
			continue
		}

		logf("Queued %s (%d MB) in %s", filename, sizeMB, supportDir)
		if i == 0 {
			logf("Waiting for weka uploader daemon (speed varies; ~%d min at 0.5 MB/s, less if faster)...", estMins)
		}

		start := time.Now()
		lastLog := start
		perDirDeadline := start.Add(perDirTimeout)
		overallDeadline := start.Add(perDirTimeout + 2*time.Minute)
		success := false

		for time.Now().Before(overallDeadline) {
			time.Sleep(3 * time.Second)

			step(func() { // or the symlink could be gone because of an interrupt
				_, movedErr := os.Stat(uploadedPath)
				_, linkErr := os.Lstat(linkPath)
				success = movedErr == nil || os.IsNotExist(linkErr)
			})
			if success {
				logf("Upload complete (%.0fs)", time.Since(start).Seconds())
				break
			}

			// Per-dir timeout: uploader for this container is not responding
			if time.Now().After(perDirDeadline) {
				if i+1 < len(supportDirs) {
					warnf("Uploader via %s did not respond within %v — trying next container...", containerName, perDirTimeout)
				}
				break
			}

			if time.Since(lastLog) >= 60*time.Second {
				logf("Still uploading... elapsed: %s", time.Since(start).Round(time.Second))
				lastLog = time.Now()
			}
		}

		if _, err := os.Lstat(linkPath); err == nil {
			os.Remove(linkPath)
		}
		// Clean up the symlink the uploader moved to .uploaded/ — our staged
		// file gets deleted by the defer below, which would leave it broken.
		os.Remove(uploadedPath)

		if success {
			return nil
		}
	}

	return fmt.Errorf("upload failed — no weka uploader processed the file; check 'weka cloud status'")
}

// k8sUploadPoll is how often the pod is asked if the upload is done, and
// k8sUploadMinWait how long at least before giving up.
var k8sUploadPoll, k8sUploadMinWait = 5 * time.Second, 10 * time.Minute

// uploadK8sBundle uploads the collected archive to Weka Home by exec-ing into a
// compute pod and using the weka uploader daemon that runs inside it.
//
// On a K8s node the weka binary does not exist — all weka commands must be
// run inside pods. This function:
//  1. Finds a live compute/drive/frontend pod in clusterNS.
//  2. Verifies cloud is registered via `weka cloud status` inside the pod.
//  3. Streams the archive into the pod at /tmp/<filename> via stdin.
//  4. Finds the support directory (e.g. /opt/weka/drives0/support) in the pod.
//  5. Creates the wlc:<id>:<host>:<file> symlink the uploader expects.
//  6. Polls until the uploader moves the symlink to .uploaded/ or removes it.
//
// Whatever happens, the archive and the symlink are removed from the pod.
func uploadK8sBundle(kc *kubectlRunner, clusterNS, archivePath string) error {
	phase("Uploading to Weka Home (via K8s pod)")

	// 1. Find a compute/drive/frontend pod.
	podOut, err := kc.run("get", "pods", "-n", clusterNS, "--no-headers")
	if err != nil {
		return fmt.Errorf("list pods in %s: %w", clusterNS, err)
	}
	var computePod string
	for _, name := range parsePodNames(podOut) {
		if isWekaContainerPod(name) {
			computePod = name
			break
		}
	}
	if computePod == "" {
		return fmt.Errorf("no compute/drive/frontend pod found in namespace %s", clusterNS)
	}
	logf("  Using pod: %s/%s", clusterNS, computePod)

	// 2. Verify cloud is registered inside the pod.
	cloudOut, err := kc.execInPod(clusterNS, computePod, "", "weka", "cloud", "status")
	if err != nil {
		return fmt.Errorf("'weka cloud status' in pod %s: %w", computePod, err)
	}
	var hasURL, isRegistered bool
	cloudURL := ""
	totalHosts, disabledHosts := 0, 0
	for _, line := range strings.Split(string(cloudOut), "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "url:") {
			u := strings.TrimSpace(strings.TrimPrefix(trimmed, strings.SplitN(trimmed, ":", 2)[0]+":"))
			if u != "" {
				hasURL = true
				cloudURL = u
			}
		}
		if strings.HasPrefix(lower, "registration:") && strings.Contains(lower, "registered") {
			isRegistered = true
		}
		if strings.Contains(trimmed, "HostId<") {
			totalHosts++
			if strings.HasSuffix(strings.ToUpper(trimmed), "DISABLED") {
				disabledHosts++
			}
		}
	}
	if !hasURL || !isRegistered {
		return fmt.Errorf("weka cloud is not registered — run 'weka cloud enable' inside a compute pod first")
	}
	if totalHosts > 0 && totalHosts == disabledHosts {
		return fmt.Errorf("weka uploader daemon is DISABLED on all hosts — check 'weka cloud status' inside a compute pod")
	}
	if cloudURL != "" {
		logf("  Target: %s", cloudURL)
	}

	// 3. Find the support directory inside the pod.
	findOut, err := kc.execInPod(clusterNS, computePod, "",
		"find", "/opt/weka", "-maxdepth", "4", "-name", "support", "-type", "d")
	if err != nil {
		return fmt.Errorf("find the support directory in pod %s: %w", computePod, err)
	}
	supportDir := ""
	for _, line := range strings.Split(string(findOut), "\n") {
		// Not the line in which kubectl names the container it has chosen.
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "/opt/weka/") {
			supportDir = line
			break
		}
	}
	if supportDir == "" {
		return fmt.Errorf("no support directory found in pod %s under /opt/weka", computePod)
	}
	logf("  Support dir: %s", supportDir)

	// 4. Stream archive into the pod under /opt/weka/ (one level above support/).
	// The weka uploader agent runs with /opt/weka/ bind-mounted; /tmp is not
	// accessible to it, so the symlink target must be inside /opt/weka/.
	// This mirrors the bare-metal uploadBundle() staging approach exactly.
	filename := filepath.Base(archivePath)
	podStagedDir := filepath.Dir(supportDir) // e.g. /opt/weka/compute<uuid>
	podArchivePath := podStagedDir + "/" + filename

	info, _ := os.Stat(archivePath)
	var sizeMB int64
	if info != nil {
		sizeMB = info.Size() / (1024 * 1024)
	}
	sessionID := time.Now().UnixNano()
	hostname, _ := os.Hostname()
	linkName := fmt.Sprintf("wlc:%d:%s:%s", sessionID, hostname, filename)
	linkPath := supportDir + "/" + linkName
	uploadedPath := supportDir + "/.uploaded/" + linkName

	// Registered before the copy, so that an interrupted one is removed too.
	cleanup := sync.OnceFunc(func() {
		if _, err := kc.runIn(context.Background(), time.Minute, nil, "exec", computePod, "-n", clusterNS, "--",
			"rm", "-f", linkPath, uploadedPath, podArchivePath); err != nil {
			errorf("Could not remove %s from pod %s/%s, remove it by hand: %v", podArchivePath, clusterNS, computePod, err)
		}
	})
	addExitCleanup(cleanup)
	defer cleanup()

	logf("  Transferring archive (%d MB) to pod...", sizeMB)
	if err := kc.copyFileToPod(clusterNS, computePod, archivePath, podArchivePath); err != nil {
		return fmt.Errorf("transfer archive to pod: %w", err)
	}

	// 5. Create the wlc symlink in the support directory.
	if _, err := kc.execInPod(clusterNS, computePod, "", "ln", "-s", podArchivePath, linkPath); err != nil {
		return fmt.Errorf("create upload symlink in pod: %w", err)
	}

	estMins := sizeMB / 30
	logf("  Queued %s (%d MB) — waiting for weka uploader (speed varies; ~%d min at 0.5 MB/s)...", filename, sizeMB, estMins)

	// 6. Poll until the uploader daemon signals completion: it moves the link to
	// .uploaded/ or removes it. Only the pod's own answer counts, because kubectl
	// also fails when the API server or the connection does.
	check := fmt.Sprintf("if test -e %s; then echo UPLOADED; elif test -L %s; then echo WAITING; else echo REMOVED; fi",
		shellQuote(uploadedPath), shellQuote(linkPath))
	maxWait := max(k8sUploadMinWait, time.Duration(sizeMB*4)*time.Second)
	start := time.Now()
	lastLog := start
	var lastErr error
	for time.Since(start) < maxWait {
		time.Sleep(k8sUploadPoll)

		var out []byte
		out, lastErr = kc.execInPod(clusterNS, computePod, "", "sh", "-c", check)
		if answer := strings.Fields(string(out)); lastErr == nil &&
			(slices.Contains(answer, "UPLOADED") || slices.Contains(answer, "REMOVED")) {
			logf("  Upload complete (%.0fs)", time.Since(start).Seconds())
			return nil
		}

		if time.Since(lastLog) >= 60*time.Second {
			logf("  Still uploading... elapsed: %s", time.Since(start).Round(time.Second))
			lastLog = time.Now()
		}
	}
	if lastErr != nil {
		return fmt.Errorf("upload not confirmed after %v: %w", maxWait, lastErr)
	}
	return fmt.Errorf("upload timed out after %v — check 'weka cloud status' inside a compute pod", maxWait)
}

// ── bash completion ───────────────────────────────────────────────────────────

const bashCompletionScript = `# bash completion for weka-log-collector
_weka_log_collector() {
    local cur prev word opts profiles subcommands
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    subcommands="k8s"
    profiles="default perf nfs s3 smbw all"

    # Detect if we are completing inside the k8s subcommand
    local in_k8s=0
    for word in "${COMP_WORDS[@]}"; do
        if [[ "$word" == "k8s" ]]; then
            in_k8s=1
            break
        fi
    done

    if [[ $in_k8s -eq 1 ]]; then
        # k8s-specific flags
        local k8s_opts="--k8s-host --kubeconfig --operator-ns --cluster-ns --cluster-name --csi-ns
                        --output --upload --cmd-timeout --verbose --version
                        --compression --anonymize --anonymize-key"
        case "$prev" in
            --output|--kubeconfig|--anonymize-key)
                COMPREPLY=( $(compgen -f -- "$cur") )
                return 0
                ;;
            --cmd-timeout)
                COMPREPLY=( $(compgen -W "30s 60s 120s 180s 300s" -- "$cur") )
                return 0
                ;;
            --compression)
                COMPREPLY=( $(compgen -W "gzip xz" -- "$cur") )
                return 0
                ;;
        esac
        COMPREPLY=( $(compgen -W "$k8s_opts" -- "$cur") )
        return 0
    fi

    opts="--local --upload --upload-file --clients --clients-only --verbose --version
          --start-time --end-time --profile --output --host --container-id
          --extra-commands --cmd-timeout --no-shell-history --compression --anonymize --anonymize-key --force
          --list-bundles --rm-bundle --clean-bundles --ssh-user --cluster-cmd-workers
          --collect-traces --trace-filter --trace-extractor-path --trace-timeout"

    case "$prev" in
        --profile)
            COMPREPLY=( $(compgen -W "$profiles" -- "$cur") )
            return 0
            ;;
        --compression)
            COMPREPLY=( $(compgen -W "gzip xz" -- "$cur") )
            return 0
            ;;
        --output|--anonymize-key|--trace-extractor-path)
            COMPREPLY=( $(compgen -f -- "$cur") )
            return 0
            ;;
        --start-time|--end-time)
            now=$(date +%Y-%m-%dT%H:%M)
            today=$(date +%Y-%m-%d)
            COMPREPLY=( $(compgen -W "-1h -2h -4h -8h -12h -24h -1d -2d ${now} ${today}T00:00 ${today}T06:00 ${today}T12:00 ${today}T18:00" -- "$cur") )
            return 0
            ;;
        --cluster-cmd-workers)
            COMPREPLY=( $(compgen -W "1 2 4 8 16" -- "$cur") )
            return 0
            ;;
    esac

    # Offer subcommands when the user has typed nothing yet or is completing first word
    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "$subcommands $opts" -- "$cur") )
    else
        COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
    fi
    return 0
}
complete -F _weka_log_collector weka-log-collector ./weka-log-collector
`

// ── output files ──────────────────────────────────────────────────────────────

// createPrivate creates a file that holds collected data: mode 0600, and under
// sudo owned by the user who ran sudo, so that they can still copy it. An
// existing regular file is replaced: it can belong to another user, and in
// /tmp the kernel may refuse to open one like that even for root
// (fs.protected_regular). A device or pipe given as --output is left as it is,
// and the target of a symlink keeps its owner.
func createPrivate(path string) (*os.File, error) {
	flags := os.O_RDWR | os.O_CREATE | os.O_TRUNC
	old, err := os.Lstat(path)
	if os.IsNotExist(err) || err == nil && old.Mode().IsRegular() && os.Remove(path) == nil {
		flags |= os.O_EXCL
	}
	f, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return f, nil
	}
	if err := f.Chmod(0600); err != nil {
		warnf("Could not restrict the access to %s: %v", path, err)
	}
	if old != nil && old.Mode()&os.ModeSymlink != 0 {
		return f, nil
	}
	giveToSudoUser(f)
	return f, nil
}

// giveToSudoUser makes the user who ran sudo the owner of f, see sudoOwner.
func giveToSudoUser(f *os.File) {
	if uid, gid, ok := sudoOwner(os.Geteuid(), os.Getenv("SUDO_UID"), os.Getenv("SUDO_GID")); ok {
		if err := f.Chown(uid, gid); err != nil {
			vlogf("Could not change the owner of %s: %v", f.Name(), err)
		}
	}
}

// copyPrivate copies src to the temporary file dst, created by createPrivate.
// dst is removed if the copy fails or the run is stopped.
func copyPrivate(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, _, err := createOutput(dst)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(dst)
	}
	return err
}

// sudoOwner returns the user and group that ran sudo, from the values of
// SUDO_UID and SUDO_GID. ok is false if we are not root or sudo was not used.
func sudoOwner(euid int, sudoUID, sudoGID string) (uid, gid int, ok bool) {
	uid, uidErr := strconv.Atoi(sudoUID)
	gid, gidErr := strconv.Atoi(sudoGID)
	if euid != 0 || uidErr != nil || gidErr != nil || uid <= 0 || gid < 0 {
		return 0, 0, false
	}
	return uid, gid, true
}

// restrictOldFiles sets regular files directly in dirs to mode 0600 if others
// could access them and returns their number.
// Links are not followed and owners not changed.
func restrictOldFiles(dirs ...string) int {
	changed := 0
	for _, dir := range dirs {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			info, err := e.Info()
			if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 == 0 {
				continue
			}
			f, err := os.OpenFile(filepath.Join(dir, e.Name()), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				continue
			}
			if fi, err := f.Stat(); err == nil && fi.Mode().IsRegular() && f.Chmod(0600) == nil {
				changed++
			}
			f.Close()
		}
	}
	return changed
}

// restrictOwnFolders runs restrictOldFiles on the tool's own folders if euid
// is root.
func restrictOwnFolders(euid int, dirs ...string) {
	if euid != 0 {
		return
	}
	if n := restrictOldFiles(dirs...); n > 0 {
		logf("Set %d file(s) from earlier runs in %s to mode 0600", n, strings.Join(dirs, " and "))
	}
}

// logOwnerHint prints ownerHint for a bundle that was written and kept.
func logOwnerHint(path string) {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() || os.Geteuid() != 0 {
		return
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	loginUID, _ := os.ReadFile("/proc/self/loginuid")
	if hint := ownerHint(path, st.Uid, strings.TrimSpace(string(loginUID))); hint != "" {
		logf("%s", hint)
	}
}

// ownerHint returns how to make a root-owned bundle readable for the login
// user, or "" if that is not needed. loginUID is the user who logged in, which
// "sudo su -" does not change; the kernel gives 4294967295 if it is not known.
func ownerHint(path string, owner uint32, loginUID string) string {
	if owner != 0 || loginUID == "0" {
		return ""
	}
	name := "<user>"
	if loginUID != "" && loginUID != "4294967295" {
		name = loginUID
		if u, err := user.LookupId(loginUID); err == nil {
			name = u.Username
		}
	}
	return fmt.Sprintf("The bundle can only be read by root. To copy it as another user, run first: chown %s %s", name, displayArgs([]string{path}))
}

// ── archive merging ───────────────────────────────────────────────────────────

// mergeArchive reads a tar.gz from src and re-writes every entry into
// the destination tar.Writer under a new root prefix. If src is cut off or
// damaged, everything up to there is written, tw can take further entries, and
// the error names the place.
func mergeArchive(tw *tar.Writer, src io.Reader, newRoot string) (*HostManifest, error) {
	var hostManifest *HostManifest
	gr, err := gzip.NewReader(src)
	if err != nil {
		return nil, fmt.Errorf("gzip open: %w", err)
	}
	defer gr.Close()
	gr.Multistream(false) // a remote shell may have printed something after it
	tr := tar.NewReader(gr)
	transform := globalAnonymizer.enabled
	last := "its start"
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return hostManifest, fmt.Errorf("host archive cut off or damaged after %s: %w", last, err)
		}
		// strip old root prefix (first path component) and replace with newRoot
		parts := strings.SplitN(hdr.Name, "/", 2)
		var rest string
		if len(parts) > 1 {
			rest = parts[1]
		}
		last = rest
		hdr.Name = filepath.Join(newRoot, rest)

		// The host's collection_manifest.json: a --node-only archive keeps it
		// at the archive root. Read it to report the host's trace outcome,
		// and file it under hosts/<host>/ — otherwise every host writes the
		// same <root>/collection_manifest.json entry into the merged bundle.
		var data []byte
		buffered := false
		atRoot := rest == "collection_manifest.json"
		if (atRoot || (strings.HasPrefix(rest, "hosts/") && strings.HasSuffix(rest, "/collection_manifest.json"))) &&
			hdr.Size <= maxManifestSize {
			data, err = io.ReadAll(tr)
			if err != nil {
				return hostManifest, fmt.Errorf("host archive cut off or damaged in %s: %w", last, err)
			}
			buffered = true
			if m := parseHostManifest(data); m != nil {
				hostManifest = m
				if atRoot && isSafePathComponent(m.Hostname) {
					hdr.Name = filepath.Join(newRoot, "hosts", m.Hostname, "collection_manifest.json")
				}
			}
		}

		// Anonymize the path itself when --anonymize is on. Remote nodes
		// wrote these paths as hosts/<real-hostname>/... because the
		// anonymizer lives on the orchestrator side; rewriting through the
		// replacer here turns hosts/cst3/... into hosts/host-3/... so the
		// tar directory tree no longer leaks hostnames.
		if transform {
			hdr.Name = string(globalAnonymizer.Apply([]byte(hdr.Name)))
		}

		var readErr error
		if transform {
			// Read entry into memory, apply transforms, rewrite header with
			// the (possibly changed) size.
			if !buffered {
				data, readErr = io.ReadAll(tr)
			}
			data = archiveContent(data)
			buffered = true
		}

		if buffered {
			hdr.Size = int64(len(data))
			if err := tw.WriteHeader(hdr); err != nil {
				return nil, fmt.Errorf("tar write header: %w", err)
			}
			if _, err := tw.Write(data); err != nil {
				return nil, fmt.Errorf("tar write data: %w", err)
			}
			if readErr != nil {
				return hostManifest, fmt.Errorf("host archive cut off or damaged in %s: only %d bytes could be read: %w", last, len(data), readErr)
			}
			continue
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, fmt.Errorf("tar write header: %w", err)
		}
		if err := copyEntry(tw, tr, hdr.Size); err != nil {
			return hostManifest, fmt.Errorf("host archive cut off or damaged in %s: %w", last, err)
		}
	}
	// The checksum of the whole archive comes after the end of the tar.
	if _, err := io.Copy(io.Discard, gr); err != nil {
		return hostManifest, fmt.Errorf("host archive cut off or damaged: %w", err)
	}
	return hostManifest, nil
}

// isSafePathComponent reports whether s can be used as one archive path
// element (no separators, not empty, not . or ..).
func isSafePathComponent(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\\\x00")
}

// maxManifestSize bounds how much of a host's collection_manifest.json the
// merge reads into memory to extract the per-host summary.
const maxManifestSize = 16 << 20

// parseHostManifest decodes a host's collection_manifest.json; nil on error.
func parseHostManifest(data []byte) *HostManifest {
	var m HostManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil
	}
	return &m
}

// archiveExt returns the file extension for the given compression format.
func archiveExt(compression string) string {
	if compression == "xz" {
		return ".tar.xz"
	}
	return ".tar.gz"
}

// newCompressedWriter wraps w with the requested compressor and returns:
//   - an io.WriteCloser for the tar.Writer to write into
//   - a finalize func to call after tw.Close() — flushes/waits for the compressor
//   - the compression actually used ("gzip" or "xz")
//
// For "xz", it execs the system xz binary with -T0 (multi-threaded). If xz is
// not on PATH, it warns and falls back to gzip.
// w is given to xz as it is: xz then writes to the file itself and can say why
// a write failed.
// gzip runs at its default level: level 9 makes logs only a few percent smaller
// and is many times slower on trace archives, which are compressed already.
func newCompressedWriter(w io.Writer, compression string) (io.WriteCloser, func() error, string) {
	if compression == "xz" {
		xzPath, err := exec.LookPath("xz")
		if err != nil {
			warnf("xz binary not found — falling back to gzip (install xz-utils or xz to use --compression xz)")
		} else {
			cmd := groupCommand(runCtx, xzPath, "-z", "-T0", "-")
			cmd.Stdout = w
			var stderrBuf bytes.Buffer
			cmd.Stderr = &stderrBuf
			// A pipe of the OS: when xz dies, the next write fails.
			pw, startErr := cmd.StdinPipe()
			if startErr == nil {
				startErr = cmd.Start()
			}
			if startErr != nil {
				warnf("Failed to start xz: %v — falling back to gzip", startErr)
			} else {
				var stalled atomic.Bool
				watchdog := time.AfterFunc(xzStallLimit, func() {
					stalled.Store(true)
					_ = cmd.Process.Kill()
				})
				watchdog.Stop()
				return xzWriter{pw, watchdog}, func() error {
					watchdog.Reset(xzStallLimit)
					defer watchdog.Stop()
					pw.Close()
					waitErr := cmd.Wait()
					if stalled.Load() {
						return fmt.Errorf("xz made no progress for %s and was stopped", xzStallLimit)
					}
					if waitErr != nil {
						return fmt.Errorf("xz: %v: %s", waitErr, strings.TrimSpace(stderrBuf.String()))
					}
					return nil
				}, "xz"
			}
		}
	}
	gzipToStdout.Store(w == os.Stdout)
	gz := gzip.NewWriter(w)
	return gz, gz.Close, "gzip"
}

// xzStallLimit is how long one write to xz, or its end, may take before xz is
// killed. Long, because the output can go to a slow consumer.
var xzStallLimit = 30 * time.Minute

// xzWriter is the input of xz, with the watchdog running during each write.
type xzWriter struct {
	io.WriteCloser
	watchdog *time.Timer
}

func (x xzWriter) Write(p []byte) (int, error) {
	x.watchdog.Reset(xzStallLimit)
	defer x.watchdog.Stop()
	return x.WriteCloser.Write(p)
}

// finishBundle closes the tar, the compressor and the file (nil for stdout)
// and returns the first write error of the whole bundle: tar and gzip keep the
// error of an earlier write. The error of xz comes before that of tar, which
// only sees the broken pipe. The bundle of a run that is being stopped is not
// finished.
func finishBundle(tw *tar.Writer, finalize func() error, f *os.File) error {
	defer stopIfInterrupted()
	stopIfInterrupted()
	tarErr := tw.Close()
	err := finalize()
	if f != nil {
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
	}
	if err == nil {
		err = tarErr
	}
	return err
}

// reportIncomplete says that the bundle was cut off by a write error.
func reportIncomplete(outDesc string, err error) {
	errorf("Bundle INCOMPLETE: %v", err)
	errorf("  %s ends early. What it holds can still be unpacked.", outDesc)
}

// ── kubernetes collection ─────────────────────────────────────────────────────
//
// The `k8s` subcommand collects diagnostic data from a Weka-on-Kubernetes
// deployment. It uses kubectl to access the cluster, optionally routing through
// an SSH jump host that has kubeconfig configured.
//
// Architecture:
//   - Weka Operator: manages WekaCluster CRDs; typically in weka-operator-system
//   - WekaCluster pods: compute/drive/frontend/management pods running Weka
//     NOTE: in many deployments these share the same namespace as the operator
//   - CSI plugin: controller + node daemonset; typically in weka-csi-plugin ns

// kubectlRunner wraps kubectl invocations. When jumpHost is set, all commands
// are transparently routed through SSH to that host.
type kubectlRunner struct {
	jumpHost   string        // empty ⟹ invoke kubectl locally
	kubeconfig string        // empty ⟹ use default kubeconfig
	timeout    time.Duration // per-command timeout
}

// shellQuote wraps s in single quotes with internal single-quote escaping,
// safe for embedding in a shell command string.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// displayArgs joins args for log output so the line can be pasted into a
// shell: an argument with spaces or shell characters is single-quoted.
func displayArgs(args []string) string {
	parts := make([]string, len(args))
	for i, a := range args {
		if a == "" || strings.IndexFunc(a, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./:=,+@%", r))
		}) >= 0 {
			a = shellQuote(a)
		}
		parts[i] = a
	}
	return strings.Join(parts, " ")
}

func shellJoin(args []string) string {
	parts := make([]string, len(args))
	for i, a := range args {
		parts[i] = shellQuote(a)
	}
	return strings.Join(parts, " ")
}

// buildKubectlArgs prepends --kubeconfig=... when set.
func (k *kubectlRunner) buildKubectlArgs(args []string) []string {
	if k.kubeconfig != "" {
		return append([]string{"--kubeconfig=" + k.kubeconfig}, args...)
	}
	return args
}

// sanitizeErrStr strips non-printable bytes from s so that binary protocol
// framing (e.g. SPDY/websocket artifacts from kubectl exec) does not produce
// garbled output in log messages.
func sanitizeErrStr(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\t' || (r >= 32 && r != 127) {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// run invokes kubectl (locally or via SSH jump host) with a timeout and returns
// combined stdout+stderr. Non-zero exit returns an error containing the output.
func (k *kubectlRunner) run(args ...string) ([]byte, error) {
	return k.runTimeout(k.timeout, args...)
}

// errKubectlTimeout is wrapped into the error of a kubectl call that hit its
// deadline, so callers can tell a timeout from a command failure.
var errKubectlTimeout = errors.New("kubectl timed out")

// runTimeout is run with an explicit timeout instead of the runner default.
func (k *kubectlRunner) runTimeout(timeout time.Duration, args ...string) (out []byte, err error) {
	step(func() { out, err = k.runIn(runCtx, timeout, nil, args...) })
	return out, err
}

// command returns a command that runs here or on the jump host.
func (k *kubectlRunner) command(ctx context.Context, binary string, args ...string) *exec.Cmd {
	if k.jumpHost == "" {
		return groupCommand(ctx, binary, args...)
	}
	return groupCommand(ctx, "ssh", append(sshArgs(), sshTarget(k.jumpHost), binary+" "+shellJoin(args))...)
}

// runIn runs kubectl until ctx ends or the timeout is over.
func (k *kubectlRunner) runIn(ctx context.Context, timeout time.Duration, stdin io.Reader, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := k.command(ctx, "kubectl", k.buildKubectlArgs(args)...)
	cmd.Stdin = stdin
	out, err := cmd.CombinedOutput()
	if err = commandError(err); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return out, fmt.Errorf("kubectl %s: %w after %s", args[0], errKubectlTimeout, timeout)
		}
		return out, fmt.Errorf("kubectl %s: %w: %s", args[0], err, sanitizeErrStr(string(out)))
	}
	return out, nil
}

// runLenient runs kubectl but silently swallows errors, returning whatever
// output was produced. Use for resources that may not exist on all clusters.
func (k *kubectlRunner) runLenient(args ...string) []byte {
	out, _ := k.run(args...)
	return out
}

// runExternal runs an arbitrary binary (not kubectl) locally or via SSH jump host.
// Used for tools like helm that have their own binary separate from kubectl.
func (k *kubectlRunner) runExternal(binary string, args ...string) (out []byte, err error) {
	ctx, cancel := context.WithTimeout(runCtx, k.timeout)
	defer cancel()
	step(func() { out, err = k.command(ctx, binary, args...).CombinedOutput() })
	if err = commandError(err); err != nil {
		return out, fmt.Errorf("%s: %w", binary, err)
	}
	return out, nil
}

// execInPod runs a command inside a pod via kubectl exec.
// container may be "" to use the pod's default container.
func (k *kubectlRunner) execInPod(ns, pod, container string, cmd ...string) ([]byte, error) {
	return k.execInPodTimeout(k.timeout, ns, pod, container, cmd...)
}

// execInPodTimeout is execInPod with an explicit timeout.
func (k *kubectlRunner) execInPodTimeout(timeout time.Duration, ns, pod, container string, cmd ...string) ([]byte, error) {
	args := []string{"exec", pod, "-n", ns}
	if container != "" {
		args = append(args, "-c", container)
	}
	args = append(args, "--")
	args = append(args, cmd...)
	return k.runTimeout(timeout, args...)
}

// podLogs fetches logs for a pod. When container is "", collects all containers
// with --prefix=true so each line is tagged with the container name.
func (k *kubectlRunner) podLogs(ns, pod, container string) ([]byte, error) {
	if container == "" {
		return k.run("logs", pod, "-n", ns,
			"--all-containers=true", "--prefix=true", "--tail=50000")
	}
	return k.run("logs", pod, "-n", ns, "-c", container, "--tail=50000")
}

// copyFileToPod streams a local file into remotePath inside the pod via stdin,
// using `kubectl exec -i -- sh -c 'cat > path'`. Works transparently through
// the SSH jump host because stdin is forwarded through the SSH tunnel.
func (k *kubectlRunner) copyFileToPod(ns, pod, localPath, remotePath string) error {
	f, err := os.Open(localPath)
	if err != nil {
		return fmt.Errorf("open %s: %w", localPath, err)
	}
	defer f.Close()

	remoteCmd := "umask 077; cat > " + shellQuote(remotePath)
	step(func() {
		_, err = k.runIn(runCtx, 10*time.Minute, f, "exec", "-i", pod, "-n", ns, "--", "sh", "-c", remoteCmd)
	})
	return err
}

// safeName replaces characters unsafe for tar paths (/, :, space) with _.
func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '/', ':', ' ', '\t':
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// parsePodNames parses the first column (pod name) from kubectl get pods --no-headers output.
// Skips blank lines, header lines, and the "No resources found..." message that kubectl
// prints when a namespace exists but contains no pods.
func parsePodNames(out []byte) []string {
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "NAME") || strings.HasPrefix(line, "No ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 0 {
			names = append(names, fields[0])
		}
	}
	return names
}

// isOperatorPod returns true for pods belonging to the Weka Operator itself
// (controller-manager, node-agents, driver distribution pod).
func isOperatorPod(pod string) bool {
	return strings.HasPrefix(pod, "weka-operator-") || pod == "weka-drivers-dist"
}

// isWekaContainerPod returns true for pods that run weka processes (compute/drive/frontend).
// Only these pods have the weka binary on PATH and /opt/weka/logs on a mounted PVC.
func isWekaContainerPod(pod string) bool {
	return strings.Contains(pod, "-compute-") ||
		strings.Contains(pod, "-drive-") ||
		strings.Contains(pod, "-frontend-")
}

// wekaK8sNamespaces holds the discovered (or user-overridden) namespace for each
// Weka component in the K8s cluster.
type wekaK8sNamespaces struct {
	Operator    string // weka-operator deployment
	Cluster     string // WekaCluster pods (compute/drive/frontend); often same as Operator
	ClusterName string // WekaCluster CRD instance name (e.g. "mycluster-1")
	CSI         string // CSI plugin controller + node daemonset
}

// discoverWekaK8sNamespaces auto-detects namespaces and the WekaCluster name.
// In most deployments all Weka pods share a single namespace (weka-operator-system).
// clusterNameHint, when non-empty, selects the WekaCluster CRD with that name; if
// no CRD matches the hint the function prints an error and exits.
func discoverWekaK8sNamespaces(kc *kubectlRunner, clusterNameHint string) wekaK8sNamespaces {
	ns := wekaK8sNamespaces{
		Operator: "weka-operator-system",
		Cluster:  "weka-operator-system", // default: same namespace as operator
		CSI:      "weka-csi-plugin",
	}

	// Operator: deployment name contains "weka-operator"
	out := kc.runLenient("get", "deployments", "--all-namespaces", "--no-headers",
		"-o", "custom-columns=NS:.metadata.namespace,NAME:.metadata.name")
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.Contains(strings.ToLower(fields[1]), "weka-operator") {
			ns.Operator = fields[0]
			ns.Cluster = fields[0] // align cluster default to discovered operator ns
			break
		}
	}

	// WekaCluster CRD: get both namespace and instance name.
	// When clusterNameHint is set, select the CRD whose name matches exactly;
	// otherwise pick the first one found.
	out = kc.runLenient("get", "wekacluster", "--all-namespaces", "--no-headers",
		"-o", "custom-columns=NS:.metadata.namespace,NAME:.metadata.name")
	var allClusters []string
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || strings.HasPrefix(fields[0], "No") {
			continue
		}
		allClusters = append(allClusters, line)
		if clusterNameHint == "" || fields[1] == clusterNameHint {
			ns.Cluster = fields[0]
			ns.ClusterName = fields[1]
			if clusterNameHint == "" {
				break // take first when no hint
			}
		}
	}

	// WekaClient fallback: client-only deployments have a WekaClient CR instead of
	// (or in addition to) a WekaCluster CR. If no WekaCluster matched, look for
	// a WekaClient with the same name hint.
	if ns.ClusterName == "" {
		out = kc.runLenient("get", "wekaclient", "--all-namespaces", "--no-headers",
			"-o", "custom-columns=NS:.metadata.namespace,NAME:.metadata.name")
		var allClients []string
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 || strings.HasPrefix(fields[0], "No") {
				continue
			}
			allClients = append(allClients, line)
			if clusterNameHint == "" || fields[1] == clusterNameHint {
				ns.Cluster = fields[0]
				ns.ClusterName = fields[1]
				if clusterNameHint == "" {
					break
				}
			}
		}
		if clusterNameHint != "" && ns.ClusterName != clusterNameHint {
			errorf("CRD %q not found as WekaCluster or WekaClient.", clusterNameHint)
			if len(allClusters) > 0 || len(allClients) > 0 {
				errorf("Available WekaCluster CRDs:")
				for _, c := range allClusters {
					errorf("  %s", c)
				}
				errorf("Available WekaClient CRDs:")
				for _, c := range allClients {
					errorf("  %s", c)
				}
			} else {
				errorf("No WekaCluster or WekaClient CRDs found in the cluster.")
			}
			os.Exit(1)
		}
	} else if clusterNameHint != "" && ns.ClusterName != clusterNameHint {
		errorf("WekaCluster CRD %q not found.", clusterNameHint)
		if len(allClusters) > 0 {
			errorf("Available clusters:")
			for _, c := range allClusters {
				errorf("  %s", c)
			}
		} else {
			errorf("No WekaCluster CRDs found in the cluster.")
		}
		os.Exit(1)
	}

	// CSI: deployment or daemonset name contains "csi-wekafs"
	out = kc.runLenient("get", "deployments,daemonsets", "--all-namespaces", "--no-headers",
		"-o", "custom-columns=NS:.metadata.namespace,NAME:.metadata.name")
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.Contains(strings.ToLower(fields[1]), "csi-wekafs") {
			ns.CSI = fields[0]
			break
		}
	}

	return ns
}

// firstOf returns the first non-empty string from its arguments.
func firstOf(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// kubectlToArchive runs kubectl args, writes output into tw at archivePath.
// Errors are logged as verbose and return false; partial output is still archived.
func kubectlToArchive(tw *tar.Writer, kc *kubectlRunner, archivePath string, args ...string) bool {
	out, err := kc.run(args...)
	if len(out) > 0 {
		_ = addBytesToArchive(tw, archivePath, out)
	}
	if err != nil {
		errStr := err.Error()
		if strings.Contains(errStr, "Forbidden") || strings.Contains(errStr, "cannot list resource") || strings.Contains(errStr, "cannot get resource") {
			warnf("k8s: %s: RBAC permission denied — skipping (grant list/get access in a ClusterRole/RoleBinding)", archivePath)
		}
		vlogf("k8s: %s: %v", archivePath, err)
		return false
	}
	return true
}

// k8sManifest is written as collection_manifest.json at the k8s/ archive root.
type k8sManifest struct {
	CollectedAt       time.Time `json:"collected_at"`
	Version           string    `json:"version"`
	CommandLine       []string  `json:"command_line"`
	JumpHost          string    `json:"jump_host,omitempty"`
	ClusterNameHint   string    `json:"cluster_name_hint,omitempty"`
	ClusterName       string    `json:"cluster_name,omitempty"`
	OperatorNamespace string    `json:"operator_namespace"`
	ClusterNamespace  string    `json:"cluster_namespace"`
	CSINamespace      string    `json:"csi_namespace"`
	TotalCommands     int       `json:"total_commands"`
	FailedCommands    int       `json:"failed_commands"`
	Errors            []string  `json:"errors,omitempty"`
}

// collectK8sClusterLevel gathers cluster-wide K8s resources: nodes, events,
// CRDs, storage classes, PVs/PVCs, and all Weka CRD instances.
func collectK8sClusterLevel(tw *tar.Writer, kc *kubectlRunner, root string, m *k8sManifest) {
	base := root + "/cluster"

	// run counts failures (required resources).
	run := func(name string, args ...string) {
		m.TotalCommands++
		if !kubectlToArchive(tw, kc, base+"/"+name, args...) {
			m.FailedCommands++
		}
	}
	// soft: optional resources — not counted as failures when missing.
	soft := func(name string, args ...string) {
		out := kc.runLenient(args...)
		if len(out) > 0 {
			_ = addBytesToArchive(tw, base+"/"+name, out)
		}
	}

	logf("  Collecting cluster-level resources...")

	run("version.txt", "version")
	run("nodes_wide.txt", "get", "nodes", "-o", "wide")
	run("nodes.yaml", "get", "nodes", "-o", "yaml")
	run("nodes_describe.txt", "describe", "nodes") // conditions, events, resource pressure per node
	run("cluster_info_dump.txt", "cluster-info", "dump")
	run("namespaces.txt", "get", "namespaces")
	run("events_all.txt", "get", "events", "--all-namespaces", "--sort-by=.lastTimestamp")
	run("crds.txt", "get", "crd", "-o", "wide")
	run("storageclasses_wide.txt", "get", "storageclass", "-o", "wide")
	run("storageclasses.yaml", "get", "storageclass", "-o", "yaml")
	run("pvc_all.txt", "get", "pvc", "--all-namespaces")
	run("pvc_all.yaml", "get", "pvc", "--all-namespaces", "-o", "yaml")
	run("pv_all.txt", "get", "pv", "-o", "wide")
	run("pv_all.yaml", "get", "pv", "-o", "yaml")
	run("csidrivers.txt", "get", "csidrivers")
	run("csidrivers.yaml", "get", "csidriver", "-o", "yaml")
	run("csinodes.yaml", "get", "csinode", "-o", "yaml")
	// VolumeAttachments show which PVs are attached to which nodes — primary signal
	// for stuck attach/detach operations causing CSI mount failures.
	run("volumeattachments.yaml", "get", "volumeattachment", "-o", "yaml")

	// Cluster-wide pod listing — useful for spotting co-located workloads and
	// understanding scheduling when diagnosing node-level issues.
	run("pods_all_wide.txt", "get", "pods", "--all-namespaces", "-o", "wide")

	// kubectl top — requires metrics-server; skipped gracefully if unavailable.
	soft("nodes_top.txt", "top", "nodes")
	soft("pods_top.txt", "top", "pods", "--all-namespaces")

	// helm list — deployment config (kubelet path, CSI version) is a frequent root cause.
	// Run helm directly (not via kubectl) since it is a separate binary.
	if helmOut, _ := kc.runExternal("helm", "list", "--all-namespaces"); len(helmOut) > 0 {
		_ = addBytesToArchive(tw, base+"/helm_releases.txt", helmOut)
	}

	// Required Weka CRD (counts as failure if missing)
	run("wekacluster.yaml", "get", "wekacluster", "--all-namespaces", "-o", "yaml")

	// Optional Weka CRDs — may not be installed depending on features in use.
	// Not counted as failures when absent.
	// WekaContainer is the per-pod CRD managed by the operator — its status shows
	// reconciliation errors, resource allocation, and container health per node.
	for _, c := range []struct{ file, crd string }{
		{"wekacontainer.yaml", "wekacontainer"},
		{"wekafilesystem.yaml", "wekafilesystem"},
		{"wekafilesystemgroup.yaml", "wekafilesystemgroup"},
		{"wekanfsinterface.yaml", "wekanfsinterface"},
		{"wekasnapshot.yaml", "wekasnapshot"},
		{"wekauploadimage.yaml", "wekauploadimage"},
		{"wekanfspermission.yaml", "wekanfspermission"},
		{"wekasmb.yaml", "wekasmb"},
		{"wekaclient.yaml", "wekaclient"},
		{"wekaclientconfig.yaml", "wekaclientconfig"},
	} {
		soft(c.file, "get", c.crd, "--all-namespaces", "-o", "yaml")
	}
}

// collectK8sNamespaceMeta collects namespace-level resources (pods listing, events,
// workloads, services) into root/ and returns the list of pod names.
// podFilter, when non-nil, restricts which pod names are returned for per-pod
// collection; namespace-level resources are always collected in full.
func collectK8sNamespaceMeta(tw *tar.Writer, kc *kubectlRunner, root, ns string, m *k8sManifest, podFilter func(string) bool) []string {
	run := func(name string, args ...string) {
		m.TotalCommands++
		if !kubectlToArchive(tw, kc, root+"/"+name, args...) {
			m.FailedCommands++
		}
	}

	run("pods_wide.txt", "get", "pods", "-n", ns, "-o", "wide")
	run("events.txt", "get", "events", "-n", ns, "--sort-by=.lastTimestamp")
	run("workloads.txt", "get", "deployments,statefulsets,daemonsets,replicasets", "-n", ns)
	run("services.txt", "get", "svc,endpoints", "-n", ns)
	// kube-root-ca.crt is a K8s system ConfigMap present in every namespace
	// that contains the cluster CA public certificate. It is not useful for
	// Weka diagnostics and is excluded to avoid capturing cert material.
	cmSelector := "--field-selector=metadata.name!=kube-root-ca.crt"
	run("configmaps.txt", "get", "configmap", "-n", ns, cmSelector)
	// configmaps.yaml: redact any sensitive-looking keys before archiving.
	// Secrets are never collected (names only), but some operators store tokens
	// or API endpoints in configmaps — redact as a precaution.
	m.TotalCommands++
	if cmOut, cmErr := kc.run("get", "configmap", "-n", ns, "-o", "yaml", cmSelector); cmErr == nil {
		_ = addBytesToArchive(tw, root+"/configmaps.yaml", redactSensitiveYAML(cmOut))
	} else {
		m.FailedCommands++
	}
	run("secrets_names.txt", "get", "secret", "-n", ns, "--no-headers",
		"-o", "custom-columns=NAME:.metadata.name,TYPE:.type")
	run("pvcs.txt", "get", "pvc", "-n", ns, "-o", "wide")
	// Leader election leases — diagnoses split-brain and controller restart issues.
	run("leases.txt", "get", "lease", "-n", ns)

	m.TotalCommands++
	podsOut, err := kc.run("get", "pods", "-n", ns, "--no-headers")
	if err != nil {
		m.FailedCommands++
		warnf("k8s: cannot list pods in namespace %s: %v", ns, err)
		return nil
	}
	pods := parsePodNames(podsOut)
	if podFilter == nil {
		return pods
	}
	var filtered []string
	for _, p := range pods {
		if podFilter(p) {
			filtered = append(filtered, p)
		}
	}
	return filtered
}

// collectK8sPodLogs collects describe + stdout logs + previous logs for one pod.
func collectK8sPodLogs(tw *tar.Writer, kc *kubectlRunner, ns, pod, podDir string, m *k8sManifest) {
	m.TotalCommands++
	if !kubectlToArchive(tw, kc, podDir+"/describe.txt", "describe", "pod", pod, "-n", ns) {
		m.FailedCommands++
	}

	m.TotalCommands++
	logsOut, logsErr := kc.podLogs(ns, pod, "")
	if logsErr != nil {
		m.FailedCommands++
		vlogf("k8s: logs %s/%s: %v", ns, pod, logsErr)
	} else if len(logsOut) > 0 {
		_ = addBytesToArchive(tw, podDir+"/logs/stdout.log", stripANSI(logsOut))
	}

	// Previous container logs are valuable when a pod has crashed/restarted
	prevOut := kc.runLenient("logs", pod, "-n", ns,
		"--all-containers=true", "--prefix=true", "--previous=true", "--tail=10000")
	if len(prevOut) > 0 {
		_ = addBytesToArchive(tw, podDir+"/logs/previous.log", stripANSI(prevOut))
	}
}

// collectK8sTroubledPods collects diagnostics for non-Running pods (Pending, Failed, Unknown).
// These pods are the most important to capture — they are the ones actively having problems.
// All commands use runLenient so expected failures (e.g. logs for Pending pods) do not
// inflate the manifest failure count. Results go under troubled-pods/<pod-name>/ to
// distinguish them from the healthy-pod collection.
func collectK8sTroubledPods(tw *tar.Writer, kc *kubectlRunner, root, ns string, m *k8sManifest, podFilter func(string) bool) {
	out := kc.runLenient("get", "pods", "-n", ns,
		"--field-selector=status.phase!=Running", "--no-headers")
	pods := parsePodNames(out)
	if podFilter != nil {
		var filtered []string
		for _, p := range pods {
			if podFilter(p) {
				filtered = append(filtered, p)
			}
		}
		pods = filtered
	}
	if len(pods) == 0 {
		return
	}
	logf("    %d non-Running pods in namespace %s", len(pods), ns)

	for _, pod := range pods {
		podDir := root + "/troubled-pods/" + safeName(pod)
		vlogf("k8s: troubled pod %s/%s", ns, pod)

		// describe is the highest-value output for non-Running pods — it shows
		// scheduling failures, resource constraints, and last event timeline.
		if descOut := kc.runLenient("describe", "pod", pod, "-n", ns); len(descOut) > 0 {
			_ = addBytesToArchive(tw, podDir+"/describe.txt", descOut)
		}

		// Current logs — expected to fail for Pending pods (container not created yet).
		if logsOut, err := kc.podLogs(ns, pod, ""); err == nil && len(logsOut) > 0 {
			_ = addBytesToArchive(tw, podDir+"/logs/stdout.log", stripANSI(logsOut))
		}

		// Previous logs — valuable for OOMKilled/CrashLoopBackOff containers that
		// have since transitioned to Failed or are between restart attempts.
		if prevOut := kc.runLenient("logs", pod, "-n", ns,
			"--all-containers=true", "--prefix=true", "--previous=true", "--tail=10000"); len(prevOut) > 0 {
			_ = addBytesToArchive(tw, podDir+"/logs/previous.log", stripANSI(prevOut))
		}
	}
}

// runK8sClusterWideCommands runs clusterWideCLICommands once each, on the
// first weka container pod that answers, and adds the output under
// weka-commands/.
func runK8sClusterWideCommands(tw *tar.Writer, kc *kubectlRunner, root, clusterNS string, pods []string, m *k8sManifest) {
	// lastGood is the pod that last answered a cluster-wide command. Each
	// command tries it first, so one hung pod costs a timeout once, not per
	// command; a slow command is only given up after a timeout on a pod that
	// has already answered (then the query itself is slow, not the pod).
	lastGood := ""
	for _, spec := range clusterWideCLICommands {
		timeout := kc.timeout
		minTimeout, slow := k8sCommandMinTimeout[spec.name]
		if minTimeout > timeout {
			timeout = minTimeout
		}
		for _, pod := range podsPreferring(pods, lastGood) {
			if !isWekaContainerPod(pod) {
				continue
			}
			m.TotalCommands++
			out, err := kc.execInPodTimeout(timeout, clusterNS, pod, "", spec.cmd...)
			if err != nil {
				m.FailedCommands++
				errStr := err.Error()
				if strings.Contains(errStr, "Forbidden") || strings.Contains(errStr, "cannot get resource") || strings.Contains(errStr, "cannot list resource") {
					warnf("k8s: %s: RBAC permission denied — skipping (grant exec access in a ClusterRole/RoleBinding)", spec.name)
					break // RBAC denial is cluster-wide; retrying other pods will not help
				}
				if slow && pod == lastGood && errors.Is(err, errKubectlTimeout) {
					warnf("k8s: %s timed out after %s on %s, which answered earlier commands; not retrying on other pods (cluster-wide query)", spec.name, timeout, pod)
					break
				}
				vlogf("k8s: cluster CLI %s from %s: %v", spec.cmd[0], pod, err)
				continue
			}
			_ = addBytesToArchive(tw, root+"/weka-commands/"+spec.name, out)
			lastGood = pod
			break // success — no need to try other pods
		}
	}
}

// podsPreferring returns pods with first moved to the front (if present).
func podsPreferring(pods []string, first string) []string {
	if first == "" {
		return pods
	}
	out := make([]string, 0, len(pods))
	for _, p := range pods {
		if p == first {
			out = append([]string{p}, out...)
		} else {
			out = append(out, p)
		}
	}
	return out
}

// k8sCommandMinTimeout raises the per-command timeout (--cmd-timeout, default
// 60s) for slow cluster-wide commands. weka events with a large --num-results
// pages through all results and prints nothing until done, so a timeout loses
// every event. A command listed here is also not retried on other pods after a
// timeout: the query is cluster-wide, so another pod is not faster.
var k8sCommandMinTimeout = map[string]time.Duration{
	"weka_events_major.txt":   eventsMinTimeout,
	"weka_events_warning.txt": eventsMinTimeout,
}

// clusterWideCLICommands are run once per cluster from the first responsive
// compute pod. Output is identical on every pod so there is no value running
// them per-pod — doing so only inflates the failure count on non-compute pods.
var clusterWideCLICommands = []struct {
	name string
	cmd  []string
}{
	// identity & status
	{"weka_status.txt", []string{"weka", "status"}},
	{"weka_status_rebuild.txt", []string{"weka", "status", "rebuild"}},
	{"weka_alerts.txt", []string{"weka", "alerts"}},
	{"weka_version.txt", []string{"weka", "version"}},
	{"weka_version_current.txt", []string{"weka", "version", "current"}},
	{"weka_user.txt", []string{"weka", "user"}},
	// cluster topology
	{"weka_cluster_servers.txt", []string{"weka", "cluster", "servers", "list"}},
	{"weka_cluster_container.txt", []string{"weka", "cluster", "container", "-v"}},
	{"weka_cluster_container_net.txt", []string{"weka", "cluster", "container", "net"}},
	{"weka_cluster_process.txt", []string{"weka", "cluster", "process", "-v"}},
	{"weka_cluster_drive.txt", []string{"weka", "cluster", "drive", "-v"}},
	{"weka_cluster_bucket.txt", []string{"weka", "cluster", "bucket", "-v"}},
	{"weka_cluster_failure_domain.txt", []string{"weka", "cluster", "failure-domain"}},
	{"weka_cluster_task.txt", []string{"weka", "cluster", "task"}},
	// filesystems & snapshots
	{"weka_fs.txt", []string{"weka", "fs", "-v"}},
	{"weka_fs_group.txt", []string{"weka", "fs", "group"}},
	{"weka_fs_snapshot.txt", []string{"weka", "fs", "snapshot", "-v"}},
	{"weka_fs_tier_s3.txt", []string{"weka", "fs", "tier", "s3", "-v"}},
	// events (last 8 hours)
	{"weka_events_major.txt", []string{"weka", "events", "--severity", "major", "--start-time", "-8h", "--num-results", eventsMaxResults}},
	{"weka_events_warning.txt", []string{"weka", "events", "--severity", "warning", "--start-time", "-8h", "--num-results", eventsMaxResults}},
	// security
	{"weka_security_kms.txt", []string{"weka", "security", "kms"}},
	// debug
	{"weka_debug_traces_status.txt", []string{"weka", "debug", "traces", "status"}},
	{"weka_debug_override_list.txt", []string{"weka", "debug", "override", "list"}},
	{"weka_debug_net_links.txt", []string{"weka", "debug", "net", "links"}},
	{"weka_debug_blacklist.txt", []string{"weka", "debug", "blacklist", "list"}},
	{"weka_debug_buckets_dist.txt", []string{"weka", "debug", "buckets", "dist"}},
}

// perPodCLICommands are run on each compute/drive pod individually because
// they return node-local data that differs per container.
var perPodCLICommands = []struct {
	name string
	cmd  []string
}{
	{"weka_local_ps.txt", []string{"weka", "local", "ps", "-v"}},
	{"weka_local_status.txt", []string{"weka", "local", "status", "-v"}},
	{"weka_local_resources.json", []string{"weka", "local", "resources", "--json"}},
}

// perPodOSCommands are OS-level diagnostics run on each compute/drive pod.
// Failures are logged at verbose level only — some tools may not be installed
// in the container image.
var perPodOSCommands = []struct {
	name string
	cmd  []string
}{
	{"uname.txt", []string{"uname", "-a"}},
	{"os_release.txt", []string{"cat", "/etc/os-release"}},
	{"df.txt", []string{"df", "-h"}},
	{"meminfo.txt", []string{"cat", "/proc/meminfo"}},
	{"cpuinfo_count.txt", []string{"sh", "-c", "grep -c ^processor /proc/cpuinfo"}},
	{"ip_addr.txt", []string{"ip", "addr"}},
	{"ip_route.txt", []string{"ip", "route"}},
	{"ps_aux.txt", []string{"ps", "aux"}},
	{"dmesg.txt", []string{"dmesg", "-T"}},
}

// collectK8sOptWekaLogs enumerates and archives weka process log files from
// inside the pod. Files live on PVCs at /opt/weka/logs and survive pod restarts.
// Extensions collected: *.log* (including rotated .log.1, .log.2), *.stats*
// (atop.stats), *.json (upgrade_report_*.json), *.txt (traces.txt).
// Directory structure is preserved in the archive under archiveDir.
func collectK8sOptWekaLogs(tw *tar.Writer, kc *kubectlRunner, ns, pod, archiveDir string, m *k8sManifest) {
	logPath := "/opt/weka/logs"

	m.TotalCommands++
	findOut, findErr := kc.execInPod(ns, pod, "",
		"find", logPath, "-maxdepth", "3", "-type", "f",
		"(", "-name", "*.log*",
		"-o", "-name", "*.stats*",
		"-o", "-name", "*.json",
		"-o", "-name", "*.txt",
		"-o", "-name", "syslog",
		")",
	)
	if findErr != nil {
		m.FailedCommands++
		vlogf("k8s: find %s in %s/%s: %v", logPath, ns, pod, findErr)
		return
	}

	files := strings.Fields(string(findOut))
	if len(files) == 0 {
		return
	}
	logf("    Pod %s: %d files under %s", pod, len(files), logPath)

	for _, f := range files {
		m.TotalCommands++
		content, catErr := kc.execInPod(ns, pod, "", "cat", f)
		if catErr != nil {
			m.FailedCommands++
			vlogf("k8s: cat %s in %s/%s: %v", f, ns, pod, catErr)
			continue
		}
		// Preserve directory structure: strip /opt/weka/logs/ prefix and use
		// the remaining path directly so weka/output.log.1 stays as weka/output.log.1.
		rel := strings.TrimPrefix(f, logPath+"/")
		plain, isGz := strings.CutSuffix(f, ".gz")
		content, dest, note, skip := unpackLog(content, archiveDir+"/"+rel, isGz && slices.Contains(files, plain))
		if skip != "" {
			note = "not collected: " + skip
		}
		if note != "" {
			m.Errors = append(m.Errors, fmt.Sprintf("%s/%s: %s: %s", ns, pod, f, note))
			warnf("k8s: %s/%s: %s: %s", ns, pod, f, note)
		}
		if skip == "" {
			_ = addBytesToArchive(tw, dest, content)
		}
	}
}

// collectK8sOperator collects Weka Operator pods (controller-manager, node-agents,
// driver-dist), their logs, and the WekaCluster CRD spec/status.
// When operatorNS == clusterNS the namespace is shared; podFilter restricts
// per-pod collection to operator pods only so WekaCluster pods are not duplicated.
func collectK8sOperator(tw *tar.Writer, kc *kubectlRunner, root, operatorNS, clusterNS string, m *k8sManifest) {
	logf("  Collecting Weka Operator (namespace: %s)...", operatorNS)

	var podFilter func(string) bool
	if operatorNS == clusterNS {
		podFilter = isOperatorPod // only weka-operator-* and weka-drivers-dist
	}

	pods := collectK8sNamespaceMeta(tw, kc, root, operatorNS, m, podFilter)
	logf("    %d operator pods", len(pods))

	for _, pod := range pods {
		podDir := root + "/" + safeName(pod)
		vlogf("k8s: operator pod %s/%s", operatorNS, pod)
		collectK8sPodLogs(tw, kc, operatorNS, pod, podDir, m)
	}

	// CRD status per namespace — collect all three regardless of deployment mode
	// (WekaCluster, WekaClient, WekaContainer) so both cluster and client-only
	// deployments are fully represented.
	m.TotalCommands++
	if !kubectlToArchive(tw, kc, root+"/wekacluster_status.yaml",
		"get", "wekacluster", "-n", operatorNS, "-o", "yaml") {
		m.FailedCommands++
	}
	if out := kc.runLenient("get", "wekaclient", "-n", operatorNS, "-o", "yaml"); len(out) > 0 {
		_ = addBytesToArchive(tw, root+"/wekaclient_status.yaml", out)
	}
	if out := kc.runLenient("get", "wekacontainer", "-n", operatorNS, "-o", "yaml"); len(out) > 0 {
		_ = addBytesToArchive(tw, root+"/wekacontainer_status.yaml", out)
	}

	collectK8sTroubledPods(tw, kc, root, operatorNS, m, podFilter)
}

// collectK8sWekaCluster collects WekaCluster pod diagnostics.
// When clusterNS == operatorNS, operator pods are excluded via podFilter.
// Cluster-wide weka CLI (status/alerts) is run once from the first compute pod.
// Per-pod CLI (local ps/resources) and /opt/weka/logs are only attempted on
// compute/drive/frontend pods that actually have the weka binary.
func collectK8sWekaCluster(tw *tar.Writer, kc *kubectlRunner, root, clusterNS, operatorNS string, m *k8sManifest) {
	logf("  Collecting WekaCluster pods (namespace: %s)...", clusterNS)

	var podFilter func(string) bool
	if clusterNS == operatorNS {
		podFilter = func(p string) bool { return !isOperatorPod(p) }
	}

	pods := collectK8sNamespaceMeta(tw, kc, root, clusterNS, m, podFilter)
	logf("    %d WekaCluster pods", len(pods))

	// Cluster-wide CLI: run once from the first responsive compute pod.
	// weka status / weka alerts return the same output on every pod.
	runK8sClusterWideCommands(tw, kc, root, clusterNS, pods, m)

	// Per-pod collection
	for _, pod := range pods {
		podDir := root + "/" + safeName(pod)
		vlogf("k8s: wekacluster pod %s/%s", clusterNS, pod)

		collectK8sPodLogs(tw, kc, clusterNS, pod, podDir, m)

		// weka local ps/resources and /opt/weka/logs only on compute/drive/frontend pods
		if isWekaContainerPod(pod) {
			for _, spec := range perPodCLICommands {
				m.TotalCommands++
				out, err := kc.execInPod(clusterNS, pod, "", spec.cmd...)
				if err != nil {
					m.FailedCommands++
					vlogf("k8s: exec %s %s: %v", pod, spec.cmd[0], err)
					continue
				}
				_ = addBytesToArchive(tw, podDir+"/weka-local-commands/"+spec.name, out)
			}
			for _, spec := range perPodOSCommands {
				m.TotalCommands++
				out, err := kc.execInPod(clusterNS, pod, "", spec.cmd...)
				if err != nil {
					vlogf("k8s: os cmd %s in %s: %v", spec.name, pod, err)
					continue
				}
				_ = addBytesToArchive(tw, podDir+"/os/"+spec.name, out)
			}
			collectK8sOptWekaLogs(tw, kc, clusterNS, pod, podDir+"/opt-weka-logs", m)
		}
	}

	collectK8sTroubledPods(tw, kc, root, clusterNS, m, podFilter)
}

// collectK8sCSI collects CSI plugin diagnostics: controller + node daemonset
// pods and their stdout logs. Skips gracefully when the namespace does not exist.
func collectK8sCSI(tw *tar.Writer, kc *kubectlRunner, root, ns string, m *k8sManifest) {
	logf("  Collecting CSI plugin (namespace: %s)...", ns)

	// Check namespace exists before attempting collection — CSI may not be installed.
	if _, err := kc.run("get", "namespace", ns); err != nil {
		logf("  CSI namespace %q not found — skipping", ns)
		logf("  (CSI plugin may not be installed; use --csi-ns to override)")
		return
	}

	pods := collectK8sNamespaceMeta(tw, kc, root, ns, m, nil)
	logf("    %d CSI pods", len(pods))

	for _, pod := range pods {
		podDir := root + "/" + safeName(pod)
		vlogf("k8s: CSI pod %s/%s", ns, pod)
		collectK8sPodLogs(tw, kc, ns, pod, podDir, m)

		// /run/weka-fs-mounts/ is a hostPath bind-mount directory created by the
		// CSI node plugin. Its contents (or absence) reveal stale/rotated bind anchors
		// that cause FailedMount errors — the primary signal for CSI mount failures.
		if strings.Contains(pod, "-node-") {
			out := kc.runLenient("exec", pod, "-n", ns, "--", "ls", "-la", "/run/weka-fs-mounts/")
			if len(out) > 0 {
				_ = addBytesToArchive(tw, podDir+"/weka_fs_mounts.txt", out)
			}
		}
	}

	collectK8sTroubledPods(tw, kc, root, ns, m, nil)
}

func k8sUsageFunc() {
	fmt.Fprint(os.Stderr, `weka-log-collector k8s — collect diagnostics from a Weka-on-Kubernetes deployment

USAGE
  weka-log-collector k8s [options]

OPTIONS
  --k8s-host HOST      SSH jump host with kubectl + kubeconfig (e.g. jump.server.internal)
                       Omit to run kubectl locally (kubeconfig must be on PATH host)
  --kubeconfig PATH    Path to kubeconfig file (on the jump host when --k8s-host is set)
  --cluster-name NAME  Target a specific WekaCluster CRD by name (required when multiple
                       clusters exist; list available: kubectl get wekacluster -A --no-headers)
  --operator-ns NS     Override auto-detected Weka Operator namespace
                       (default: auto-detect, fall back to weka-operator-system)
  --cluster-ns NS      Override auto-detected WekaCluster pod namespace
                       (default: auto-detect via WekaCluster CRD)
  --csi-ns NS          Override auto-detected CSI plugin namespace
                       (default: auto-detect, fall back to weka-csi-plugin)
  --output PATH        Output .tar.gz path. When omitted, the path is chosen automatically:
                         /opt/weka exists  → /opt/weka/weka-log-collector/bundles/<cluster>-weka-logs-<ts>.tar.gz
                         /opt/weka absent  → <cwd>/weka-log-collector/bundles/<cluster>-weka-logs-<ts>.tar.gz
                       Debug log follows the same base directory (in logs/ when using the default path,
                       or alongside the bundle when --output is specified).
  --upload             Upload bundle to Weka Home after collection (requires 'weka cloud enable' inside a compute pod)
  --compression FMT    Compression format: gzip|xz (default: gzip; xz requires xz binary on PATH)
  --cmd-timeout DUR    Per-kubectl-command timeout (default: 60s; weka events gets at least 5m)
  --anonymize          Replace identifying values (hostnames, IPs, MACs, cluster name) with placeholders.
                       Anonymization mapping JSON is written next to the bundle (kept at your site; not in the archive).
  --anonymize-key PATH Override path for the anonymization mapping JSON (default: alongside the bundle)
  --verbose            Verbose output (show every kubectl call)
  --version            Print version and exit

EXAMPLES
  # Collect via SSH jump server (most common for Weka-on-K8s)
  weka-log-collector k8s --k8s-host jump.internal

  # Run locally when kubectl is already on PATH
  weka-log-collector k8s

  # Override namespaces when auto-detection fails
  weka-log-collector k8s --k8s-host jump.internal --cluster-ns my-weka --csi-ns my-csi

  # Target a specific cluster when multiple WekaCluster CRDs exist
  weka-log-collector k8s --cluster-name kreka-cluster

  # Save to specific path
  weka-log-collector k8s --k8s-host jump.internal --output /tmp/k8s-bundle.tar.gz

  # Collect and upload bundle to Weka Home (requires 'weka cloud enable' inside a compute pod)
  weka-log-collector k8s --upload

`)
}

// runK8sMode is the entry point for `weka-log-collector k8s [args]`.
// It parses k8s-specific flags, discovers Weka namespaces, collects diagnostics
// from all Weka components in the K8s cluster, and produces a .tar.gz bundle.
// It returns the process exit code: 1 when --upload was requested and failed.
func runK8sMode(args []string) int {
	fs := flag.NewFlagSet("k8s", flag.ExitOnError)
	fs.Usage = k8sUsageFunc

	k8sHost := fs.String("k8s-host", "", "SSH jump host with kubectl/kubeconfig")
	kubeconfig := fs.String("kubeconfig", "", "Path to kubeconfig (on jump host when --k8s-host is set)")
	clusterName := fs.String("cluster-name", "", "Target specific WekaCluster by name (required when multiple clusters exist)")
	operatorNS := fs.String("operator-ns", "", "Override Weka Operator namespace")
	clusterNS := fs.String("cluster-ns", "", "Override WekaCluster pod namespace")
	csiNS := fs.String("csi-ns", "", "Override CSI plugin namespace")
	outputPath := fs.String("output", "", fmt.Sprintf("Output .tar.gz path (default: %s/<cluster>-weka-logs-<ts>.tar.gz when /opt/weka exists, otherwise ./weka-log-collector/bundles/)", wlcBundlesDir))
	upload := fs.Bool("upload", false, "Upload bundle to Weka Home after collection (requires 'weka cloud enable' inside a compute pod)")
	cmdTimeout := fs.Duration("cmd-timeout", 60*time.Second, "Per-kubectl-command timeout (weka events gets at least 5m)")
	verboseFlag := fs.Bool("verbose", false, "Verbose output")
	ver := fs.Bool("version", false, "Print version and exit")
	compression := fs.String("compression", "gzip", "Compression format: gzip|xz")
	anonymize := fs.Bool("anonymize", false, "Replace identifying values (hostnames, IPs, MACs, cluster name) with placeholders. Mapping JSON written next to the bundle.")
	anonymizeKey := fs.String("anonymize-key", "", "Override path for the anonymization mapping JSON (default: alongside the bundle)")

	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}

	if *ver {
		fmt.Printf("weka-log-collector %s\n", version)
		return 0
	}

	if extra := fs.Args(); len(extra) > 0 {
		fmt.Fprintf(os.Stderr, "error: unexpected argument(s): %s\n", strings.Join(extra, ", "))
		os.Exit(1)
	}

	verbose = *verboseFlag

	// outPath is the final bundle file path. It may be empty here and resolved
	// after namespace discovery (when --output is a directory or not given).
	outPath := *outputPath

	// Determine where bundles and debug logs are stored.
	//
	// Rules (in priority order):
	//   1. --output is a directory (existing or ends with /) → bundle auto-named inside it; log there too
	//   2. --output is a file path                          → bundle at that path; log in same parent dir
	//   3. /opt/weka exists                                 → /opt/weka/weka-log-collector/{bundles,logs}/
	//   4. /opt/weka absent                                 → <cwd>/weka-log-collector/{bundles,logs}/
	var bundlesDir, logsDir string
	if *outputPath != "" {
		info, statErr := os.Stat(*outputPath)
		isDir := (statErr == nil && info.IsDir()) || strings.HasSuffix(*outputPath, string(os.PathSeparator))
		if isDir {
			// --output /some/dir/ or an existing directory: auto-generate filename inside it.
			dir := filepath.Clean(*outputPath)
			os.MkdirAll(dir, 0755) //nolint:errcheck
			bundlesDir = dir
			logsDir = dir
			outPath = "" // filename resolved after namespace discovery below
		} else {
			// --output /some/file.tar.gz: use it as-is, log goes in the same dir.
			dir := filepath.Dir(*outputPath)
			if err := os.MkdirAll(dir, 0755); err != nil {
				dir = "."
			}
			bundlesDir = dir
			logsDir = dir
		}
	} else if _, statErr := os.Stat("/opt/weka"); statErr == nil {
		bundlesDir = wlcBundlesDir
		logsDir = wlcLogsDir
		os.MkdirAll(bundlesDir, 0755) //nolint:errcheck
		os.MkdirAll(logsDir, 0755)    //nolint:errcheck
	} else {
		cwd, _ := os.Getwd()
		base := filepath.Join(cwd, "weka-log-collector")
		bundlesDir = filepath.Join(base, "bundles")
		logsDir = filepath.Join(base, "logs")
		os.MkdirAll(bundlesDir, 0755) //nolint:errcheck
		os.MkdirAll(logsDir, 0755)    //nolint:errcheck
	}

	logFilePath := filepath.Join(logsDir, fmt.Sprintf("weka-log-collector-k8s-%s.log",
		time.Now().Format("2006-01-02T15-04-05")))
	if lf, err := createPrivate(logFilePath); err == nil {
		debugLog = lf
		defer lf.Close()
		fmt.Fprintf(os.Stderr, "Debug log: %s\n", logFilePath)
	} else {
		warnf("Cannot open debug log %s: %v", logFilePath, err)
	}

	if *outputPath == "" {
		restrictOwnFolders(os.Geteuid(), bundlesDir, logsDir)
	}

	collectionStart := time.Now()

	kc := &kubectlRunner{
		jumpHost:   *k8sHost,
		kubeconfig: *kubeconfig,
		timeout:    *cmdTimeout,
	}

	if *k8sHost != "" {
		logf("K8s jump host: %s", *k8sHost)
	} else {
		logf("K8s collection: using local kubectl")
	}

	// Verify kubectl is reachable before doing anything else
	phase("Checking kubectl connectivity")
	verOut, verErr := kc.run("version")
	if verErr != nil {
		errorf("Cannot reach kubectl: %v", verErr)
		if *k8sHost != "" {
			errorf("Check SSH access to %s and that kubectl is installed there", *k8sHost)
		} else {
			errorf("Ensure kubectl is installed and kubeconfig is accessible")
		}
		return 1
	}
	logf("  %s", strings.SplitN(strings.TrimSpace(string(verOut)), "\n", 2)[0])

	// Namespace discovery
	phase("Discovering Weka namespaces")
	ns := discoverWekaK8sNamespaces(kc, *clusterName)
	if *operatorNS != "" {
		ns.Operator = *operatorNS
	}
	if *clusterNS != "" {
		ns.Cluster = *clusterNS
	}
	if *csiNS != "" {
		ns.CSI = *csiNS
	}
	logf("  Operator namespace:    %s", ns.Operator)
	logf("  WekaCluster namespace: %s", ns.Cluster)
	if ns.ClusterName != "" {
		logf("  WekaCluster name:      %s", ns.ClusterName)
	}
	logf("  CSI namespace:         %s", ns.CSI)
	if ns.Operator == ns.Cluster {
		logf("  (operator and cluster share namespace — operator pods will be separated by name prefix)")
	}

	// Build anonymizer now that we know the cluster name.
	// The k8s anonymizer pre-registers the cluster name; IP/MAC masking applies
	// automatically to all archived content. Unlike the non-k8s path we cannot
	// run 'weka status' locally, so we only populate what discovery provides.
	if *anonymize {
		a := newAnonymizer(true)
		if ns.ClusterName != "" {
			a.addClusterName(ns.ClusterName)
		}
		a.finalize()
		globalAnonymizer = a
	}

	// Resolve default output path now that we have the cluster name and anonymizer.
	if outPath == "" {
		clusterLabel := ns.ClusterName
		if globalAnonymizer.enabled {
			clusterLabel = "weka-cluster"
		} else if clusterLabel == "" {
			clusterLabel = "k8s"
		}
		anonSuffix := ""
		if globalAnonymizer.enabled {
			anonSuffix = "-anon"
		}
		ts := time.Now().Format("2006-01-02T15-04-05")
		outPath = filepath.Join(bundlesDir, fmt.Sprintf("%s-weka-logs-%s%s%s", clusterLabel, ts, anonSuffix, archiveExt(*compression)))
	}

	// Compute anonymization key path (written after collection, next to the bundle).
	keyPath := *anonymizeKey
	if globalAnonymizer.enabled && keyPath == "" {
		keyPath = strings.TrimSuffix(strings.TrimSuffix(outPath, ".tar.gz"), ".tar.xz") + ".anonymization-key.json"
	}

	logf("  Output: %s", outPath)
	if globalAnonymizer.enabled {
		logf("  Anonymize: ON  (mapping → %s)", keyPath)
	}

	// Open output archive
	outFile, done, err := createOutput(outPath)
	if err != nil {
		errorf("Cannot create output file %s: %v", outPath, err)
		return 1
	}

	cw, finalize, _ := newCompressedWriter(outFile, *compression)
	tw := tar.NewWriter(cw)

	archiveRoot := "k8s"
	m := &k8sManifest{
		CollectedAt:       time.Now(),
		Version:           version,
		CommandLine:       os.Args,
		JumpHost:          *k8sHost,
		ClusterNameHint:   *clusterName,
		ClusterName:       firstOf(ns.ClusterName, *clusterName),
		OperatorNamespace: ns.Operator,
		ClusterNamespace:  ns.Cluster,
		CSINamespace:      ns.CSI,
	}

	phase("Collecting cluster-level resources")
	collectK8sClusterLevel(tw, kc, archiveRoot, m)

	phase("Collecting Weka Operator")
	collectK8sOperator(tw, kc, archiveRoot+"/operator", ns.Operator, ns.Cluster, m)

	phase("Collecting WekaCluster pods")
	collectK8sWekaCluster(tw, kc, archiveRoot+"/wekacluster", ns.Cluster, ns.Operator, m)

	phase("Collecting CSI plugin")
	collectK8sCSI(tw, kc, archiveRoot+"/csi", ns.CSI, m)

	// Write manifest
	manifestJSON, _ := json.MarshalIndent(m, "", "  ")
	_ = addBytesToArchive(tw, archiveRoot+"/collection_manifest.json", manifestJSON)

	writeErr := finishBundle(tw, finalize, outFile)
	done()

	elapsed := time.Since(collectionStart).Round(time.Second)
	if writeErr != nil {
		reportIncomplete(outPath, writeErr)
	} else if info, err := os.Stat(outPath); err == nil {
		logf("\nK8s collection complete → %s (%d KB, took %s)",
			outPath, info.Size()/1024, elapsed)
	} else {
		logf("\nK8s collection complete → %s (took %s)", outPath, elapsed)
	}
	logf("  Commands: %d total, %d failed", m.TotalCommands, m.FailedCommands)

	uploadFailed := false
	if *upload && writeErr == nil {
		if err := uploadK8sBundle(kc, ns.Cluster, outPath); err != nil {
			errorf("Upload failed: %v", err)
			uploadFailed = true
		}
	}

	keyFailed := false
	if globalAnonymizer.enabled {
		if err := globalAnonymizer.writeKey(keyPath); err != nil {
			errorf("Could not write anonymization mapping: %v", err)
			keyFailed = true
		} else {
			logf("\nAnonymization mapping → %s", keyPath)
			logf("Keep this file at your site — it is needed to decode anonymized values when troubleshooting.")
		}
	}
	logOwnerHint(outPath)
	if uploadFailed || keyFailed || writeErr != nil {
		return 1
	}
	return 0
}

// ── main ──────────────────────────────────────────────────────────────────────

// multiStringFlag implements flag.Value for repeatable string flags.
type multiStringFlag []string

func (f *multiStringFlag) String() string     { return strings.Join(*f, ",") }
func (f *multiStringFlag) Set(v string) error { *f = append(*f, v); return nil }

// multiIntFlag implements flag.Value for repeatable integer flags (e.g. --container-id).
type multiIntFlag []int

func (f *multiIntFlag) String() string {
	s := make([]string, len(*f))
	for i, v := range *f {
		s[i] = strconv.Itoa(v)
	}
	return strings.Join(s, ",")
}
func (f *multiIntFlag) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil {
			return fmt.Errorf("invalid container ID %q: must be an integer", part)
		}
		*f = append(*f, n)
	}
	return nil
}

// ── bundle management ─────────────────────────────────────────────────────────

func listBundleEntries() ([]os.FileInfo, error) {
	entries, err := os.ReadDir(wlcBundlesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var infos []os.FileInfo
	for _, e := range entries {
		ext := e.Name()
		if e.IsDir() || (!strings.HasSuffix(ext, ".tar.gz") && !strings.HasSuffix(ext, ".tar.xz")) {
			continue
		}
		info, err := e.Info()
		if err == nil {
			infos = append(infos, info)
		}
	}
	return infos, nil
}

// listExtractedDirs returns subdirectories in wlcBundlesDir (extracted bundles).
func listExtractedDirs() ([]os.DirEntry, error) {
	entries, err := os.ReadDir(wlcBundlesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var dirs []os.DirEntry
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e)
		}
	}
	return dirs, nil
}

// bundleKeyPath returns the anonymization-key.json path that pairs with a
// bundle archive: foo.tar.gz → foo.anonymization-key.json. Key files are
// written next to the bundle (not inside it) so --rm-bundle and
// --clean-bundles need to clean them up alongside the archive.
func bundleKeyPath(bundlePath string) string {
	stem := strings.TrimSuffix(strings.TrimSuffix(bundlePath, ".tar.gz"), ".tar.xz")
	return stem + ".anonymization-key.json"
}

// dirSize returns the total size of all files under path.
func dirSize(path string) int64 {
	var total int64
	_ = filepath.Walk(path, func(_ string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			total += fi.Size()
		}
		return nil
	})
	return total
}

func handleListBundles() {
	hostname, _ := os.Hostname()

	// ── local node ────────────────────────────────────────────────────────
	infos, err := listBundleEntries()
	if err != nil {
		errorf("Cannot read %s: %v", wlcBundlesDir, err)
		os.Exit(1)
	}
	dirs, err := listExtractedDirs()
	if err != nil {
		errorf("Cannot read %s: %v", wlcBundlesDir, err)
		os.Exit(1)
	}
	fmt.Printf("[%s] %s:\n", hostname, wlcBundlesDir)
	if len(infos) == 0 && len(dirs) == 0 {
		fmt.Printf("  (none)\n")
	} else {
		var totalBytes int64
		var totalCount int
		for _, fi := range infos {
			totalBytes += fi.Size()
			totalCount++
			fmt.Printf("  %-60s  %6d MB   %s\n",
				fi.Name(),
				fi.Size()/(1024*1024),
				fi.ModTime().Format("2006-01-02 15:04"),
			)
		}
		for _, de := range dirs {
			path := filepath.Join(wlcBundlesDir, de.Name())
			sz := dirSize(path)
			totalBytes += sz
			totalCount++
			info, _ := de.Info()
			modTime := ""
			if info != nil {
				modTime = info.ModTime().Format("2006-01-02 15:04")
			}
			fmt.Printf("  %-60s  %6d MB   %s  (extracted)\n",
				de.Name(),
				sz/(1024*1024),
				modTime,
			)
		}
		fmt.Printf("  Total: %d bundle(s), %d MB\n", totalCount, totalBytes/(1024*1024))
	}

	// ── remote nodes ──────────────────────────────────────────────────────
	nodes, _, err := discoverClusterNodes(false)
	if err != nil || len(nodes) == 0 {
		return
	}
	listCmd := fmt.Sprintf("ls -lh %s/bundles/*.tar.gz %s/bundles/*.tar.xz 2>/dev/null || true", wlcBaseDir, wlcBaseDir)
	for _, n := range nodes {
		display := nodeDisplay(n)
		if n.IP == hostname || n.Hostname == hostname {
			continue
		}
		out, _ := exec.Command("ssh", append(sshArgs(), sshTarget(n.IP), listCmd)...).Output()
		lines := strings.TrimSpace(string(out))
		if lines == "" {
			continue // skip nodes with nothing
		}
		fmt.Printf("[%s] %s/bundles:\n", display, wlcBaseDir)
		for _, line := range strings.Split(lines, "\n") {
			if line != "" {
				fmt.Printf("  %s\n", line)
			}
		}
	}
}

func handleRmBundle(name string) {
	// Accept bare filename or full path; always resolve under wlcBundlesDir.
	target := name
	if !strings.Contains(name, "/") {
		target = filepath.Join(wlcBundlesDir, name)
	}
	// Safety: must be inside wlcBundlesDir.
	if !strings.HasPrefix(filepath.Clean(target), filepath.Clean(wlcBundlesDir)+"/") {
		errorf("Path %s is outside %s — refusing to remove", target, wlcBundlesDir)
		os.Exit(1)
	}
	fi, err := os.Stat(target)
	if err != nil {
		errorf("Bundle not found: %s", target)
		os.Exit(1)
	}
	var sz int64
	if fi.IsDir() {
		sz = dirSize(target)
		err = os.RemoveAll(target)
	} else {
		sz = fi.Size()
		err = os.Remove(target)
	}
	if err != nil {
		errorf("Failed to remove %s: %v", target, err)
		os.Exit(1)
	}
	fmt.Printf("Removed %s (%d MB)\n", filepath.Base(target), sz/(1024*1024))
	// If this was a tar bundle, also remove the paired anonymization key file.
	if !fi.IsDir() {
		keyPath := bundleKeyPath(target)
		if _, err := os.Stat(keyPath); err == nil {
			if rerr := os.Remove(keyPath); rerr == nil {
				fmt.Printf("Removed %s\n", filepath.Base(keyPath))
			}
		}
	}
}

func handleCleanBundles() {
	infos, err := listBundleEntries()
	if err != nil {
		errorf("Cannot read %s: %v", wlcBundlesDir, err)
		os.Exit(1)
	}
	dirs, err := listExtractedDirs()
	if err != nil {
		errorf("Cannot read %s: %v", wlcBundlesDir, err)
		os.Exit(1)
	}
	if len(infos) == 0 && len(dirs) == 0 {
		fmt.Printf("No bundles in %s\n", wlcBundlesDir)
	} else {
		var totalBytes int64
		for _, fi := range infos {
			totalBytes += fi.Size()
		}
		for _, de := range dirs {
			totalBytes += dirSize(filepath.Join(wlcBundlesDir, de.Name()))
		}
		fmt.Printf("Removing %d bundle(s) from %s (%d MB total)...\n",
			len(infos)+len(dirs), wlcBundlesDir, totalBytes/(1024*1024))
		for _, fi := range infos {
			path := filepath.Join(wlcBundlesDir, fi.Name())
			if err := os.Remove(path); err != nil {
				errorf("  failed to remove %s: %v", fi.Name(), err)
			} else {
				fmt.Printf("  removed %s (%d MB)\n", fi.Name(), fi.Size()/(1024*1024))
			}
			// Also remove the paired anonymization key file if present.
			keyPath := bundleKeyPath(path)
			if _, statErr := os.Stat(keyPath); statErr == nil {
				if rerr := os.Remove(keyPath); rerr == nil {
					fmt.Printf("  removed %s\n", filepath.Base(keyPath))
				}
			}
		}
		for _, de := range dirs {
			path := filepath.Join(wlcBundlesDir, de.Name())
			sz := dirSize(path)
			if err := os.RemoveAll(path); err != nil {
				errorf("  failed to remove %s: %v", de.Name(), err)
			} else {
				fmt.Printf("  removed %s/ (%d MB)\n", de.Name(), sz/(1024*1024))
			}
		}
	} // end else (local bundles exist)

	// Sweep any orphaned anonymization key files (left behind by older
	// --clean-bundles runs that predated the paired-removal fix, or by
	// manual deletion of a .tar.gz without its key). The paired-removal
	// above already handled keys whose tar still existed; this catches
	// the rest. Runs regardless of whether any bundles were present.
	keyEntries, _ := os.ReadDir(wlcBundlesDir)
	for _, e := range keyEntries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".anonymization-key.json") {
			continue
		}
		path := filepath.Join(wlcBundlesDir, e.Name())
		if err := os.Remove(path); err != nil {
			errorf("  failed to remove %s: %v", e.Name(), err)
		} else {
			fmt.Printf("  removed %s\n", e.Name())
		}
	}

	// Also clean debug log files from the logs/ directory.
	logEntries, err := os.ReadDir(wlcLogsDir)
	if err != nil && !os.IsNotExist(err) {
		errorf("Cannot read %s: %v", wlcLogsDir, err)
		return
	}
	var logCount int
	for _, e := range logEntries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".log") {
			continue
		}
		path := filepath.Join(wlcLogsDir, e.Name())
		if err := os.Remove(path); err != nil {
			errorf("  failed to remove log %s: %v", e.Name(), err)
		} else {
			logCount++
		}
	}
	if logCount > 0 {
		fmt.Printf("Removed %d debug log(s) from %s\n", logCount, wlcLogsDir)
	}

	// ── cluster-wide cleanup ───────────────────────────────────────────────
	// If we can discover cluster nodes, SSH to each and clean up their
	// logs/ and bundles/ as well.
	nodes, _, err := discoverClusterNodes(false)
	if err != nil || len(nodes) == 0 {
		return
	}
	hostname, _ := os.Hostname()
	cleanCmd := fmt.Sprintf("rm -f %s/logs/*.log %s/bundles/*.tar.gz %s/bundles/*.tar.xz %s/bundles/*.anonymization-key.json", wlcBaseDir, wlcBaseDir, wlcBaseDir, wlcBaseDir)
	fmt.Printf("Cleaning remote nodes...\n")
	var remoteCount int
	for _, n := range nodes {
		display := nodeDisplay(n)
		// Skip self — already cleaned above.
		if n.IP == hostname || n.Hostname == hostname {
			continue
		}
		cmd := exec.Command("ssh", append(sshArgs(), sshTarget(n.IP), cleanCmd)...)
		if err := cmd.Run(); err != nil {
			errorf("  [%s] cleanup failed: %v", display, err)
		} else {
			remoteCount++
		}
	}
	fmt.Printf("Cleaned %d remote node(s)\n", remoteCount)
}

func main() {
	// exitCode lets a path report failure after the deferred cleanups (run
	// lock release, anonymization key) have run: this defer is registered
	// first, so it runs last.
	exitCode := 0
	defer func() {
		exiting.Lock() // does not return if exitProcess is at work
		if exitCode != 0 {
			os.Exit(exitCode)
		}
	}()

	// Subcommand routing: must precede flag.Parse() so k8s-specific flags are
	// not seen by the global flag set and --help stays uncluttered.
	if len(os.Args) > 1 && os.Args[1] == "k8s" {
		startSignalHandler()
		exitCode = runK8sMode(os.Args[2:])
		return
	}

	var (
		startTimeStr       = flag.String("start-time", "", "Start of time window (e.g. -2h, -30m, 2026-03-04T10:30, 2026-03-04T10:30:00Z)")
		endTimeStr         = flag.String("end-time", "", "End of time window (default: now)")
		profileStr         = flag.String("profile", ProfileDefault, fmt.Sprintf("Collection profile: %s", strings.Join(validProfiles, "|")))
		outputPath         = flag.String("output", "", "Output .tar.gz path (default: /opt/weka/weka-log-collector/bundles/<name>-weka-logs-<ts>.tar.gz). Use - for stdout.")
		localOnly          = flag.Bool("local", false, "Collect from local host only (no SSH, no cluster query)")
		nodeOnly           = flag.Bool("node-only", false, "Skip cluster-wide weka commands; collect only node-local data (used internally by SSH collection)")
		upload             = flag.Bool("upload", false, "Upload the collected archive to Weka Home (requires 'weka cloud enable')")
		cmdTimeout         = flag.Duration("cmd-timeout", 120*time.Second, "Time limit per command; the command and everything it started are stopped")
		statsTimeout       = flag.Duration("stats-timeout", 5*time.Minute, "Timeout per weka stats command (stats queries can be slow on large clusters)")
		noStats            = flag.Bool("no-stats", false, "Skip weka stats commands (useful on large or heavily loaded clusters)")
		noShellHistoryFlag = flag.Bool("no-shell-history", false, "Skip collecting /root/.bash_history from nodes (history may contain credentials or tokens)")
		clusterWorkers     = flag.Int("cluster-cmd-workers", 8, "Max parallel non-stats cluster-wide commands (weka stats are always capped at 2 regardless)")
		extraCommands      = flag.Bool("extra-commands", false, fmt.Sprintf("Run extra commands from %s and include output in the archive", extraCommandsFile))
		ver                = flag.Bool("version", false, "Print version and exit")
		completion         = flag.Bool("completion", false, "Print bash completion script to stdout (source with: source <(./weka-log-collector --completion))")
		listBundles        = flag.Bool("list-bundles", false, fmt.Sprintf("List bundles in %s", wlcBundlesDir))
		rmBundle           = flag.String("rm-bundle", "", fmt.Sprintf("Remove a specific bundle from %s (filename or full path)", wlcBundlesDir))
		cleanBundles       = flag.Bool("clean-bundles", false, fmt.Sprintf("Remove all bundles from %s", wlcBundlesDir))
		uploadFile         = flag.String("upload-file", "", fmt.Sprintf("Upload a specific file to Weka Home (must be under %s, ≤50 MB, .tar.gz/.tar.xz/.log/.txt/.json/.out)", wlcBaseDir))
		uploadSessionID    = flag.Int64("upload-session-id", 0, "Internal: shared session ID for wlc: symlink grouping across cluster nodes")
		compression        = flag.String("compression", "gzip", "Compression format: gzip|xz (xz requires the xz binary on PATH)")
		anonymize          = flag.Bool("anonymize", false, "Replace identifying values (hostnames, IPs, MACs, cluster name, AD domain) with placeholders. Mapping written next to the bundle as <bundle>.anonymization-key.json (kept by the customer; not in the archive).")
		anonymizeKey       = flag.String("anonymize-key", "", "Override path for the anonymization mapping JSON (default: alongside the bundle)")
		force              = flag.Bool("force", false, "Override the run lock (use only when an earlier run is known to be hung)")
		collectTracesFlag  = flag.Bool("collect-traces", false, "Collect traces via trace_extractor (WEKA v5.x+ only; requires --start-time; window capped at 1 hour)")
		traceExtractorPath = flag.String("trace-extractor-path", "", "Path to trace_extractor binary (default: auto-discover alongside wlc binary or in PATH)")
		traceTimeoutFlag   = flag.Duration("trace-timeout", defaultTraceTimeout, "Maximum run time of trace_extractor on each node (e.g. 10m, 30m)")
		stopOnStdinEOF     = flag.Bool("stop-on-stdin-eof", false, "Internal: stop the run when stdin is closed (set by the orchestrator, which holds it open)")
		traceSkipFlag      = flag.String("trace-skip-reason", "", "Internal: why this node collects no traces (set by the orchestrator when trace_extractor could not be deployed)")
	)
	var hosts multiStringFlag
	var containerIDs multiIntFlag
	var containerNamesFlag multiStringFlag
	var traceFilterFlags multiStringFlag
	withClients := flag.Bool("clients", false, "Include client nodes in cluster collection (default: backends only)")
	clientsOnly := flag.Bool("clients-only", false, "Collect from client nodes only (skip backends)")
	flag.BoolVar(&verbose, "verbose", false, "Print detailed progress for every file and command")
	flag.Var(&hosts, "host", "Collect only from these hosts (repeatable; accepts hostname or any IP; default: all cluster backends)")
	flag.StringVar(&sshUserOverride, "ssh-user", "", "Username for SSH connections to cluster nodes (default: current OS user)")
	flag.Var(&containerIDs, "container-id", "Collect from specific container IDs only (comma-separated or repeatable; e.g. --container-id 0,1 or --container-id 0 --container-id 1)")
	flag.Var(&containerNamesFlag, "container-name", "Internal: restrict /opt/weka/logs/ collection to these container names (set by orchestrator when --container-id is used)")
	flag.Var(&traceFilterFlags, "trace-filter", `Filter expression for trace_extractor (repeatable; e.g. --trace-filter "container=drives0 and slot=7"); default when --collect-traces is set: --all`)
	flag.Usage = usageFunc
	flag.Parse()

	if args := flag.Args(); len(args) > 0 {
		fmt.Fprintf(os.Stderr, "error: unexpected argument(s): %s\n", strings.Join(args, ", "))
		fmt.Fprintf(os.Stderr, "       (flags require -- prefix, e.g. --profile %s)\n", args[0])
		os.Exit(1)
	}

	switch *compression {
	case "gzip", "xz":
	default:
		fmt.Fprintf(os.Stderr, "error: unknown --compression %q (valid: gzip, xz)\n", *compression)
		os.Exit(1)
	}

	if *clusterWorkers < 1 || *clusterWorkers > 16 {
		fmt.Fprintf(os.Stderr, "error: --cluster-cmd-workers must be between 1 and 16\n")
		os.Exit(1)
	}
	clusterCmdWorkers = *clusterWorkers
	noShellHistory = *noShellHistoryFlag

	if *ver {
		fmt.Printf("weka-log-collector %s\n", version)
		return
	}

	if *completion {
		os.Stdout.WriteString(bashCompletionScript) //nolint
		// Also install to /etc/bash_completion.d/ so future sessions load it
		// automatically without needing to re-source.
		const sysComp = "/etc/bash_completion.d/weka-log-collector"
		if err := os.WriteFile(sysComp, []byte(bashCompletionScript), 0644); err == nil {
			fmt.Fprintf(os.Stderr, "Completion installed to %s — active in new sessions\n", sysComp)
			fmt.Fprintln(os.Stderr, "For this session: source <(./weka-log-collector --completion)")
		}
		return
	}

	if *listBundles || *cleanBundles {
		// Ctrl-C also has to stop the weka commands. "| head" ends these two
		// as usual, without a message.
		startSignalHandler()
		signal.Reset(syscall.SIGPIPE)
	}

	if *listBundles {
		handleListBundles()
		return
	}

	if *rmBundle != "" {
		handleRmBundle(*rmBundle)
		return
	}

	if *cleanBundles {
		handleCleanBundles()
		return
	}

	if *uploadFile != "" {
		abs, err := validateUploadFile(*uploadFile)
		if err != nil {
			errorf("--upload-file: %v", err)
			os.Exit(1)
		}
		startSignalHandler()
		if err := uploadBundle(abs, 0); err != nil {
			errorf("Upload failed: %v", err)
			exitProcess(1)
		}
		return
	}

	// From here on an interrupt or termination stops the commands of the run
	// and removes its temporary files, see exitProcess.
	startSignalHandler()
	if *stopOnStdinEOF {
		go watchStdin()
	}

	// ── acquire run lock ─────────────────────────────────────────────────
	// Prevents two concurrent collections on the same node from colliding on
	// remote SSH state, disk-space checks, and signal-handler cleanups. The
	// lock is released on normal exit (defer) and by exitProcess.
	//
	// Skipped for --node-only invocations: those are SSH-launched sub-tasks
	// of an orchestrator that already holds its own lock. Acquiring here too
	// would deadlock whenever the orchestrator is itself a cluster member
	// (the common case) — the orchestrator's lock would block its own
	// --node-only run on the same host.
	if !*nodeOnly {
		if err := acquireRunLock(*force); err != nil {
			errorf("%v", err)
			os.Exit(1)
		}
		defer releaseRunLock()
		addExitCleanup(releaseRunLock)
	}

	// ── open debug log file ───────────────────────────────────────────────
	// Skip when output is stdout (--output -): this is a remote node collection
	// invoked by the orchestrator via SSH. The orchestrator has its own debug log;
	// creating one on the remote node too would leave stale files and confuse users
	// on nodes that are also the orchestrator.
	if *outputPath != "-" {
		_ = os.MkdirAll(wlcLogsDir, 0755)
		logPath := filepath.Join(wlcLogsDir, fmt.Sprintf("weka-log-collector-%s.log", time.Now().Format("2006-01-02T15-04-05")))
		if lf, err := createPrivate(logPath); err == nil {
			debugLog = lf
			defer lf.Close()
			fmt.Fprintf(os.Stderr, "Debug log: %s\n", logPath)
		} else {
			fmt.Fprintf(os.Stderr, "[WARN] could not open debug log %s: %v\n", logPath, err)
		}
	}

	restrictOwnFolders(os.Geteuid(), wlcBundlesDir, wlcLogsDir)

	// ── validate profile ──────────────────────────────────────────────────
	validProfile := false
	for _, p := range validProfiles {
		if *profileStr == p {
			validProfile = true
			break
		}
	}
	if !validProfile {
		errorf("unknown profile %q. Valid profiles: %s", *profileStr, strings.Join(validProfiles, ", "))
		exitProcess(1)
	}

	// ── parse time window ─────────────────────────────────────────────────
	var from, to time.Time
	if *startTimeStr != "" {
		t, err := parseInputTime(*startTimeStr)
		if err != nil {
			errorf("--start-time: %v", err)
			exitProcess(1)
		}
		from = t
	}
	if *endTimeStr != "" {
		t, err := parseInputTime(*endTimeStr)
		if err != nil {
			errorf("--end-time: %v", err)
			exitProcess(1)
		}
		to = t
	}
	if !from.IsZero() && !to.IsZero() && to.Before(from) {
		errorf("--end-time (%s) is before --start-time (%s)", to.Format(time.RFC3339), from.Format(time.RFC3339))
		exitProcess(1)
	}

	// ── validate trace collection window and resolve binary ───────────────
	if err := validateTraceTimeout(*traceTimeoutFlag); err != nil {
		errorf("%v", err)
		exitProcess(1)
	}
	traceTimeout = *traceTimeoutFlag
	if *collectTracesFlag {
		if from.IsZero() {
			// No explicit --start-time: default window (8h) is too large for traces.
			traceSkipReason = "no --start-time given (traces need an explicit window of at most 1 hour)"
			warnf("--collect-traces skipped: requires an explicit --start-time (max 1 hour).")
			logf("      Traces are targeted; use e.g. --start-time -30m --collect-traces")
			*collectTracesFlag = false
		} else {
			effectiveTo := to
			if effectiveTo.IsZero() {
				effectiveTo = time.Now()
			}
			// One minute of tolerance: "--start-time -1h" resolves to a window
			// a few microseconds over 60 minutes by the time it is checked.
			if effectiveTo.Sub(from) > traceMaxWindow+traceWindowTolerance {
				traceSkipReason = fmt.Sprintf("time window is %.0f minutes (max: 60 minutes)", effectiveTo.Sub(from).Minutes())
				warnf("--collect-traces skipped: time window is %.0f minutes (max: 60 minutes).",
					effectiveTo.Sub(from).Minutes())
				logf("      Narrow the window with --start-time / --end-time to at most 1 hour.")
				*collectTracesFlag = false
			} else {
				// The extractor runs after log collection. Without an end
				// time (--local) it would otherwise take "now" at that point
				// and the window would grow past the cap by the collection
				// time; fix the end where the cap was checked.
				traceWindowEnd = effectiveTo
			}
		}
	}
	if *traceSkipFlag != "" && !*collectTracesFlag {
		traceSkipReason = *traceSkipFlag
	}
	if *collectTracesFlag {
		collectTraces = true
		traceFilters = []string(traceFilterFlags)
		for _, f := range traceFilters {
			if strings.Contains(f, "&") {
				errorf("--trace-filter: use 'and' instead of '&' in filter expressions (e.g. \"container=drives0 and slot=1\")")
				exitProcess(1)
			}
		}
		var err error
		resolvedTraceExtractorPath, err = findTraceExtractor(*traceExtractorPath)
		if err != nil && *nodeOnly {
			// Sub-invocation on a remote node: keep the node's logs and record
			// why traces are missing instead of losing the whole host.
			traceSkipReason = fmt.Sprintf("trace_extractor not usable on this node: %v", err)
			warnf("--collect-traces skipped: %s", traceSkipReason)
			collectTraces = false
			resolvedTraceExtractorPath = ""
		} else if err != nil {
			errorf("--collect-traces: %v", err)
			exitProcess(1)
		}
		// The orchestrating node runs the extractor directly (remote nodes get
		// chmod +x in the ssh command). If it is not executable, run a copy.
		if resolvedTraceExtractorPath != "" {
			var p string
			var cleanup func()
			var err error
			step(func() {
				if p, cleanup, err = executableTraceExtractor(resolvedTraceExtractorPath); err == nil {
					addExitCleanup(cleanup)
				}
			})
			if err != nil {
				errorf("--collect-traces: %s: %v", resolvedTraceExtractorPath, err)
				exitCode = 1
				return
			}
			defer cleanup()
			traceExtractorSource = resolvedTraceExtractorPath
			if p != resolvedTraceExtractorPath {
				logf("Traces:   %s is not executable; running a copy (%s)", resolvedTraceExtractorPath, p)
			}
			resolvedTraceExtractorPath = p
		}
	}

	// ── default time window ───────────────────────────────────────────────
	// Default to the last 8 hours when no --start-time was specified, regardless
	// of profile. For longer windows pass --start-time -24h, -7d, etc. The window
	// scopes journalctl, weka stats (perf profile), and rotated log files (by mtime).
	defaultWindow := from.IsZero()
	if defaultWindow {
		// Anchor the default 8h window at --end-time when only that is given.
		base := time.Now()
		if !to.IsZero() {
			base = to
		}
		from = base.Add(-8 * time.Hour)
	}
	// Cluster mode: fix the end of the window once, here, so every host and
	// the cluster-wide commands use the same bounds. Without this each remote
	// node resolved "now" itself, minutes apart (and could then reject the
	// trace window as too long).
	if to.IsZero() && !*localOnly {
		to = time.Now()
	}
	// A --start-time in the future leaves an empty window, in every mode (a
	// --local run has no end set yet; its end is "now"). Stop here instead of
	// collecting nothing or deploying to every host only to have each reject it.
	if windowIsEmpty(from, to, time.Now()) {
		end := to
		if end.IsZero() {
			end = time.Now()
		}
		errorf("The time window is empty: start %s is after end %s.", from.Format(time.RFC3339), end.Format(time.RFC3339))
		errorf("Times without a zone are read in this host's local time zone (%s); use e.g. 2026-03-04T10:30:00Z for UTC.", from.Format("MST"))
		exitCode = 1
		return
	}

	// ── build anonymizer (must happen before output path / archive root are
	// computed so the cluster name in the filename is masked too) ──────────
	globalAnonymizer = buildAnonymizer(*anonymize)

	// ── determine output path ─────────────────────────────────────────────
	toStdout := *outputPath == "-"
	outPath := *outputPath
	if !toStdout {
		clusterName := getClusterName()
		if globalAnonymizer.enabled {
			clusterName = "weka-cluster"
		}
		ts := time.Now().Format("2006-01-02T15-04-05")
		anonSuffix := ""
		if globalAnonymizer.enabled {
			anonSuffix = "-anon"
		}
		archiveName := fmt.Sprintf("%s-weka-logs-%s%s%s", clusterName, ts, anonSuffix, archiveExt(*compression))
		if outPath == "" {
			_ = os.MkdirAll(wlcBundlesDir, 0755)
			outPath = filepath.Join(wlcBundlesDir, archiveName)
		} else if info, err := os.Stat(outPath); err == nil && info.IsDir() {
			// User gave a directory — place the archive inside it
			outPath = filepath.Join(outPath, archiveName)
		}
	}

	// ── compute anonymization key file path (next to bundle, never inside) ──
	keyPath := *anonymizeKey
	if globalAnonymizer.enabled && keyPath == "" {
		if toStdout {
			keyPath = filepath.Join(wlcBundlesDir, fmt.Sprintf("anonymization-key-%s.json", time.Now().Format("2006-01-02T15-04-05")))
		} else {
			keyPath = strings.TrimSuffix(strings.TrimSuffix(outPath, ".tar.gz"), ".tar.xz") + ".anonymization-key.json"
		}
	}

	// Runs last, when an uploaded bundle is already removed. A node of a
	// cluster run has nobody to tell.
	if !toStdout && !*nodeOnly {
		defer func() { logOwnerHint(outPath) }()
	}

	// ── print collection plan ─────────────────────────────────────────────
	logf("weka-log-collector %s", version)
	logf("Profile:  %s", *profileStr)
	if !from.IsZero() {
		if defaultWindow {
			logf("From:     %s  (default: last 8h — pass --start-time -24h, -7d, etc. for longer)", from.Format(time.RFC3339))
		} else {
			logf("From:     %s", from.Format(time.RFC3339))
		}
	} else {
		logf("From:     (no lower bound)")
	}
	if !to.IsZero() {
		logf("To:       %s", to.Format(time.RFC3339))
	} else {
		logf("To:       now")
	}
	if !toStdout {
		logf("Output:   %s", outPath)
	} else {
		logf("Output:   <stdout>")
	}
	if globalAnonymizer.enabled {
		logf("Anonymize: ON  (mapping → %s)", keyPath)
	}
	if collectTraces {
		filterDesc := "--all"
		if len(traceFilters) > 0 {
			filterDesc = strings.Join(traceFilters, " OR ")
		}
		logf("Traces:   %s  (filter: %s)", resolvedTraceExtractorPath, filterDesc)
	}

	// ── write anonymization mapping after collection completes ───────────
	defer func() {
		if !globalAnonymizer.enabled {
			return
		}
		if err := globalAnonymizer.writeKey(keyPath); err != nil {
			errorf("Could not write anonymization mapping: %v", err)
			exitCode = 1
			return
		}
		logf("\nAnonymization mapping → %s", keyPath)
		logf("Keep this file at your site — it's needed to decode anonymized values when troubleshooting.")
	}()

	// ── pre-discover for cluster mode (cache result for later use) ───────
	noteDownHosts := func(down []clusterNode) {
		if *clientsOnly {
			down = filterClientNodes(down)
		}
		skippedDownHosts = nil
		for _, n := range filterNodesByContainerID(down, []int(containerIDs)) {
			skippedDownHosts = append(skippedDownHosts, nodeDisplay(n))
		}
	}
	var preDiscoveredHosts []string
	var preDiscoveredDisplayMap map[string]string
	if !*localOnly && !toStdout {
		if len(hosts) == 0 {
			if nodes, down, err := discoverClusterNodes(*withClients || *clientsOnly); err == nil {
				noteDownHosts(down)
				if *clientsOnly {
					nodes = filterClientNodes(nodes)
				}
				if len(containerIDs) > 0 {
					nodes = filterNodesByContainerID(nodes, []int(containerIDs))
				}
				preDiscoveredHosts = nodeIPs(nodes)
				preDiscoveredDisplayMap = make(map[string]string, len(nodes))
				for _, n := range nodes {
					preDiscoveredDisplayMap[n.IP] = nodeDisplay(n)
				}
			}
			// If discovery fails here the cluster section will retry and error.
		}
	}

	// ── space check (skip for stdout) ─────────────────────────────────────
	if !toStdout {
		outputDir := filepath.Dir(outPath)
		di, err := checkDiskSpace(outputDir)
		if err != nil {
			errorf("disk space check failed for %s: %v", outputDir, err)
			errorf("Tip: use --output to write to a different location (e.g. --output /data/weka-logs.tar.gz)")
			exitProcess(1)
		}
		logf("Disk:     %d MB available on %s", di.AvailMB, di.Path)
		if di.AvailMB < minFreeSpaceMB {
			errorf("Not enough free space on %s: only %d MB available, need at least %d MB.",
				di.Path, di.AvailMB, minFreeSpaceMB)
			errorf("Tip: use --output /path/on/bigger/disk to write to a different filesystem.")
			errorf("     Or free up space on %s first.", di.Path)
			exitProcess(1)
		}
	}

	// The archives of all hosts pass through the temp dir, also with --output -.
	if !*localOnly && (!*upload || toStdout) {
		if low := lowTempSpace(); low != "" {
			errorf("Not enough free space: %s, need at least %d MB.", low, minFreeSpaceMB)
			errorf("Tip: free up space there, or set TMPDIR to a directory on another disk (with sudo: sudo TMPDIR=/path weka-log-collector ...).")
			exitProcess(1)
		}
	}

	// ── resolve container names from IDs (for log scoping) ───────────────
	// When --container-id is given, resolve IDs to names (e.g. 36 → drives0)
	// so remote nodes only collect /opt/weka/logs/<name>/ for those containers.
	// --container-name is an internal flag set by the orchestrator; honour it
	// directly when running as a remote node (--local --node-only).
	containerNames := splitCommaList([]string(containerNamesFlag))
	if len(containerNames) == 0 && len(containerIDs) > 0 {
		nameMap := resolveContainerNames([]int(containerIDs))
		for _, id := range containerIDs {
			if name, ok := nameMap[id]; ok {
				containerNames = append(containerNames, name)
			}
		}
		if len(containerNames) > 0 {
			logf("Container IDs %v resolve to: %s", []int(containerIDs), strings.Join(containerNames, ", "))
		}
	}

	// ── load extra commands (orchestrator only) ───────────────────────────
	var extraCmds []CommandSpec
	if *extraCommands {
		allBuiltin := append(append(append([]CommandSpec{}, defaultCommands...), buildWindowedDefaultCmds(from, to)...), buildProfileCommands(*profileStr, from, to)...)
		extraCmds = loadExtraCommands(allBuiltin)
		if len(extraCmds) > 0 {
			logf("Extra commands: %d loaded from %s", len(extraCmds), extraCommandsFile)
		} else {
			logf("Extra commands: none to run (file empty or all duplicates)")
		}
	}

	// ── single local collection ───────────────────────────────────────────
	if *localOnly {
		localStart := time.Now()
		phase("Local collection")
		if *nodeOnly && *upload && !toStdout {
			// Nobody looks for the bundle on this node after an interrupt.
			addExitCleanup(func() { os.Remove(outPath) })
		}
		if err := writeArchive(outPath, toStdout, *profileStr, from, to, *cmdTimeout, *statsTimeout, *noStats, *nodeOnly, containerNames, nil, extraCmds, *compression); err != nil {
			exitCode = 1
			if *nodeOnly && *upload && !toStdout {
				// Nobody looks for it on this node, and the disk is full.
				os.Remove(outPath)
				logf("Removed %s", outPath)
			}
			return
		}
		if !toStdout {
			elapsed := time.Since(localStart).Round(time.Second)
			logf("Collection complete → %s  (took %s)", outPath, elapsed)
		}
		if *upload && !toStdout {
			if err := uploadBundle(outPath, *uploadSessionID); err != nil {
				errorf("Upload failed: %v", err)
				// Non-zero so an orchestrating run sees the failure (and keeps
				// the bundle) instead of counting this node as uploaded.
				exitCode = 1
			} else {
				os.Remove(outPath) // uploaded; no need to keep local copy
			}
		}
		return
	}

	// ── cluster collection ────────────────────────────────────────────────
	collectionStart := time.Now()
	phase("Discovering cluster hosts")
	clusterHosts := []string(hosts)
	nodeDisplayMap := map[string]string{} // ip → "hostname (ip)" for log output
	warnDownHosts := func() {
		if text := downHostsText(); text != "" {
			warnf("Not collected: %s. To collect one anyway, use --host <ip>.", text)
			vlogf("hosts without a container that is UP: %s", strings.Join(skippedDownHosts, ", "))
		}
	}
	if len(clusterHosts) == 0 {
		if len(preDiscoveredHosts) > 0 {
			warnDownHosts()
			// Reuse result from early discovery (already filtered by --container-id)
			clusterHosts = preDiscoveredHosts
			nodeDisplayMap = preDiscoveredDisplayMap
			if len(containerIDs) > 0 {
				logf("Filtered to %d node(s) matching --container-id %v", len(clusterHosts), []int(containerIDs))
			}
			displays := make([]string, len(clusterHosts))
			for i, ip := range clusterHosts {
				if d := nodeDisplayMap[ip]; d != "" {
					displays[i] = d
				} else {
					displays[i] = ip
				}
			}
			logf("Discovered %d cluster host(s): %s", len(clusterHosts), strings.Join(displays, ", "))
		} else {
			nodes, down, err := discoverClusterNodes(*withClients || *clientsOnly)
			if err != nil {
				warnf("Could not discover cluster hosts: %v", err)
				warnf("Falling back to local-only collection. Use --host to specify hosts manually.")
				clusterFallbackReason = err.Error()
				exitCode = 1 // not what was asked for
				if err := writeArchive(outPath, toStdout, *profileStr, from, to, *cmdTimeout, *statsTimeout, *noStats, false, containerNames, nil, extraCmds, *compression); err != nil {
					return
				}
				if *upload && !toStdout {
					if err := uploadBundle(outPath, 0); err != nil {
						errorf("Upload failed: %v", err)
					} else {
						os.Remove(outPath)
					}
				}
				return
			}
			noteDownHosts(down)
			warnDownHosts()
			if *clientsOnly {
				nodes = filterClientNodes(nodes)
				if len(nodes) == 0 {
					errorf("No client nodes found in cluster. Are there any Weka client containers?")
					exitProcess(1)
				}
				logf("Filtered to %d client node(s)", len(nodes))
			}
			if len(containerIDs) > 0 {
				nodes = filterNodesByContainerID(nodes, []int(containerIDs))
				if len(nodes) == 0 {
					errorf("No nodes found matching --container-id %v", []int(containerIDs))
					exitProcess(1)
				}
				logf("Filtered to %d node(s) matching --container-id %v", len(nodes), []int(containerIDs))
			}
			clusterHosts = nodeIPs(nodes)
			displays := make([]string, len(nodes))
			for i, n := range nodes {
				displays[i] = nodeDisplay(n)
				nodeDisplayMap[n.IP] = nodeDisplay(n)
			}
			logf("Discovered %d cluster host(s): %s", len(nodes), strings.Join(displays, ", "))
		}
	} else {
		logf("Collecting from %d specified host(s): %s", len(clusterHosts), strings.Join(clusterHosts, ", "))
	}

	// Inform the user about stats throttling on large clusters so the slower stats
	// phase doesn't look like a hang.
	if len(clusterHosts) >= 50 && profileEnabled(*profileStr, ProfilePerf) {
		logf("  [cluster] large cluster (%d nodes) with perf profile: weka stats will run %d at a time "+
			"to protect the management plane (non-stats commands run at full speed).",
			len(clusterHosts), statsWorkers)
	}

	// Resolve the running binary path for self-deploy to remote hosts.
	selfPath, err := os.Executable()
	if err != nil {
		errorf("Could not determine executable path: %v", err)
		exitProcess(1)
	}
	// If the run is stopped, no collector may keep running on the hosts.
	addExitCleanup(cleanRemoteHosts)

	// ── per-node space pre-check ──────────────────────────────────────────
	// Check available space on every cluster node in parallel before collection
	// starts. Default path is wlcBundlesDir; if --output was explicitly set,
	// check that path's filesystem (upload mode writes per-node bundles there).
	{
		// Default: always check /opt/weka — present on every Weka node and the
		// filesystem that matters for bundle storage. Custom --output: check
		// the specified path's filesystem directly (walk up if not yet created).
		remoteSpaceCheckPath := "/opt/weka"
		if *outputPath != "" {
			remoteSpaceCheckPath = filepath.Dir(outPath)
		}

		type nodeSpaceResult struct {
			display string
			di      diskInfo
			err     error
		}
		var spaceResults []nodeSpaceResult
		var spaceMu sync.Mutex
		var spaceWg sync.WaitGroup

		for _, host := range clusterHosts {
			host := host
			spaceWg.Add(1)
			go func() {
				defer spaceWg.Done()
				display := nodeDisplayMap[host]
				if display == "" {
					display = host
				}
				var di diskInfo
				var err error
				if isLocalIP(host) {
					di, err = checkDiskSpace(remoteSpaceCheckPath)
				} else {
					di, err = checkRemoteDiskSpace(sshTarget(host), remoteSpaceCheckPath)
				}
				spaceMu.Lock()
				spaceResults = append(spaceResults, nodeSpaceResult{display, di, err})
				spaceMu.Unlock()
			}()
		}
		spaceWg.Wait()

		sort.Slice(spaceResults, func(i, j int) bool {
			return spaceResults[i].display < spaceResults[j].display
		})

		logf("Disk space on cluster nodes (%s):", remoteSpaceCheckPath)
		var lowSpaceNodes []string
		for _, r := range spaceResults {
			if r.err != nil {
				logf("  %-35s  check failed: %v", r.display, r.err)
			} else {
				marker := ""
				if r.di.AvailMB < minFreeSpaceMB {
					marker = "  ← LOW"
					lowSpaceNodes = append(lowSpaceNodes, r.display)
				}
				logf("  %-35s  %6d MB on %s%s", r.display, r.di.AvailMB, r.di.Path, marker)
			}
		}
		if len(lowSpaceNodes) > 0 {
			warnf("Low disk space on %d node(s): %s", len(lowSpaceNodes), strings.Join(lowSpaceNodes, ", "))
			warnf("Collection may fail on these nodes. Free up space on %s or use --output to redirect.", remoteSpaceCheckPath)
		}
	}

	if *upload && !toStdout {
		// ── distributed upload ────────────────────────────────────────────────
		// Each node independently collects and uploads its own archive in parallel.
		// The orchestrator runs full local collection (cluster-wide commands included);
		// remote nodes run --local --node-only --upload via SSH.
		// No central archive is written — uploads complete faster and avoid a
		// single-node bandwidth bottleneck.
		phase("Uploading from cluster nodes (distributed)")

		// Fail fast if Weka Home is unreachable from the orchestrator.
		if _, err := checkCloudEnabled(); err != nil {
			errorf("Cannot upload: %v", err)
			exitProcess(1)
		}

		// Single session ID shared by all nodes so Weka Home groups their
		// archives under one session entry instead of one entry per node.
		// If the user supplied --upload-session-id (remote node invoked by
		// orchestrator), use that; otherwise generate a fresh one.
		sharedSessionID := *uploadSessionID
		if sharedSessionID == 0 {
			sharedSessionID = time.Now().UnixNano()
		}

		type nodeUploadResult struct {
			display string
			err     error
		}
		var mu sync.Mutex
		var wg sync.WaitGroup
		var allResults []nodeUploadResult

		// Orchestrator: full local collection (cluster-wide commands) + upload.
		wg.Add(1)
		go func() {
			defer wg.Done()
			logf("  [local] collecting (cluster-wide commands + node-local data)...")
			err := writeArchive(outPath, false, *profileStr, from, to, *cmdTimeout, *statsTimeout, *noStats, false, containerNames, nil, extraCmds, *compression)
			incomplete := err != nil
			if !incomplete {
				logf("  [local] uploading to Weka Home...")
				err = uploadBundle(outPath, sharedSessionID)
				if err == nil {
					os.Remove(outPath) // uploaded; no need to keep local copy
				} else {
					errorf("[local] upload failed: %v", err)
				}
			}
			mu.Lock()
			if incomplete {
				exitCode = 1
			}
			allResults = append(allResults, nodeUploadResult{"local", err})
			mu.Unlock()
		}()

		// Remote nodes: exclude local IPs (orchestrator already handled above),
		// then SSH to each with --local --node-only --upload.
		var remoteHosts []string
		for _, h := range clusterHosts {
			if !isLocalIP(h) {
				remoteHosts = append(remoteHosts, h)
			}
		}
		if len(remoteHosts) > 0 {
			// Pre-flight: probe one host before committing to the full deploy
			// cycle. Fail fast if SSH access is unavailable — no point queuing
			// 30-second timeouts per host or showing errors after local upload.
			displayOf := func(host string) string {
				if d := nodeDisplayMap[host]; d != "" {
					return d
				}
				return host
			}
			if err := probeSSHAccess(remoteHosts[0]); err != nil {
				first := displayOf(remoteHosts[0])
				warnf("SSH access check failed on %s (%s) — skipping distributed collection.\n  Only this node's data will be collected.\n  Fix: ensure passwordless SSH is configured from this node to all cluster nodes, then re-run.", first, err)
				mu.Lock()
				for _, h := range remoteHosts {
					allResults = append(allResults, nodeUploadResult{displayOf(h), fmt.Errorf("not tried, no SSH access to %s", first)})
				}
				mu.Unlock()
			} else {
				wg.Add(1)
				go func() {
					defer wg.Done()
					remoteResults := uploadCluster(remoteHosts, nodeDisplayMap, selfPath, *profileStr, from, to, *cmdTimeout, 10, containerNames, sharedSessionID, *compression)
					mu.Lock()
					for _, r := range remoteResults {
						allResults = append(allResults, nodeUploadResult{displayOf(r.Host), r.Err})
					}
					mu.Unlock()
				}()
			}
		}

		wg.Wait()

		var succeeded, failed int
		var failedDisplays []string
		for _, r := range allResults {
			if r.err != nil {
				failed++
				failedDisplays = append(failedDisplays, r.display)
			} else {
				succeeded++
			}
		}
		elapsed := time.Since(collectionStart).Round(time.Second)
		logf("\nCluster upload complete  —  Duration: %s", elapsed)
		logf("  Nodes:    %d total, %d uploaded, %d failed", len(allResults), succeeded, failed)
		if traceSkipReason != "" {
			logf("  Traces:   skipped: %s", traceSkipReason)
		}
		if len(failedDisplays) > 0 {
			logf("  Failed:   %s", strings.Join(failedDisplays, ", "))
			logf("  Tip: check SSH access and 'weka cloud status' on failed nodes.")
		}
		if text := downHostsText(); text != "" {
			warnf("  Not collected: %s", text)
		}
		if succeeded == 0 {
			exitCode = 1
		}
		return
	}

	// Non-upload path: collect all nodes, merge into single central archive.
	phase("Collecting from cluster hosts")
	results := collectCluster(clusterHosts, nodeDisplayMap, selfPath, *profileStr, from, to, *cmdTimeout, 10, containerNames)
	stopIfInterrupted()
	phase("Writing archive")
	if merged, err := writeMergedArchive(outPath, toStdout, results, *profileStr, from, to, *cmdTimeout, *statsTimeout, *noStats, collectionStart, extraCmds, *compression); merged == 0 || err != nil {
		exitCode = 1
	}
}

// collectCluster deploys the binary to all hosts first, then fans out collection
// in parallel (up to workers at a time). Logs each host's result atomically with
// a [done/total] progress counter so output stays readable on large clusters.
func collectCluster(hosts []string, displayNames map[string]string, selfPath, profile string, from, to time.Time, cmdTimeout time.Duration, workers int, containerNames []string) []HostResult {
	if len(hosts) == 0 {
		errorf("There is no host to collect from.")
		return nil
	}
	// ── phase 1: deploy binary to all hosts ───────────────────────────────
	phase("Deploying binary to cluster hosts")
	deployed, deployFailed := deployAll(hosts, displayNames, selfPath)
	failures := deployFailureResults(hosts, deployFailed)
	if len(deployed) == 0 {
		errorf("Deploy failed on all hosts — nothing to collect.")
		return failures
	}
	if len(deployed) < len(hosts) {
		logf("  Deploy: %d/%d succeeded — collecting from reachable nodes only", len(deployed), len(hosts))
	}

	// ── phase 2: collect from successfully deployed hosts ─────────────────
	total := len(deployed)
	sem := make(chan struct{}, workers)
	var mu sync.Mutex
	var results []HostResult
	var done int
	var wg sync.WaitGroup

	for _, host := range deployed {
		host := host
		display := displayNames[host]
		if display == "" {
			display = host
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			logf("  [%s] collecting...", display)
			r := collectFromHost(host, display, selfPath, profile, from, to, cmdTimeout, containerNames)
			mu.Lock()
			done++
			n := done
			results = append(results, r)
			mu.Unlock()
			if r.Err != nil {
				errorf("  [%s] failed [%d/%d]: %v", display, n, total, r.Err)
			} else if info, err := os.Stat(r.TempFile); err == nil {
				logf("  [%s] collected %d KB  [%d/%d]", display, info.Size()/1024, n, total)
			}
		}()
	}
	wg.Wait()
	cleanRemoteHosts() // those whose ssh session broke
	return append(results, failures...)
}

// uploadFromHost runs collection + upload on a remote host (binary already deployed
// by deployAll). The remote node collects its own logs, uploads to Weka Home via its
// local uploader, and cleans up the local archive. The caller handles start/completion logs.
// It returns the node's own "Traces:" summary line (empty when traces were
// not collected), since in --upload mode no merged summary is written.
func uploadFromHost(host, displayName, selfPath, profile string, from, to time.Time, cmdTimeout time.Duration, containerNames []string, sessionID int64, compression string) (string, error) {
	if displayName == "" {
		displayName = host
	}
	sshTarget := sshTarget(host)
	remoteBin := remoteBinPath()

	defer activeRemoteHosts.Delete(host)
	sshTimeout, remoteShellCmd := uploadRemoteCommand(host, remoteBin, profile, from, to, containerNames, sessionID, compression, cmdTimeout)

	stderr, err := runOnNode(host, remoteShellCmd, sshTimeout, nil)
	if err != nil {
		// The full node output goes to the debug log (and --verbose); the
		// returned error keeps only the cause.
		vlogf("[%s] remote output:\n%s", host, stderr)
		return "", err
	}
	_, _ = sshOutput("ssh", append(sshArgs(), sshTarget, remoteUploadCleanupCommand())...)
	return remoteTraceLine(stderr), nil
}

// remoteUploadCleanupCommand removes a node's debug logs after a successful
// upload; they are already inside the uploaded bundle. The node removes that
// bundle itself, and bundles from earlier runs are not ours to delete.
func remoteUploadCleanupCommand() string {
	return maybeRemoteSudoShell("rm -f " + wlcBaseDir + "/logs/*.log")
}

// remoteTraceLine returns the status part of a node's end-of-run
// "  Traces:   <status>" line from its stderr, or "".
func remoteTraceLine(stderr string) string {
	line := ""
	for _, l := range strings.Split(stderr, "\n") {
		if strings.HasPrefix(l, "  Traces:") {
			line = strings.TrimSpace(strings.TrimPrefix(l, "  Traces:"))
		}
	}
	return line
}

// uploadCluster deploys the binary to all remote hosts first, then fans out
// collect+upload in parallel (up to workers at a time).
func uploadCluster(hosts []string, displayNames map[string]string, selfPath, profile string, from, to time.Time, cmdTimeout time.Duration, workers int, containerNames []string, sessionID int64, compression string) []HostResult {
	// ── phase 1: deploy binary to all remote hosts ────────────────────────
	phase("Deploying binary to remote hosts")
	deployed, deployFailed := deployAll(hosts, displayNames, selfPath)
	failures := deployFailureResults(hosts, deployFailed)
	if len(deployed) == 0 {
		errorf("Deploy failed on all remote hosts — nothing to upload.")
		return failures
	}
	if len(deployed) < len(hosts) {
		logf("  Deploy: %d/%d succeeded — uploading from reachable nodes only", len(deployed), len(hosts))
	}

	// ── phase 2: collect + upload from successfully deployed hosts ─────────
	total := len(deployed)
	sem := make(chan struct{}, workers)
	var mu sync.Mutex
	var results []HostResult
	var done int
	var wg sync.WaitGroup

	for _, host := range deployed {
		host := host
		display := displayNames[host]
		if display == "" {
			display = host
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			logf("  [%s] collecting and uploading...", display)
			traceLine, err := uploadFromHost(host, display, selfPath, profile, from, to, cmdTimeout, containerNames, sessionID, compression)
			mu.Lock()
			done++
			n := done
			results = append(results, HostResult{Host: host, Err: err})
			mu.Unlock()
			if err != nil {
				errorf("  [%s] failed [%d/%d]: %v", display, n, total, err)
			} else {
				logf("  [%s] upload complete  [%d/%d]", display, n, total)
			}
			if traceLine != "" && (collectTraces || traceSkipReason == "") {
				if strings.HasPrefix(traceLine, "ok") && !strings.Contains(traceLine, "unparsed") {
					logf("  [%s] traces: %s", display, traceLine)
				} else {
					warnf("  [%s] traces: %s", display, traceLine)
				}
			}
		}()
	}
	wg.Wait()
	return append(results, failures...)
}

// writeArchive performs a local collection and writes to outPath (or stdout).
// It returns the write error that cut the bundle off, if there was one.
func writeArchive(outPath string, toStdout bool, profile string, from, to time.Time, cmdTimeout, statsTimeout time.Duration, noStats, nodeOnly bool, containerNames []string, extraManifests []HostManifest, extraCmds []CommandSpec, compression string) error {
	clusterName := getClusterName()
	if globalAnonymizer.enabled {
		clusterName = "weka-cluster"
	}
	ts := time.Now().Format("2006-01-02T15-04-05")
	anonSuffix := ""
	if globalAnonymizer.enabled {
		anonSuffix = "-anon"
	}
	archiveRoot := fmt.Sprintf("%s-weka-logs-%s%s", clusterName, ts, anonSuffix)

	var outWriter io.Writer
	var outFile *os.File
	var outDesc string

	archiveDone := func() {}
	if toStdout {
		outWriter = os.Stdout
		outDesc = "<stdout>"
	} else {
		f, done, err := createOutput(outPath)
		if err != nil {
			errorf("Cannot create output file %s: %v", outPath, err)
			errorf("Tip: check write permissions or use --output /data/weka-logs.tar.gz")
			exitProcess(1)
		}
		archiveDone = done
		outFile = f
		outWriter = f
		outDesc = outPath
	}

	cw, finalize, _ := newCompressedWriter(outWriter, compression)
	tw := tar.NewWriter(cw)

	// Always collect node-local data only. Cluster-wide commands (NodeLocal==false)
	// are handled separately below so they land in cluster/weka/ — the same path
	// writeMergedArchive uses — keeping all bundle types structurally consistent.
	manifest := CollectLocal(tw, archiveRoot, profile, from, to, cmdTimeout, true, containerNames, nil)

	// Trace collection is always per-node. Run after local data so the trace
	// archive lands next to the regular node data under hosts/<hostname>/traces/.
	if collectTraces && resolvedTraceExtractorPath != "" {
		hostname, _ := os.Hostname()
		pathHostname := hostname
		if globalAnonymizer.enabled {
			pathHostname = string(globalAnonymizer.Apply([]byte(hostname)))
		}
		phase(fmt.Sprintf("[%s] Collecting traces", hostname))
		manifest.Traces = runTraceExtractor(tw, archiveRoot, pathHostname, from, to)
	} else if traceSkipReason != "" {
		manifest.Traces = &TraceResult{Status: "skipped", Reason: traceSkipReason}
	}

	// When acting as orchestrator (not a --node-only sub-invocation), also run
	// cluster-wide weka commands with proper stats throttle and store under cluster/.
	var cluster clusterCmdInfo
	if !nodeOnly {
		cluster = addClusterWideCmdsToArchive(tw, archiveRoot, profile, from, to, cmdTimeout, statsTimeout, noStats, wekaSkipReason())
		addExtraCmdsToArchive(tw, archiveRoot, extraCmds, cmdTimeout, &cluster)
		manifest.ClusterCommands = &cluster
		manifest.ClusterFallback = clusterFallbackReason
	}

	// Write manifest
	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err == nil {
		_ = addBytesToArchive(tw, filepath.Join(archiveRoot, "collection_manifest.json"), manifestJSON)
	}

	err = finishBundle(tw, finalize, outFile)
	archiveDone()
	if err != nil {
		reportIncomplete(outDesc, err)
		return err
	}

	logf("\nCollection complete → %s", outDesc)
	logf("  Commands: %d total, %d failed", manifest.TotalCommands+cluster.Total, manifest.FailedCommands+cluster.Failed)
	logf("  Files:    %d collected, %d skipped, %d failed",
		manifest.CollectedFiles, manifest.TotalFiles-manifest.CollectedFiles-manifest.FailedFiles, manifest.FailedFiles)
	if skipped := manifest.SkippedCommands + cluster.Skipped; manifest.WekaDown {
		warnf("  WEKA:     not available, %d commands skipped", skipped)
	} else if skipped > 0 {
		warnf("  WEKA:     %s, %d commands skipped", skipNoLogin, skipped)
	}
	if manifest.ClusterFallback != "" {
		warnf("  Cluster:  only this host was collected: %s", manifest.ClusterFallback)
	}
	if manifest.NotRoot {
		warnf("  Access:   not root, so files and output that only root can read are missing")
	}
	if manifest.Traces != nil {
		logf("  Traces:   %s", traceResultLine(manifest.Traces))
	}
	if !toStdout {
		if info, err := os.Stat(outPath); err == nil {
			logf("  Size:     %d KB", info.Size()/1024)
		}
	}
	return nil
}

// addClusterWideCmdsToArchive runs cluster-wide weka commands (NodeLocal==false,
// identical output on every node) once from the orchestrator and writes results
// under archiveRoot/cluster/weka/. Stats commands are throttled to statsWorkers
// concurrent requests to protect the management plane on large clusters.
// With a skipReason only the commands that need neither a login nor a running
// WEKA are run.
func addClusterWideCmdsToArchive(tw *tar.Writer, archiveRoot, profile string, from, to time.Time, cmdTimeout, statsTimeout time.Duration, noStats bool, skipReason string) (info clusterCmdInfo) {
	clusterCmds := buildClusterWideCmds(profile, from, to)

	if noStats {
		var filtered []CommandSpec
		for _, spec := range clusterCmds {
			if !strings.HasPrefix(spec.Cmd, "weka stats") {
				filtered = append(filtered, spec)
			}
		}
		if n := len(clusterCmds) - len(filtered); n > 0 {
			logf("  [cluster] skipping %d weka stats commands (--no-stats)", n)
		}
		clusterCmds = filtered
	}
	if skipReason != "" {
		all := len(clusterCmds)
		clusterCmds = slices.DeleteFunc(clusterCmds, func(s CommandSpec) bool { return !s.LocalOnly })
		info.Skipped, info.SkipReason = all-len(clusterCmds), skipReason
		logf("  [cluster] skipping %d cluster-wide commands: %s", info.Skipped, skipReason)
	}

	var nonStatsCmds, wekStatsCmds []CommandSpec
	var nonStatsIdx, statsIdx []int
	for i, spec := range clusterCmds {
		if strings.HasPrefix(spec.Cmd, "weka stats") {
			wekStatsCmds = append(wekStatsCmds, spec)
			statsIdx = append(statsIdx, i)
		} else {
			nonStatsCmds = append(nonStatsCmds, spec)
			nonStatsIdx = append(nonStatsIdx, i)
		}
	}

	clusterOutputs := make([]cmdOutput, len(clusterCmds))

	if len(nonStatsCmds) > 0 {
		phase(fmt.Sprintf("Cluster-wide Weka commands (%d commands, %d parallel)", len(nonStatsCmds), clusterCmdWorkers))
		logf("  [cluster] running %d cluster-wide commands", len(nonStatsCmds))
		outs := runCommandsParallel(nonStatsCmds, cmdTimeout, clusterCmdWorkers)
		for i, idx := range nonStatsIdx {
			clusterOutputs[idx] = outs[i]
		}
	}
	if len(wekStatsCmds) > 0 {
		phase(fmt.Sprintf("Cluster-wide Weka stats (%d commands, %d parallel — management-plane safe)", len(wekStatsCmds), statsWorkers))
		logf("  [cluster] running %d weka stats commands (timeout: %s)", len(wekStatsCmds), statsTimeout)
		outs := runCommandsParallel(wekStatsCmds, statsTimeout, statsWorkers)
		for i, idx := range statsIdx {
			clusterOutputs[idx] = outs[i]
		}
	}

	info.Total = len(clusterCmds)
	for i, spec := range clusterCmds {
		co := clusterOutputs[i]
		if co.result.Error != "" {
			info.Failed++
			if spec.Profile != "" {
				vlogf("[cluster] command %q failed (exit %d): %s", spec.Name, co.result.ExitCode, co.result.Error)
			} else {
				warnf("[cluster] command %q failed (exit %d): %s", spec.Name, co.result.ExitCode, truncateCmdError(co.result.Error))
			}
		}
		content := commandFileContent(spec, co.out, co.result.Error)
		wekaSubdir := "weka"
		if spec.Profile == ProfilePerf {
			wekaSubdir = "weka/perf"
		}
		dest := filepath.Join(archiveRoot, "cluster", wekaSubdir, spec.Name+".txt")
		if addErr := addBytesToArchive(tw, dest, content); addErr != nil {
			warnf("[cluster] could not add %s to archive: %v", spec.Name, addErr)
		}
	}
	return info
}

// addExtraCmdsToArchive runs the --extra-commands and counts them in info.
func addExtraCmdsToArchive(tw *tar.Writer, archiveRoot string, extraCmds []CommandSpec, cmdTimeout time.Duration, info *clusterCmdInfo) {
	if len(extraCmds) == 0 {
		return
	}
	phase(fmt.Sprintf("Extra commands (%d)", len(extraCmds)))
	extraOutputs := runCommandsParallel(extraCmds, cmdTimeout, clusterCmdWorkers)
	for i, spec := range extraCmds {
		co := extraOutputs[i]
		info.Total++
		if co.result.Error != "" {
			info.Failed++
			warnf("extra command %q failed (exit %d): %s", spec.Cmd, co.result.ExitCode, co.result.Error)
		}
		dest := filepath.Join(archiveRoot, "cluster", "extra", spec.Name+".txt")
		if addErr := addBytesToArchive(tw, dest, commandFileContent(spec, co.out, co.result.Error)); addErr != nil {
			warnf("could not add extra/%s to archive: %v", spec.Name, addErr)
		}
	}
}

// writeMergedArchive merges results from all cluster hosts into a single archive.
//
// It returns the number of hosts whose data made it into the bundle. The error
// is set if the bundle was cut off by a write error or if host archives were
// kept: a host archive is deleted only when all of it is in the bundle.
func writeMergedArchive(outPath string, toStdout bool, results []HostResult, profile string, from, to time.Time, cmdTimeout, statsTimeout time.Duration, noStats bool, collectionStart time.Time, extraCmds []CommandSpec, compression string) (int, error) {
	clusterName := getClusterName()
	if globalAnonymizer.enabled {
		clusterName = "weka-cluster"
	}
	ts := time.Now().Format("2006-01-02T15-04-05")
	anonSuffix := ""
	if globalAnonymizer.enabled {
		anonSuffix = "-anon"
	}
	archiveRoot := fmt.Sprintf("%s-weka-logs-%s%s", clusterName, ts, anonSuffix)

	out, outDesc := os.Stdout, "<stdout>"
	var outFile *os.File

	archiveDone := func() {}
	if !toStdout {
		f, done, err := createOutput(outPath)
		if err != nil {
			errorf("Cannot create output file %s: %v", outPath, err)
			errorf("Tip: check write permissions or use --output /data/weka-logs.tar.gz")
			reportKeptArchives(results)
			exitProcess(1)
		}
		archiveDone = done
		out, outFile = f, f
		outDesc = outPath
	}

	if compression == "xz" && !toStdout {
		var size int64
		for _, r := range results {
			if info, err := os.Stat(r.TempFile); r.Err == nil && err == nil {
				size += info.Size()
			}
		}
		if err := checkMergeSpace(outPath, size); err != nil {
			warnf("%v for xz, which needs room for all hosts at once. Using gzip, the name of the bundle stays as it is.", err)
			compression = "gzip"
		}
	}
	cw, finalize, _ := newCompressedWriter(out, compression)
	tw := tar.NewWriter(cw)

	// ── run cluster-wide weka commands once on the orchestrator ───────────
	cluster := addClusterWideCmdsToArchive(tw, archiveRoot, profile, from, to, cmdTimeout, statsTimeout, noStats, wekaSkipReason())
	addExtraCmdsToArchive(tw, archiveRoot, extraCmds, cmdTimeout, &cluster)

	type hostFailure struct {
		Host   string `json:"host"`
		Reason string `json:"reason"`
	}
	var succeeded, failed int
	var failedHosts []string
	var failedReasons []hostFailure
	// What the manifest of a host says about its data. The key is the host's
	// folder in the bundle.
	type hostStatus struct {
		WekaDown        bool `json:"weka_down,omitempty"`
		WekaNoAuth      bool `json:"weka_no_auth,omitempty"`
		NotRoot         bool `json:"not_root,omitempty"`
		FailedCommands  int  `json:"failed_commands"`
		SkippedCommands int  `json:"skipped_commands,omitempty"`
		FailedFiles     int  `json:"failed_files"`
	}
	statuses := map[string]*hostStatus{}
	var hostCmdsFailed, hostFilesFailed int
	var wekaGaps []string
	traces := map[string]*TraceResult{}
	var traceProblems []string

	hostFailed := func(host string, err error, stderr string) {
		failed++
		failedHosts = append(failedHosts, host)
		failedReasons = append(failedReasons, hostFailure{host, err.Error()})
		errorf("[%s] FAILED: %v", host, err)
		// Write a placeholder error file so the host is visible in the archive
		errContent := fmt.Sprintf("Collection failed for host %s\nError: %v\n", host, err)
		if stderr != "" {
			errContent += "\nRemote output:\n" + stderr + "\n"
		}
		_ = addBytesToArchive(tw, filepath.Join(archiveRoot, "hosts", host, "COLLECTION_FAILED.txt"), []byte(errContent))
	}

	// flush writes out everything merged so far, so that a full disk shows
	// before a host archive is deleted. xz cannot do that: with xz the host
	// archives are deleted at the end.
	gz, canFlush := cw.(*gzip.Writer)
	fi, statErr := out.Stat()
	outIsFile := statErr == nil && fi.Mode().IsRegular()
	flush := func() error {
		if err := tw.Flush(); err != nil || !canFlush {
			return err
		}
		if err := gz.Flush(); err != nil || !outIsFile {
			return err
		}
		return out.Sync()
	}

	var kept, merged []HostResult
	writeErr := flush()
	for _, r := range results {
		if r.Err != nil {
			hostFailed(r.Host, r.Err, r.Stderr)
			continue
		}
		if writeErr != nil {
			kept = append(kept, r)
			continue
		}
		var size int64
		if info, err := os.Stat(r.TempFile); err == nil {
			size = info.Size()
		}
		if outIsFile && !toStdout {
			if err := checkMergeSpace(outPath, size); err != nil {
				hostFailed(r.Host, fmt.Errorf("not merged: %w", err), "")
				kept = append(kept, r)
				continue
			}
		}
		if globalAnonymizer.enabled {
			logf("  [%s] anonymizing and merging (%d KB)...", r.Host, size/1024)
		}
		mergeStart := time.Now()
		var hostManifest *HostManifest
		f, mergeErr := os.Open(r.TempFile)
		if mergeErr == nil {
			hostManifest, mergeErr = mergeArchive(tw, f, archiveRoot)
			f.Close()
		}
		writeErr = flush()
		stopIfInterrupted() // the archive may be gone, that is no failed host
		if writeErr != nil {
			errorf("[%s] not merged: %v", r.Host, writeErr)
			kept = append(kept, r)
			continue
		}
		if mergeErr != nil {
			hostFailed(r.Host, mergeErr, "")
			kept = append(kept, r)
			continue
		}
		if canFlush {
			os.Remove(r.TempFile)
		} else {
			merged = append(merged, r)
		}
		succeeded++
		if globalAnonymizer.enabled {
			logf("  [%s] merged OK (%d KB, %s)", r.Host, size/1024, time.Since(mergeStart).Round(time.Second))
		} else {
			logf("  [%s] merged OK (%d KB)", r.Host, size/1024)
		}
		// Key by the host's directory name in the bundle (hosts/<name>/),
		// which --anonymize maps to a unique placeholder; masked IPs
		// (x.x.x.5) can collide.
		key := r.Host
		if hostManifest != nil && isSafePathComponent(hostManifest.Hostname) {
			key = hostManifest.Hostname
		}
		if globalAnonymizer.enabled {
			key = string(globalAnonymizer.Apply([]byte(key)))
		}
		for base, n := key, 2; statuses[key] != nil; n++ {
			key = fmt.Sprintf("%s#%d", base, n)
		}
		statuses[key] = &hostStatus{}
		if m := hostManifest; m != nil {
			*statuses[key] = hostStatus{m.WekaDown, m.WekaNoAuth, m.NotRoot, m.FailedCommands, m.SkippedCommands, m.FailedFiles}
			hostCmdsFailed += m.FailedCommands
			hostFilesFailed += m.FailedFiles
			if gap := m.wekaGap(); gap != "" {
				wekaGaps = append(wekaGaps, fmt.Sprintf("%s (%s)", key, gap))
			}
		}
		if tr := hostTraceResult(r.Host, hostManifest); tr != nil {
			traces[key] = tr
			if tr.Status == "skipped" && tr.Reason == traceSkipReason {
				// Run-level skip: reported once at the end, not per host.
			} else if tr.Status != "ok" || tr.UnparsedFiles > 0 {
				warnf("  [%s] traces: %s", r.Host, traceResultLine(tr))
				traceProblems = append(traceProblems, key)
			} else {
				logf("  [%s] traces: %s", r.Host, traceResultLine(tr))
			}
		}
	}

	// Write cluster-level summary
	type clusterSummary struct {
		CollectedAt time.Time               `json:"collected_at"`
		Profile     string                  `json:"profile"`
		From        string                  `json:"from,omitempty"`
		To          string                  `json:"to,omitempty"`
		TotalHosts  int                     `json:"total_hosts"`
		Succeeded   int                     `json:"succeeded"`
		Failed      int                     `json:"failed"`
		FailedHosts []string                `json:"failed_hosts,omitempty"`
		FailReasons []hostFailure           `json:"failed_reasons,omitempty"`
		DownHosts   []string                `json:"skipped_down_hosts,omitempty"`
		Traces      map[string]*TraceResult `json:"traces,omitempty"`
		TraceSkip   string                  `json:"traces_skipped,omitempty"`
		HostStatus  map[string]*hostStatus  `json:"host_status,omitempty"`
		ClusterCmds clusterCmdInfo          `json:"cluster_commands"`
	}
	summary := clusterSummary{
		CollectedAt: time.Now(),
		Profile:     profile,
		TotalHosts:  len(results),
		Succeeded:   succeeded,
		Failed:      failed,
		FailedHosts: failedHosts,
		DownHosts:   skippedDownHosts,
		HostStatus:  statuses,
		ClusterCmds: cluster,
	}
	if len(traces) > 0 {
		summary.Traces = traces
	}
	summary.FailReasons = failedReasons
	summary.TraceSkip = traceSkipReason
	if !from.IsZero() {
		summary.From = from.Format(time.RFC3339)
	}
	if !to.IsZero() {
		summary.To = to.Format(time.RFC3339)
	}
	summaryJSON, _ := json.MarshalIndent(summary, "", "  ")
	_ = addBytesToArchive(tw, filepath.Join(archiveRoot, "cluster_summary.json"), summaryJSON)

	err := finishBundle(tw, finalize, outFile)
	if err == nil {
		err = writeErr // the disk did not confirm the data
	}
	archiveDone()
	if err != nil {
		reportIncomplete(outDesc, err)
		reportKeptArchives(append(merged, kept...))
		return succeeded, err
	}
	for _, r := range merged {
		os.Remove(r.TempFile)
	}

	elapsed := time.Since(collectionStart).Round(time.Second)
	logf("\nCluster collection complete → %s", outDesc)
	logf("  Hosts:    %d total, %d succeeded, %d failed", len(results), succeeded, failed)
	if len(failedHosts) > 0 {
		logf("  Failed:   %s", strings.Join(failedHosts, ", "))
		logf("  Tip: check SSH access and ensure weka-log-collector binary is at the expected path on failed hosts.")
	}
	if text := downHostsText(); text != "" {
		warnf("  Not collected: %s", text)
	}
	logf("  Commands: cluster-wide %d total, %d failed; on the hosts %d failed (and %d files)", cluster.Total, cluster.Failed, hostCmdsFailed, hostFilesFailed)
	if cluster.Skipped > 0 {
		warnf("  WEKA:     %s, %d cluster-wide commands skipped", cluster.SkipReason, cluster.Skipped)
	}
	if len(wekaGaps) > 0 {
		warnf("  WEKA data is missing from %d host(s): %s", len(wekaGaps), strings.Join(wekaGaps, ", "))
	}
	if len(traces) > 0 && traceSkipReason == "" {
		logf("  Traces:   %d host(s) reported, %d with problems", len(traces), len(traceProblems))
		if len(traceProblems) > 0 {
			logf("            check: %s (details in cluster_summary.json and hosts/<host>/traces/extractor.log)", strings.Join(traceProblems, ", "))
		}
	}
	if traceSkipReason != "" {
		logf("  Traces:   skipped: %s", traceSkipReason)
	}
	if !toStdout {
		if info, err := os.Stat(outPath); err == nil {
			logf("  Size:     %d KB", info.Size()/1024)
		}
	}
	logf("  Duration: %s", elapsed)
	if succeeded == 0 {
		errorf("No host data was collected (%d host(s) failed). The bundle holds only cluster-wide output and the failure list.", failed)
	}
	if len(kept) > 0 {
		reportKeptArchives(kept)
		return succeeded, fmt.Errorf("%d host archive(s) not merged", len(kept))
	}
	return succeeded, nil
}

// mergeReserveMB is what checkMergeSpace leaves free for the rest of the bundle.
const mergeReserveMB = 20

// checkMergeSpace returns an error if the disk of the bundle has no room for
// host archives of size bytes, which need about the same space in the bundle.
func checkMergeSpace(outPath string, size int64) error {
	di, err := checkDiskSpace(filepath.Dir(outPath))
	need := uint64(size)>>20 + mergeReserveMB
	if err != nil || di.AvailMB >= need {
		return nil
	}
	return fmt.Errorf("only %d MB free on %s, need about %d MB", di.AvailMB, di.Path, need)
}

// reportKeptArchives prints the host archives that are still on this host. From
// here on they also stay if the run ends early.
func reportKeptArchives(results []HostResult) {
	var lines []string
	for _, r := range results {
		if info, err := os.Stat(r.TempFile); r.Err == nil && err == nil {
			if r.keep != nil {
				r.keep()
			}
			if f, err := os.Open(r.TempFile); err == nil {
				giveToSudoUser(f)
				f.Close()
			}
			lines = append(lines, fmt.Sprintf("  %s  (host %s, %d KB)", r.TempFile, r.Host, info.Size()/1024))
		}
	}
	if len(lines) == 0 {
		return
	}
	errorf("%d host archive(s) are not completely in the bundle and stay on this host. Copy them together with the bundle, then delete them:", len(lines))
	for _, l := range lines {
		errorf("%s", l)
	}
	if globalAnonymizer.enabled {
		errorf("  These files are not anonymized.")
	}
}

// hostTraceResult returns the trace outcome for one merged host: from its
// manifest, or "skipped" when trace_extractor could not be copied there.
func hostTraceResult(host string, m *HostManifest) *TraceResult {
	if m != nil && m.Traces != nil {
		return m.Traces
	}
	if v, failed := traceDeployFailed.Load(host); failed {
		return &TraceResult{Status: "skipped", Reason: "trace_extractor deploy failed: " + v.(string)}
	}
	if collectTraces && resolvedTraceExtractorPath != "" {
		return &TraceResult{Status: "failed", Reason: "host archive has no trace result (older wlc on the node?)"}
	}
	return nil
}

func sanitizeHostname(h string) string {
	re := regexp.MustCompile(`[^a-zA-Z0-9_-]`)
	result := re.ReplaceAllString(h, "-")
	return strings.Trim(result, "-")
}

func usageFunc() {
	fmt.Fprint(os.Stderr, `weka-log-collector — collect logs and diagnostics from a Weka cluster

USAGE
  weka-log-collector [options]          cluster-wide (auto-discovers all backends via weka CLI)
  weka-log-collector --local [options]  this host only
  weka-log-collector k8s [options]      Weka-on-Kubernetes (run --help after k8s for flags)

TIME
  --start-time TIME  Relative: -2h, -30m, -1d  |  Absolute local: 2026-03-04T10:30[:00]
                     |  With zone: 2026-03-04T10:30:00Z, 2026-03-04T12:30:00+02:00
  --end-time   TIME  Default: now (in cluster mode fixed once at start, for all hosts)
  Default window: last 8h. Pass --start-time -24h, -7d, etc. for longer windows.

PROFILES  (--profile NAME)
  default  status, events, cfgdump, system info, NIC/OFED, logs + journalctl  [default]
  perf     + performance stats
  nfs      + NFS/Ganesha commands and logs
  s3       + S3/envoy commands and logs
  smbw     + SMB-W/pacemaker/corosync commands and logs
  all      everything (all profiles combined)

OPTIONS
  --host IP            Target specific host(s) by IP (repeatable)
  --ssh-user USER      SSH username for remote hosts (default: current OS user)
  --container-id N     Target specific container ID(s) (repeatable)
  --clients            Include client nodes (default: backends only)
  --clients-only       Client nodes only; skip backends
  --local              This host only; no SSH
  --output PATH        Archive path (default: /opt/weka/weka-log-collector/bundles/<cluster>-weka-logs-<ts>.tar.gz); - for stdout
  --compression FMT    Compression format: gzip|xz (default: gzip; xz requires xz binary on PATH)
  --anonymize          Replace identifying values (hostnames, IPs, MACs, cluster name, AD domain) with placeholders. Mapping JSON written next to the bundle (kept by the customer; not in the archive).
  --anonymize-key PATH Override path for the anonymization mapping JSON (default: alongside the bundle)
  --upload             Upload archive to Weka Home (requires weka cloud enabled)
  --upload-file FILE   Upload a specific file to Weka Home (must be under /opt/weka/weka-log-collector, ≤50 MB, .tar.gz/.tar.xz/.log/.txt/.json/.out)
  --extra-commands     Run extra commands from /opt/weka/weka-log-collector/extra-commands (orchestrator only)
  --cmd-timeout DUR    Time limit per command (default: 120s); the command and
                       everything it started are stopped
  --no-shell-history   Skip collecting /root/.bash_history from nodes (history may contain credentials or tokens)
  --force              Override the run lock (use only when an earlier run is known to be hung)
  --verbose            Detailed per-file/command progress
  --version            Print version and exit

TRACES  (requires WEKA v5.x+ on each node; window is capped at 1 hour)
  --collect-traces             Collect per-node traces via trace_extractor alongside regular logs.
                               Stored under hosts/<hostname>/traces/ in the bundle.
  --trace-filter EXPR          Filter expression (repeatable; OR'd together).
                               e.g. --trace-filter "container=drives0 and slot=7"
                               Default when omitted: collect all traces (--all).
  --trace-extractor-path PATH  Override the trace_extractor binary path.
                               Default: alongside the wlc binary (trace_extractor-amd64, or
                               -arm64 on aarch64, then trace_extractor), then PATH, then
                               /opt/weka/weka-log-collector/trace_extractor.
  --trace-timeout DURATION     Maximum trace_extractor run time per node (default: 15m).
                               The outcome per node (status, shard count, skipped files)
                               is in collection_manifest.json, cluster_summary.json and
                               hosts/<host>/traces/extractor.log.

BUNDLE MANAGEMENT
  --list-bundles       List bundles in /opt/weka/weka-log-collector/bundles
  --rm-bundle NAME     Remove a specific bundle (filename or full path)
  --clean-bundles      Remove all bundles

EXAMPLES
  # Last 2 hours from all cluster nodes
  weka-log-collector --start-time -2h

  # Specific incident window
  weka-log-collector --start-time 2026-03-04T10:00 --end-time 2026-03-04T12:00

  # S3 profile, this node only
  weka-log-collector --local --profile s3 --start-time -4h

  # Backends and clients
  weka-log-collector --clients --start-time -2h

  # Specific hosts by IP
  weka-log-collector --host 10.0.0.1 --host 10.0.0.2 --start-time -1h

  # Collect all traces from the last 30 minutes (cluster-wide)
  weka-log-collector --start-time -30m --collect-traces

  # Collect traces filtered to drives0 container only
  weka-log-collector --start-time -30m --collect-traces --trace-filter "container=drives0"

`)
}
