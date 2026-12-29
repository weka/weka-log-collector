package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestRedactSensitiveJSON_StringValue(t *testing.T) {
	input := `{"join_secret": "abc123", "other": "ok"}`
	got := string(redactSensitiveJSON([]byte(input)))
	want := `{"join_secret": "[REDACTED]", "other": "ok"}`
	if got != want {
		t.Errorf("string value:\ngot:  %s\nwant: %s", got, want)
	}
}

func TestRedactSensitiveJSON_ArrayValue(t *testing.T) {
	// join_secret is stored as a single-element JSON array by Weka.
	input := `{"join_secret": ["abc123"], "other": "ok"}`
	got := string(redactSensitiveJSON([]byte(input)))
	want := `{"join_secret": ["[REDACTED]"], "other": "ok"}`
	if got != want {
		t.Errorf("array value:\ngot:  %s\nwant: %s", got, want)
	}
}

func TestRedactSensitiveJSON_ArrayValueWithBracket(t *testing.T) {
	// Array element containing ] must not truncate the match.
	input := `{"join_secret": ["abc]def"], "other": "ok"}`
	got := string(redactSensitiveJSON([]byte(input)))
	want := `{"join_secret": ["[REDACTED]"], "other": "ok"}`
	if got != want {
		t.Errorf("array value with bracket:\ngot:  %s\nwant: %s", got, want)
	}
}

func TestRedactSensitiveJSON_Password(t *testing.T) {
	input := `{"password": "hunter2", "name": "bob"}`
	got := string(redactSensitiveJSON([]byte(input)))
	want := `{"password": "[REDACTED]", "name": "bob"}`
	if got != want {
		t.Errorf("password:\ngot:  %s\nwant: %s", got, want)
	}
}

func TestRedactSensitiveJSON_NoFalsePositives(t *testing.T) {
	input := `{"cluster_name": "prod-cluster", "size": 42}`
	got := string(redactSensitiveJSON([]byte(input)))
	if got != input {
		t.Errorf("should not redact non-sensitive keys:\ngot:  %s\nwant: %s", got, input)
	}
}

func TestRedactSensitiveYAML_JoinSecret(t *testing.T) {
	input := "join_secret: abc123\nother: value\n"
	got := string(redactSensitiveYAML([]byte(input)))
	// join_secret contains "secret" so it should be redacted by the YAML redactor too.
	if got == input {
		t.Errorf("YAML redactor did not redact join_secret:\n%s", got)
	}
}

// fakeBearer and fakeSRT are placeholder strings used in tests below.
// They are intentionally low-entropy (all-X padding) so that secret-scanning
// tools do not flag them as real credentials.
const (
	fakeBearer = "FAKE-TEST-BEARER-TOKEN-XXXXXXXXXXXX"
	fakeSRT    = "SRTFAKE-TEST-TOKEN-XXXXXXXXXXXXXXXXX"
	fakePW     = "FAKE-TEST-PW-XXXXXXXXXX"
)

func TestRedactSensitiveValues_AuthHeader(t *testing.T) {
	cases := []struct {
		input string
		want  string
		desc  string
	}{
		{"Authorization: Bearer " + fakeBearer, "Authorization: Bearer [REDACTED]", "Bearer header"},
		{"Authorization: Token " + fakeBearer, "Authorization: Token [REDACTED]", "Token header"},
		{"authorization: bearer " + fakeBearer, "authorization: bearer [REDACTED]", "lowercase bearer"},
	}
	for _, tc := range cases {
		got := string(redactSensitiveValues([]byte(tc.input)))
		if bytes.Contains([]byte(got), []byte(fakeBearer)) {
			t.Errorf("%s: token not redacted:\n%s", tc.desc, got)
		}
		if got != tc.want {
			t.Errorf("%s: unexpected output:\ngot:  %q\nwant: %q", tc.desc, got, tc.want)
		}
	}
}

func TestRedactSensitiveValues_CLIFlag(t *testing.T) {
	cases := []struct {
		input string
		desc  string
	}{
		{"weka agent --token " + fakeSRT + " --other arg", "space-separated --token flag"},
		{"weka agent --token=" + fakeSRT, "equals-separated --token flag"},
		{"proc --password=" + fakePW + " --verbose", "--password flag"},
		{"weka --access-token=" + fakeBearer, "compound --access-token flag"},
		{"weka --refresh-token " + fakeBearer, "compound --refresh-token flag"},
		{"weka --join-secret=" + fakeBearer, "compound --join-secret flag"},
		{"weka --private-key=" + fakeBearer, "compound --private-key flag"},
	}
	for _, tc := range cases {
		got := string(redactSensitiveValues([]byte(tc.input)))
		for _, secret := range []string{fakeSRT, fakePW, fakeBearer} {
			if bytes.Contains([]byte(got), []byte(secret)) {
				t.Errorf("%s: credential not redacted:\n%s", tc.desc, got)
			}
		}
		if !bytes.Contains([]byte(got), []byte("[REDACTED]")) {
			t.Errorf("%s: [REDACTED] not present:\n%s", tc.desc, got)
		}
	}
}

func TestRedactSensitiveValues_StructuralDelimiters(t *testing.T) {
	// Verify that surrounding JSON/structured text is not consumed by the regex.
	cases := []struct {
		input       string
		mustContain string
		desc        string
	}{
		{
			`{"cmd":"weka --token=` + fakeSRT + `","other":"ok"}`,
			`","other":"ok"}`,
			"JSON trailing text preserved after --token=",
		},
		{
			`Authorization: Bearer ` + fakeBearer + `, X-Other: val`,
			`, X-Other: val`,
			"comma-delimited header suffix preserved",
		},
		{
			`"Authorization: Bearer ` + fakeBearer + `","key":"val"`,
			`","key":"val"`,
			"JSON quote delimiter preserved after Bearer token",
		},
	}
	for _, tc := range cases {
		got := string(redactSensitiveValues([]byte(tc.input)))
		if !bytes.Contains([]byte(got), []byte(tc.mustContain)) {
			t.Errorf("%s: structural text corrupted:\ngot:  %q\nwant to contain: %q", tc.desc, got, tc.mustContain)
		}
		if !bytes.Contains([]byte(got), []byte("[REDACTED]")) {
			t.Errorf("%s: [REDACTED] not present:\n%s", tc.desc, got)
		}
	}
}

func TestRedactSensitiveValues_SRTToken(t *testing.T) {
	input := "download token: " + fakeSRT
	got := string(redactSensitiveValues([]byte(input)))
	if bytes.Contains([]byte(got), []byte(fakeSRT)) {
		t.Errorf("bare SRT token not redacted:\n%s", got)
	}
	if !bytes.Contains([]byte(got), []byte("[REDACTED]")) {
		t.Errorf("[REDACTED] not present:\n%s", got)
	}
}

func TestRedactSensitiveValues_NoFalsePositives(t *testing.T) {
	cases := []struct {
		input string
		desc  string
	}{
		{"Authorization: negotiate", "negotiate auth (no token value)"},
		{"--verbose --output /tmp/out.tar.gz", "innocent flags"},
		{"status: SRT", "SRT too short to be a token"},
	}
	for _, tc := range cases {
		got := string(redactSensitiveValues([]byte(tc.input)))
		if got != tc.input {
			t.Errorf("%s: false positive — input was modified:\ninput: %q\ngot:   %q", tc.desc, tc.input, got)
		}
	}
}

func TestRedactSensitive_PsAuxLine(t *testing.T) {
	line := "root  1234  0.0  0.1  weka agent --token " + fakeSRT + " --debug"
	got := string(redactSensitive([]byte(line)))
	if bytes.Contains([]byte(got), []byte(fakeSRT)) {
		t.Errorf("SRT token survived redactSensitive on ps aux line:\n%s", got)
	}
}

func TestRedactSensitive_ShelldLogBearerLine(t *testing.T) {
	line := "2026-09-21T10:00:00Z GET https://get.weka.io/dist/v1/pkg Authorization: Bearer " + fakeBearer
	got := string(redactSensitive([]byte(line)))
	if bytes.Contains([]byte(got), []byte(fakeBearer)) {
		t.Errorf("Bearer token survived redactSensitive on shelld.log line:\n%s", got)
	}
}

func TestSanitizeErrStr_StripsBinary(t *testing.T) {
	input := "normal text\x00\x01\x02more text\nand newline"
	got := sanitizeErrStr(input)
	for _, r := range got {
		if r != '\n' && r != '\t' && (r < 32 || r == 127) {
			t.Errorf("sanitizeErrStr left non-printable rune %d in output: %q", r, got)
		}
	}
	if got == "" {
		t.Error("sanitizeErrStr returned empty string")
	}
}

func TestSanitizeErrStr_PreservesText(t *testing.T) {
	input := "Error from server (Forbidden): secrets is forbidden"
	got := sanitizeErrStr(input)
	if got != input {
		t.Errorf("sanitizeErrStr modified clean text:\ngot:  %q\nwant: %q", got, input)
	}
}

func TestMaskIPv6_TimestampNotRedacted(t *testing.T) {
	a := newAnonymizer(true)
	a.finalize()
	// HH:MM:SS timestamps must not be anonymized — they are not IPv6 addresses.
	cases := []string{
		"collected at 10:58:19 today",
		"10:58:20",
		"00:00:00",
	}
	for _, input := range cases {
		got := string(a.Apply([]byte(input)))
		if got != input {
			t.Errorf("timestamp falsely anonymized:\ninput: %q\ngot:   %q", input, got)
		}
	}
}

func TestMaskIPv6_CppScopeNotRedacted(t *testing.T) {
	a := newAnonymizer(true)
	a.finalize()
	// C++ scope expressions that are all hex-letter (no digits) must not be
	// anonymized — they have no decimal digit unlike real IPv6 addresses.
	cases := []string{
		"abc::def",
		"dead::beef",
		"cafe::babe",
	}
	for _, input := range cases {
		got := string(a.Apply([]byte(input)))
		if got != input {
			t.Errorf("C++ scope falsely anonymized:\ninput: %q\ngot:   %q", input, got)
		}
	}
}

func TestMaskIPv6_PCISlotNotRedacted(t *testing.T) {
	a := newAnonymizer(true)
	a.finalize()
	// PCI slot IDs (all-decimal, ≤4 groups) must not be anonymized.
	cases := []string{
		"pci slot 0000:00:02",
		"0000:00:1f",
	}
	for _, input := range cases {
		got := string(a.Apply([]byte(input)))
		if got != input {
			t.Errorf("PCI slot falsely anonymized:\ninput: %q\ngot:   %q", input, got)
		}
	}
}

func TestMaskIPv6_RealIPv6Redacted(t *testing.T) {
	a := newAnonymizer(true)
	a.finalize()
	// Real IPv6 addresses must be fully masked to x:x:x:x:x:x:x:<last>.
	// The full address must be consumed in one regex match so host-identifier
	// groups after :: are not left unmasked.
	cases := []struct {
		input string
		want  string
	}{
		{"fe80::1", "x:x:x:x:x:x:x:1"},
		// Compressed form: trailing groups after :: must also be masked.
		{"2001:db8:85a3::8a2e:370:7334", "x:x:x:x:x:x:x:7334"},
		// Leading-:: form.
		{"::1", "x:x:x:x:x:x:x:1"},
	}
	for _, tc := range cases {
		got := string(a.Apply([]byte(tc.input)))
		if got != tc.want {
			t.Errorf("IPv6 masking:\ninput: %q\ngot:   %q\nwant:  %q", tc.input, got, tc.want)
		}
	}
}

func TestBundledTraceExtractorNames(t *testing.T) {
	cases := []struct {
		goos, goarch string
		want         string
	}{
		{"linux", "amd64", "trace_extractor-amd64"},
		{"linux", "arm64", "trace_extractor-arm64"},
		{"darwin", "arm64", "trace_extractor-amd64"},
		{"darwin", "amd64", "trace_extractor-amd64"},
	}
	for _, c := range cases {
		got := bundledTraceExtractorNames(c.goos, c.goarch)
		if len(got) != 2 || got[0] != c.want || got[1] != "trace_extractor" {
			t.Errorf("%s/%s: got %v, want [%s trace_extractor]", c.goos, c.goarch, got, c.want)
		}
	}
}

const sampleExtractorOutput = `verbose: /opt/weka/traces: 120 files match glob *.shard
verbose:   skip (filename parse failed): weird_name.shard
verbose: /opt/weka/traces: 1 skipped (parse), 30 skipped (filter), 89 remaining
verbose: /opt/weka/traces/histograms: 4 skipped (parse), 0 skipped (filter), 10 remaining
Collecting:
  42 shards
  7 histogram files
  3 cache files
  weka local ps -J: OK
Writing host-traces.tar.gz ...
Done: host-traces.tar.gz
`

func TestParseExtractorOutput(t *testing.T) {
	var r TraceResult
	parseExtractorOutput(sampleExtractorOutput, &r)
	if r.Shards != 42 || r.Histograms != 7 || r.UnparsedFiles != 5 {
		t.Errorf("got shards=%d histograms=%d unparsed=%d, want 42/7/5", r.Shards, r.Histograms, r.UnparsedFiles)
	}
	if r.Reason != "" {
		t.Errorf("unexpected reason %q", r.Reason)
	}
}

func TestParseExtractorOutput_DirWarning(t *testing.T) {
	var r TraceResult
	parseExtractorOutput("warning: cannot read trace directory /opt/weka/traces: permission denied\nCollecting:\n  0 shards\n  0 histogram files\n", &r)
	if r.Shards != 0 || !strings.Contains(r.Reason, "cannot read trace directory") {
		t.Errorf("got shards=%d reason=%q", r.Shards, r.Reason)
	}
}

// writeFakeExtractor creates a shell script that mimics trace_extractor:
// prints body to stderr, optionally sleeps, and writes an archive into cwd.
func writeFakeExtractor(t *testing.T, body string, sleepSecs int, exitCode int) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "fake_extractor")
	script := fmt.Sprintf("#!/bin/sh\ncat >&2 <<'OUT'\n%sOUT\n[ %d -gt 0 ] && exec sleep %d\necho data > host-traces-x.tar.gz\nexit %d\n", body, sleepSecs, sleepSecs, exitCode)
	if err := os.WriteFile(path, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	return path
}

func runFakeExtractor(t *testing.T, path string, timeout time.Duration) (*TraceResult, map[string]string) {
	t.Helper()
	oldPath, oldTimeout := resolvedTraceExtractorPath, traceTimeout
	resolvedTraceExtractorPath, traceTimeout = path, timeout
	defer func() { resolvedTraceExtractorPath, traceTimeout = oldPath, oldTimeout }()

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	res := runTraceExtractor(tw, "root", "h1", time.Now().Add(-30*time.Minute), time.Now())
	tw.Close()

	files := map[string]string{}
	tr := tar.NewReader(&buf)
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		data, _ := io.ReadAll(tr)
		files[hdr.Name] = string(data)
	}
	return res, files
}

func TestRunTraceExtractor_OK(t *testing.T) {
	res, files := runFakeExtractor(t, writeFakeExtractor(t, sampleExtractorOutput, 0, 0), time.Minute)
	if res.Status != "ok" || res.Shards != 42 || len(res.Archives) != 1 {
		t.Fatalf("got %+v", res)
	}
	if _, ok := files["root/hosts/h1/traces/host-traces-x.tar.gz"]; !ok {
		t.Errorf("archive not added; files=%v", files)
	}
	log := files["root/hosts/h1/traces/extractor.log"]
	if !strings.Contains(log, "--verbose") || !strings.Contains(log, "42 shards") {
		t.Errorf("extractor.log missing args or output:\n%s", log)
	}
	if !regexp.MustCompile(`(?m)^sha256: [0-9a-f]{64}$`).MatchString(log) {
		t.Errorf("extractor.log missing the extractor's sha256:\n%s", log)
	}
}

func TestRunTraceExtractor_NoShards(t *testing.T) {
	res, _ := runFakeExtractor(t, writeFakeExtractor(t, "Collecting:\n  0 shards\n  0 histogram files\n", 0, 0), time.Minute)
	if res.Status != "no_shards" {
		t.Errorf("got %+v", res)
	}
}

// The extractor always adds the last shard from before the window, so a count
// above zero does not mean that there is trace data for the window.
func TestTracesForTheWindow(t *testing.T) {
	now := time.Now().Truncate(time.Second)                        // tar keeps whole seconds
	before, inside := now.Add(-3*time.Hour), now.Add(-time.Minute) // the window is the last 30 minutes
	cases := []struct {
		name          string
		inRange, prev int
		newest        time.Time
		status        string
		reason        string
	}{
		{"before and inside", 3, 2, inside, "ok", ""},
		{"nothing from before", 3, 0, inside, "partial", "beginning"},
		{"old shard only", 0, 1, before, "partial", before.UTC().Format(time.RFC3339)},
		{"one long shard, still written", 0, 1, inside, "ok", ""},
		{"last shard has the time of its start", 0, 1, now.Add(-40 * time.Minute), "ok", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			var buf bytes.Buffer
			gw := gzip.NewWriter(&buf)
			tw := tar.NewWriter(gw)
			for _, h := range []*tar.Header{
				{Name: "h1-traces/shards/a.shard", ModTime: before},
				{Name: "h1-traces/shards/b.shard", ModTime: c.newest},
				{Name: "h1-traces/histograms/c.shard", ModTime: now},
				{Name: "h1-traces/metadata.json", ModTime: now},
			} {
				h.Mode = 0644
				_ = tw.WriteHeader(h)
			}
			tw.Close()
			gw.Close()
			if err := os.WriteFile(filepath.Join(dir, "a.tar.gz"), buf.Bytes(), 0644); err != nil {
				t.Fatal(err)
			}
			script := fmt.Sprintf(`#!/bin/sh
cat >&2 <<'OUT'
verbose: /opt/weka/traces: 9 files match glob *.shard
verbose: /opt/weka/traces: time range [a, b]: %d in-range + %d prev-per-group = %d selected
verbose: /opt/weka/traces/histograms: time range [a, b]: 7 in-range + 7 prev-per-group = 14 selected
Collecting:
  %d shards
  14 histogram files
OUT
cp %s/a.tar.gz host-traces-x.tar.gz
`, c.inRange, c.prev, c.inRange+c.prev, c.inRange+c.prev, dir)
			path := filepath.Join(dir, "fake_extractor")
			if err := os.WriteFile(path, []byte(script), 0755); err != nil {
				t.Fatal(err)
			}
			res, _ := runFakeExtractor(t, path, time.Minute)
			if res.Status != c.status || !strings.Contains(res.Reason, c.reason) {
				t.Errorf("got %s %q, want %s with %q", res.Status, res.Reason, c.status, c.reason)
			}
			if m, _ := json.Marshal(res); !strings.Contains(string(m), fmt.Sprintf(`"shards_in_window":%d`, c.inRange)) {
				t.Errorf("no shards_in_window %d in %s", c.inRange, m)
			}
		})
	}
}

// The journal may start after the window, or have nothing for it.
func TestJournalOldestEntry(t *testing.T) {
	oldest := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
	line := fmt.Sprintf("%d.123456 h1 kernel: up", oldest.Unix())
	utc := oldest.UTC().Format(time.RFC3339)
	for _, c := range []struct {
		name, entries, first string
		since                time.Duration
		want, manifest       string
	}{
		{"reaches back", "text", line, 5 * time.Minute, "", utc},
		{"starts too late", "text", line, 8 * time.Hour, "journal starts at", utc},
		{"nothing in the window", "-- No entries --", line, 5 * time.Minute, "no entries", utc},
		{"no journal", "-- No entries --", "", 8 * time.Hour, "no journal", ""},
		{"oldest entry not known", "text", "", 8 * time.Hour, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := stubPath(t, map[string]string{"journalctl": `case "$*" in
*short-unix*) echo "$*" >> ` + "\"$0.calls\"" + `; [ -n "` + c.first + `" ] && echo "` + c.first + `";;
*) echo "` + c.entries + `";;
esac
exit 0
`})
			head, err := exec.LookPath("/usr/bin/head")
			if err != nil {
				t.Skip(err)
			}
			if err := os.Symlink(head, filepath.Join(dir, "head")); err != nil {
				t.Fatal(err)
			}
			bundle := filepath.Join(t.TempDir(), "b.tar.gz")
			out, _ := captureOutput(t, func() {
				if err := writeArchive(bundle, false, ProfileDefault, time.Now().Add(-c.since), time.Time{}, 5*time.Second, 5*time.Second, true, true, nil, nil, nil, "gzip"); err != nil {
					t.Error(err)
				}
			})
			var warned []string
			for _, l := range strings.Split(out, "\n") {
				if strings.Contains(l, "WARN") && strings.Contains(l, "journal") {
					warned = append(warned, l)
				}
			}
			if c.want == "" && len(warned) > 0 || c.want != "" && (len(warned) != 1 || !strings.Contains(warned[0], c.want)) {
				t.Errorf("want one warning with %q, got %q", c.want, warned)
			}
			var m struct {
				Oldest string `json:"journal_oldest"`
			}
			files, _ := bundleEntries(t, bundle)
			for name, data := range files {
				if strings.HasSuffix(name, "collection_manifest.json") {
					_ = json.Unmarshal([]byte(data), &m)
				}
			}
			if m.Oldest != c.manifest {
				t.Errorf("journal_oldest is %q, want %q", m.Oldest, c.manifest)
			}
			calls, _ := os.ReadFile(filepath.Join(dir, "journalctl.calls"))
			if !strings.Contains(string(calls), "--system") {
				t.Errorf("user journals are not left out: %q", calls)
			}
		})
	}
}

func TestRunTraceExtractor_Failed(t *testing.T) {
	res, files := runFakeExtractor(t, writeFakeExtractor(t, "error: --from: bad time\n", 0, 1), time.Minute)
	if res.Status != "failed" || res.ExitCode != 1 || !strings.Contains(res.Reason, "bad time") {
		t.Errorf("got %+v", res)
	}
	if _, ok := files["root/hosts/h1/traces/extractor.log"]; !ok {
		t.Errorf("extractor.log not written on failure")
	}
}

func TestRunTraceExtractor_Timeout(t *testing.T) {
	start := time.Now()
	res, _ := runFakeExtractor(t, writeFakeExtractor(t, "Collecting:\n", 30, 0), time.Second)
	if res.Status != "timeout" {
		t.Errorf("got %+v", res)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("timeout not enforced: took %s", d)
	}
}

func TestRemoteNodeArgs_TraceDeployFailed(t *testing.T) {
	oldCT, oldPath := collectTraces, resolvedTraceExtractorPath
	collectTraces, resolvedTraceExtractorPath = true, "/x/trace_extractor"
	defer func() { collectTraces, resolvedTraceExtractorPath = oldCT, oldPath }()

	traceDeployFailed.Store("bad-host", "scp failed")
	defer traceDeployFailed.Delete("bad-host")

	has := func(args []string, s string) bool {
		for _, a := range args {
			if a == s {
				return true
			}
		}
		return false
	}
	if args := remoteNodeArgs("good-host", time.Time{}, time.Time{}, nil); !has(args, "--collect-traces") {
		t.Errorf("good host should collect traces: %v", args)
	}
	if args := remoteNodeArgs("bad-host", time.Time{}, time.Time{}, nil); has(args, "--collect-traces") {
		t.Errorf("host with failed extractor deploy should not collect traces: %v", args)
	}
	if tr := hostTraceResult("bad-host", nil); tr == nil || tr.Status != "skipped" {
		t.Errorf("hostTraceResult for failed deploy: %+v", tr)
	}
	cmd := remoteShellCommand("good-host", "/opt/weka/weka-log-collector/wlc", "true", time.Minute)
	if !strings.Contains(cmd, remoteTraceExtractorPath()) {
		t.Errorf("remote cleanup should remove trace_extractor: %s", cmd)
	}
}

// hostArchive builds a gzip'd tar shaped like a --node-only host archive:
// <root>/collection_manifest.json at the top, data under hosts/<host>/.
func hostArchive(t *testing.T, host string, m HostManifest) *bytes.Buffer {
	t.Helper()
	mj, _ := json.Marshal(m)
	var src bytes.Buffer
	gw := gzip.NewWriter(&src)
	tw := tar.NewWriter(gw)
	for _, e := range []struct {
		name string
		data []byte
	}{
		{"old-root/hosts/" + host + "/system/uptime.txt", []byte("up")},
		{"old-root/collection_manifest.json", mj},
	} {
		_ = tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0644, Size: int64(len(e.data))})
		_, _ = tw.Write(e.data)
	}
	tw.Close()
	gw.Close()
	return &src
}

func TestMergeArchive_ReturnsHostManifest(t *testing.T) {
	var out bytes.Buffer
	otw := tar.NewWriter(&out)
	for _, h := range []string{"h1", "h2"} {
		got, err := mergeArchive(otw, hostArchive(t, h, HostManifest{Hostname: h, Traces: &TraceResult{Status: "no_shards"}}), "new")
		if err != nil {
			t.Fatal(err)
		}
		if got == nil || got.Hostname != h || got.Traces == nil || got.Traces.Status != "no_shards" {
			t.Errorf("%s: manifest not returned: %+v", h, got)
		}
	}
	otw.Close()

	names := map[string]bool{}
	tr := tar.NewReader(&out)
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		if names[hdr.Name] {
			t.Errorf("duplicate entry %s in merged archive", hdr.Name)
		}
		names[hdr.Name] = true
	}
	for _, want := range []string{"new/hosts/h1/collection_manifest.json", "new/hosts/h2/collection_manifest.json"} {
		if !names[want] {
			t.Errorf("missing %s; entries: %v", want, names)
		}
	}
	if names["new/collection_manifest.json"] {
		t.Errorf("host manifest left at the bundle root")
	}
}

func TestMergeArchive_UnsafeManifestHostnameStaysAtRoot(t *testing.T) {
	var out bytes.Buffer
	otw := tar.NewWriter(&out)
	if _, err := mergeArchive(otw, hostArchive(t, "h1", HostManifest{Hostname: "../evil"}), "new"); err != nil {
		t.Fatal(err)
	}
	otw.Close()
	tr := tar.NewReader(&out)
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		if strings.Contains(hdr.Name, "..") {
			t.Errorf("unsafe path written: %s", hdr.Name)
		}
	}
}

func TestRemoteKillCommand(t *testing.T) {
	oldCT, oldPath := collectTraces, resolvedTraceExtractorPath
	collectTraces, resolvedTraceExtractorPath = true, "/x/trace_extractor"
	defer func() { collectTraces, resolvedTraceExtractorPath = oldCT, oldPath }()

	cmd := remoteKillCommand("/opt/weka/weka-log-collector/weka-log-collector-123")
	tePat := pkillSelfSafePattern(remoteTraceExtractorPath()) + "( |$)"
	for _, want := range []string{
		"[w]eka-log-collector-123( |$)|" + tePat,
		"rm -f " + remoteDeployPrefix() + "-* /opt/weka/weka-log-collector/[w]eka-log-collector-123 " + pkillSelfSafePattern(remoteTraceExtractorPath()),
	} {
		if !strings.Contains(cmd, want) {
			t.Errorf("kill command %q missing %q", cmd, want)
		}
	}
	if remoteNeedsSudo() && !strings.HasPrefix(cmd, `'sudo' 'sh' '-c' `) {
		t.Errorf("a non-root cleanup must run in a root shell: %q", cmd)
	}
	// The pkill patterns must not match their own command line, must match
	// the real process, and must not match a longer PID.
	for _, c := range []struct{ pat, real, other string }{
		{"[w]eka-log-collector-123( |$)", "/opt/weka/weka-log-collector/weka-log-collector-123 --local", "/opt/weka/weka-log-collector/weka-log-collector-1234 --local"},
		{tePat, remoteTraceExtractorPath() + " --verbose", remoteTraceExtractorPath() + "9 --verbose"},
	} {
		re := regexp.MustCompile(c.pat)
		if re.MatchString(cmd) {
			t.Errorf("pattern %q matches the cleanup command itself", c.pat)
		}
		if !re.MatchString(c.real) || !re.MatchString(strings.Fields(c.real)[0]) {
			t.Errorf("pattern %q does not match the process %q", c.pat, c.real)
		}
		if re.MatchString(c.other) {
			t.Errorf("pattern %q also matches another run %q", c.pat, c.other)
		}
	}
}

func TestRemoteTraceExtractorPathIsPerRun(t *testing.T) {
	p := remoteTraceExtractorPath()
	if p == legacyTraceExtractorPath || !strings.HasPrefix(p, wlcBaseDir+"/trace_extractor-") {
		t.Errorf("remote extractor path should be per-run: %s", p)
	}
}

func TestParseInputTime_Zones(t *testing.T) {
	want := time.Date(2026, 3, 4, 10, 30, 0, 0, time.UTC)
	for _, in := range []string{"2026-03-04T10:30:00Z", "2026-03-04T12:30:00+02:00", "2026-03-04T05:30:00-05:00"} {
		got, err := parseInputTime(in)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if !got.Equal(want) {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
		if got.Location() != time.Local {
			t.Errorf("%s: want local time, got zone %s", in, got.Location())
		}
	}
	local, err := parseInputTime("2026-03-04T10:30")
	if err != nil || !local.Equal(time.Date(2026, 3, 4, 10, 30, 0, 0, time.Local)) {
		t.Errorf("zone-less input should be local: %v %v", local, err)
	}
	if _, err := parseInputTime("yesterday"); err == nil {
		t.Errorf("expected error for unparseable input")
	}
}

func TestRemoteNodeArgs_UTCWindow(t *testing.T) {
	from := time.Date(2026, 3, 4, 12, 30, 15, 0, time.FixedZone("X", 2*3600))
	to := from.Add(45 * time.Minute)
	args := strings.Join(remoteNodeArgs("h", from, to, nil), " ")
	if !strings.Contains(args, "--start-time 2026-03-04T10:30:15Z") || !strings.Contains(args, "--end-time 2026-03-04T11:15:15Z") {
		t.Errorf("remote window not sent as UTC RFC3339 with seconds: %s", args)
	}
	// Round trip: what the remote parses is the same instant.
	got, err := parseInputTime(remoteTimeArg(from))
	if err != nil || !got.Equal(from) {
		t.Errorf("round trip: got %v (%v), want %v", got, err, from)
	}
}

func TestSplitCommaList(t *testing.T) {
	got := splitCommaList([]string{"drives0,compute0", " frontend0 ", ",", "s3"})
	want := []string{"drives0", "compute0", "frontend0", "s3"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestRemoteNodeArgs_ContainerNamesRepeated(t *testing.T) {
	args := remoteNodeArgs("h", time.Time{}, time.Time{}, []string{"drives0", "compute0"})
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--container-name drives0") || !strings.Contains(joined, "--container-name compute0") {
		t.Errorf("each container name must be its own flag: %v", args)
	}
	if strings.Contains(joined, "drives0,compute0") {
		t.Errorf("names must not be comma-joined: %v", args)
	}
	// What the remote receives parses back to the same list.
	var f multiStringFlag
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "--container-name" {
			_ = f.Set(args[i+1])
		}
	}
	if got := splitCommaList([]string(f)); strings.Join(got, ",") != "drives0,compute0" {
		t.Errorf("round trip: %v", got)
	}
}

func TestDeployFailureResults(t *testing.T) {
	hosts := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}
	res := deployFailureResults(hosts, map[string]string{"10.0.0.2": "Permission denied (publickey)"})
	if len(res) != 1 || res[0].Host != "10.0.0.2" || res[0].Err == nil || !strings.Contains(res[0].Err.Error(), "Permission denied") {
		t.Errorf("got %+v", res)
	}
}

const fakeVault = "hvs.FAKE-TEST-VAULT-TOKEN-XXXXXXXXXXXX"

func TestRedactSensitiveYAML_KeepsTimestampAndContext(t *testing.T) {
	cases := []struct{ input, want string }{
		{
			"Nov 25 10:00:01 node-1 kernel: Speculative Store Bypass: Mitigation: SSB disabled",
			"Nov 25 10:00:01 node-1 kernel: Speculative Store Bypass: [REDACTED]",
		},
		{
			"2026-11-25 10:00:01.123 app[42]: password: " + fakePW,
			"2026-11-25 10:00:01.123 app[42]: password: [REDACTED]",
		},
		{"join_secret: abc123", "join_secret: [REDACTED]"},
		{"password:", "password:"}, // no value: unchanged
	}
	for _, tc := range cases {
		if got := string(redactSensitiveYAML([]byte(tc.input))); got != tc.want {
			t.Errorf("got  %q\nwant %q", got, tc.want)
		}
	}
}

func TestRedactSensitiveValues_Assignments(t *testing.T) {
	cases := []struct{ input, want string }{
		{"export VAULT_TOKEN=" + fakeVault, "export VAULT_TOKEN=[REDACTED]"},
		{"DB_PASS=\"" + fakePW + " x\" next", "DB_PASS=[REDACTED] next"},
		{"password = " + fakePW, "password = [REDACTED]"},
		{"GET /api?user=bob&token=" + fakeBearer + "&x=1", "GET /api?user=bob&token=[REDACTED]&x=1"},
		{"A_SECRET=" + fakePW + " B_TOKEN=" + fakeBearer, "A_SECRET=[REDACTED] B_TOKEN=[REDACTED]"},
	}
	for _, tc := range cases {
		if got := string(redactSensitiveValues([]byte(tc.input))); got != tc.want {
			t.Errorf("got  %q\nwant %q", got, tc.want)
		}
	}
}

func TestRedactSensitiveValues_VaultAndWekaCLI(t *testing.T) {
	cases := []struct{ input, want string }{
		{"vault login " + fakeVault, "vault login [REDACTED]"},
		{"weka user login admin " + fakePW, "weka user login admin [REDACTED]"},
		{"weka user passwd " + fakePW + " --username bob", "weka user passwd [REDACTED] --username bob"},
		{"weka user add bob clusteradmin " + fakePW, "weka user add bob clusteradmin [REDACTED]"},
	}
	for _, tc := range cases {
		if got := string(redactSensitiveValues([]byte(tc.input))); got != tc.want {
			t.Errorf("got  %q\nwant %q", got, tc.want)
		}
	}
}

func TestRedactSensitiveValues_AssignmentNoFalsePositives(t *testing.T) {
	for _, in := range []string{
		"PWD=/root",
		"BOOT_IMAGE=/vmlinuz root=/dev/sda1 spec_store_bypass_disable=on",
		"max_token_count=5 token_bucket_size=10",
		"weka user login admin --org default",
		"weka user add bob clusteradmin --posix-uid 1001",
		"tokens: 5",
	} {
		if got := string(redactSensitiveValues([]byte(in))); got != in {
			t.Errorf("false positive:\ninput: %q\ngot:   %q", in, got)
		}
	}
}

func TestBuildWindowedDefaultCmds_Events(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	cmds := buildWindowedDefaultCmdsAt(now.Add(-90*time.Minute), now.Add(-37*time.Minute-30*time.Second), now)
	byName := map[string]string{}
	for _, c := range cmds {
		byName[c.Name] = c.Cmd
	}
	major, warning := byName["weka_events_major"], byName["weka_events_warning"]
	for name, cmd := range map[string]string{"major": major, "warning": warning} {
		for _, want := range []string{"--start-time -2h", "--end-time -37m", "--num-results " + eventsMaxResults} {
			if !strings.Contains(cmd, want) {
				t.Errorf("%s events command %q missing %q", name, cmd, want)
			}
		}
	}
	if !strings.Contains(major, "--severity major") || !strings.Contains(warning, "--severity warning") {
		t.Errorf("severity: major=%q warning=%q", major, warning)
	}
	// Window ending now: no --end-time.
	for _, c := range buildWindowedDefaultCmdsAt(now.Add(-30*time.Minute), now.Add(-20*time.Second), now) {
		if strings.Contains(c.Cmd, "--end-time") {
			t.Errorf("window ending now should not pass --end-time: %q", c.Cmd)
		}
	}
}

func TestRedactSensitiveValues_NoNewlineCrossing(t *testing.T) {
	for _, in := range []string{
		"weka user passwd\nweka status -v",
		"weka user login\nweka status -v",
		"weka user add bob clusteradmin\nweka cluster drive",
		"VAULT_TOKEN=\nHOME=/root",
		"password =\n[server]",
		"--password\nnext-line",
		"Authorization: Bearer\nnext-line",
	} {
		if got := string(redactSensitiveValues([]byte(in))); got != in {
			t.Errorf("match crossed a line break:\ninput: %q\ngot:   %q", in, got)
		}
	}
}

func TestRedactSensitiveValues_WekaUserPasswordForms(t *testing.T) {
	cases := []struct{ input, want string }{
		{"weka user login admin 'P@ss w0rd'", "weka user login admin [REDACTED]"},
		{`weka user login admin "P@ss w0rd" --org acme`, "weka user login admin [REDACTED] --org acme"},
		{"weka user login --org acme admin " + fakePW, "weka user login --org acme admin [REDACTED]"},
		{"weka user login admin " + fakePW + ",x;y", "weka user login admin [REDACTED]"},
		{"weka -H node1 user login admin " + fakePW, "weka -H node1 user login admin [REDACTED]"},
		{"weka user passwd --username bob " + fakePW, "weka user passwd --username bob [REDACTED]"},
		{"weka user add bob clusteradmin --posix-uid 1001 " + fakePW, "weka user add bob clusteradmin --posix-uid 1001 [REDACTED]"},
		{`{"cmd":"weka user login admin ` + fakePW + `","x":1}`, `{"cmd":"weka user login admin [REDACTED]","x":1}`},
	}
	for _, tc := range cases {
		if got := string(redactSensitiveValues([]byte(tc.input))); got != tc.want {
			t.Errorf("got  %q\nwant %q", got, tc.want)
		}
	}
}

func TestRedactSensitive_SecretID(t *testing.T) {
	in := "Nov 25 10:00:01 host app: secret_id=" + fakePW + " role auth: approle"
	got := string(redactSensitive([]byte(in)))
	if strings.Contains(got, fakePW) {
		t.Errorf("secret_id value survived: %q", got)
	}
	if !strings.HasPrefix(got, "Nov 25 10:00:01 host app: ") {
		t.Errorf("line context lost: %q", got)
	}
}

func TestRedactAssignments_StringBoundaries(t *testing.T) {
	cases := []struct{ input, want string }{
		{`{"url":"https://h/api?token=","next":"value"}`, `{"url":"https://h/api?token=","next":"value"}`},
		{`["PATH=/usr/bin","VAULT_TOKEN=","HOME=/root"]`, `["PATH=/usr/bin","VAULT_TOKEN=","HOME=/root"]`},
		{`["A_TOKEN=","B_TOKEN=` + fakePW + `"]`, `["A_TOKEN=","B_TOKEN=[REDACTED]"]`},
		{`export DB_PASSWORD=\"` + fakePW + `\" && run`, `export DB_PASSWORD=[REDACTED] && run`},
		{`"cmd":"export DB_PASSWORD=\"` + fakePW + `\" && run"`, `"cmd":"export DB_PASSWORD=[REDACTED] && run"`},
		{"GITHUB_TOKEN= HOME=/root", "GITHUB_TOKEN= HOME=/root"},
		{"API_KEY= --y", "API_KEY= --y"},
		{"(hostId=1, secret=" + fakePW + ")", "(hostId=1, secret=[REDACTED])"},
		{"Config{user=bob, password=" + fakePW + "}", "Config{user=bob, password=[REDACTED]}"},
	}
	for _, tc := range cases {
		if got := string(redactSensitiveValues([]byte(tc.input))); got != tc.want {
			t.Errorf("got  %s\nwant %s", got, tc.want)
		}
	}
}

func TestRedactSensitive_QuotedKeysInText(t *testing.T) {
	cases := []struct{ input, want string }{
		{
			"# command: journalctl\nNov 25 10:00:01 h weka-agent[1]:     \"access_token\": \"" + fakeBearer + "\",",
			"# command: journalctl\nNov 25 10:00:01 h weka-agent[1]:     \"access_token\": \"[REDACTED]\",",
		},
		{"log: {'password': '" + fakePW + "', 'user': 'bob'}", "log: {'password': '[REDACTED]', 'user': 'bob'}"},
		{`msg="{\"refresh_token\": \"` + fakeBearer + `\", \"x\": 1}"`, `msg="{\"refresh_token\": \"[REDACTED]\", \"x\": 1}"`},
		{`{"Authorization": "Bearer ` + fakeBearer + `"}`, `{"Authorization": "[REDACTED]"}`},
	}
	for _, tc := range cases {
		if got := string(redactSensitive([]byte(tc.input))); got != tc.want {
			t.Errorf("got  %q\nwant %q", got, tc.want)
		}
	}
}

func TestRedactSensitive_MoreCLIPasswords(t *testing.T) {
	cases := []struct{ input, want string }{
		{"weka smb domain join Administrator " + fakePW, "weka smb domain join Administrator [REDACTED]"},
		{"weka smb domain leave Administrator " + fakePW, "weka smb domain leave Administrator [REDACTED]"},
		{"weka tenant create acme admin " + fakePW + " --ssd-quota 1TB", "weka tenant create acme admin [REDACTED] --ssd-quota 1TB"},
		{"weka org create acme admin " + fakePW, "weka org create acme admin [REDACTED]"},
		{"weka user ldap setup-ad ldap://dc1 corp.local reader " + fakePW, "weka user ldap setup-ad ldap://dc1 corp.local reader [REDACTED]"},
		{"weka user ldap setup ldap://h dc=x,dc=y person uid group member gid reader " + fakePW, "weka user ldap setup ldap://h dc=x,dc=y person uid group member gid reader [REDACTED]"},
		{"weka nfs ldap setup-ad-nokrb dc1 corp.local nfs01 Administrator " + fakePW, "weka nfs ldap setup-ad-nokrb dc1 corp.local nfs01 Administrator [REDACTED]"},
		{"weka nfs ldap setup-openldap ldap1 example.com cn=reader,dc=example,dc=com " + fakePW, "weka nfs ldap setup-openldap ldap1 example.com cn=reader,dc=example,dc=com [REDACTED]"},
	}
	for _, tc := range cases {
		if got := string(redactSensitive([]byte(tc.input))); got != tc.want {
			t.Errorf("got  %q\nwant %q", got, tc.want)
		}
	}
	// Without the password the CLI prompts; nothing to redact.
	for _, in := range []string{"weka smb domain join Administrator", "weka user ldap setup-ad ldap://dc1 corp.local reader", "weka tenant create acme admin"} {
		if got := string(redactSensitive([]byte(in))); got != in {
			t.Errorf("false positive: %q -> %q", in, got)
		}
	}
}

func TestRedactSensitive_ConfigCredentialNames(t *testing.T) {
	cases := []struct{ input, want string }{
		{"ldap_default_authtok = " + fakePW, "ldap_default_authtok = [REDACTED]"},
		{"MYSQL_PWD=" + fakePW, "MYSQL_PWD=[REDACTED]"},
	}
	for _, tc := range cases {
		if got := string(redactSensitive([]byte(tc.input))); got != tc.want {
			t.Errorf("got  %q\nwant %q", got, tc.want)
		}
	}
	for _, in := range []string{
		"Token timeouts used for authentication were updated: access=1d, refresh=30d, max_mount_token=30d",
		"PWD=/root OLDPWD=/home",
	} {
		if got := string(redactSensitive([]byte(in))); got != in {
			t.Errorf("non-secret value redacted:\ninput: %q\ngot:   %q", in, got)
		}
	}
}

func TestRedactSensitive_PreservesLayout(t *testing.T) {
	for _, in := range []string{"", "\n", "a\nb", "a\nb\n", "\n\nx\n\n", "no secrets here\nweka status\n"} {
		if got := string(redactSensitive([]byte(in))); got != in {
			t.Errorf("layout changed: %q -> %q", in, got)
		}
	}
	in := "l1\npassword: " + fakePW + "\nl3\n"
	if got := string(redactSensitive([]byte(in))); got != "l1\npassword: [REDACTED]\nl3\n" {
		t.Errorf("got %q", got)
	}
}

func TestExecutableTraceExtractor(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "te-0644")
	if err := os.WriteFile(plain, []byte("#!/bin/sh\n"), 0644); err != nil {
		t.Fatal(err)
	}
	p, cleanup, err := executableTraceExtractor(plain)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	orig, _ := os.Stat(plain)
	if p == plain || fi.Mode()&0111 == 0 || orig.Mode().Perm() != 0644 {
		t.Errorf("want an executable copy and the original untouched: path=%s mode=%v orig=%v", p, fi.Mode(), orig.Mode())
	}
	cleanup()
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Errorf("cleanup did not remove %s", p)
	}

	exe := filepath.Join(dir, "te-0755")
	_ = os.WriteFile(exe, []byte("#!/bin/sh\n"), 0755)
	if p, _, err := executableTraceExtractor(exe); err != nil || p != exe {
		t.Errorf("executable file should be used as is: %s %v", p, err)
	}
}

func TestRemoteNodeArgs_TraceSkipReason(t *testing.T) {
	oldCT, oldPath := collectTraces, resolvedTraceExtractorPath
	collectTraces, resolvedTraceExtractorPath = true, "/x/trace_extractor"
	defer func() { collectTraces, resolvedTraceExtractorPath = oldCT, oldPath }()
	traceDeployFailed.Store("bad-host", "scp: write failed\nno space left")
	defer traceDeployFailed.Delete("bad-host")

	args := remoteNodeArgs("bad-host", time.Time{}, time.Time{}, nil)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--trace-skip-reason trace_extractor deploy failed: scp: write failed no space left") {
		t.Errorf("deploy-failed host should get a one-line --trace-skip-reason: %q", args)
	}
	if strings.Contains(joined, "--collect-traces") {
		t.Errorf("deploy-failed host must not get --collect-traces: %q", args)
	}
}

func TestRunTraceExtractor_Reasons(t *testing.T) {
	res, _ := runFakeExtractor(t, writeFakeExtractor(t, "verbose: /opt/weka/traces: 0 files match glob *.shard\nCollecting:\n  0 shards\n  0 histogram files\n", 0, 0), time.Minute)
	if res.Status != "no_shards" || res.Reason != "no shard files in the trace directory" {
		t.Errorf("empty dir: %+v", res)
	}
	res, _ = runFakeExtractor(t, writeFakeExtractor(t, "verbose: /opt/weka/traces: 3 files match glob *.shard\nverbose: /opt/weka/traces: 3 skipped (parse), 0 skipped (filter), 0 remaining\nCollecting:\n  0 shards\n", 0, 0), time.Minute)
	if res.Status != "no_shards" || !strings.Contains(res.Reason, "none of the 3 shard files") {
		t.Errorf("all unparsed: %+v", res)
	}
	res, _ = runFakeExtractor(t, writeFakeExtractor(t, sampleExtractorOutput, 30, 0), time.Second)
	if res.Status != "timeout" || res.Shards != 0 || !strings.Contains(res.Reason, "42 shards had been selected") {
		t.Errorf("timeout: %+v", res)
	}
	res, _ = runFakeExtractor(t, writeFakeExtractor(t, "Writing x ...\n", 0, 3), time.Minute)
	if res.Status != "failed" || !strings.HasPrefix(res.Reason, "exit status 3: Writing x") {
		t.Errorf("exit 3: %+v", res)
	}
}

func TestRunCommand_MinTimeout(t *testing.T) {
	r, out := runCommand(CommandSpec{Name: "slow", Cmd: "sleep 1; echo done", MinTimeout: 10 * time.Second}, 200*time.Millisecond)
	if r.Error != "" || !strings.Contains(string(out), "done") {
		t.Errorf("MinTimeout not applied: %+v %q", r, out)
	}
}

func TestBuildWindowedDefaultCmds_FutureStartAndTimeout(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	for _, c := range buildWindowedDefaultCmdsAt(now.Add(3*time.Hour), time.Time{}, now) {
		if strings.Contains(c.Cmd, "--start-time --") || strings.Contains(c.Cmd, "--start-time -0h") {
			t.Errorf("bad start offset: %q", c.Cmd)
		}
		if c.MinTimeout < eventsMinTimeout {
			t.Errorf("%s: MinTimeout %s", c.Name, c.MinTimeout)
		}
	}
}

func TestOneLine(t *testing.T) {
	if got := oneLine("a\n  b\tc ", 100); got != "a b c" {
		t.Errorf("got %q", got)
	}
	if got := oneLine("abcdef", 3); got != "abc" {
		t.Errorf("got %q", got)
	}
}

func TestRedactAssignments_NoLeaks(t *testing.T) {
	// Each of these must lose the secret (round-3 review: an earlier
	// structure-preserving heuristic let them through).
	for _, in := range []string{
		`bash -c "export PGPASSWORD='` + fakePW + `'"`,
		`"cmd": "export VAULT_TOKEN='` + fakePW + `'"`,
		`sh -c 'export DB_PASSWORD="` + fakePW + `"'`,
		`<user name="bob" password="` + fakePW + `"/>`,
		`login failed, password="` + fakePW + `".`,
		`login failed: password="` + fakePW + `": bad`,
		`Environment="DB_PASSWORD='` + fakePW + `'"`,
		`[{"env":"VAULT_TOKEN='` + fakePW + `'"}]`,
		"DB_PASSWORD=Xy)9k}Lm]" + fakePW,
		"export API_TOKEN=ab]" + fakePW,
		"client_secret=ab}" + fakePW,
		"password=)" + fakePW,
		"AWS_SECRET_ACCESS_KEY=/3kRtYbE9xQ+" + fakePW,
		"aws_secret_access_key = /3kRtYbE9xQ+" + fakePW,
		"WEKA_TOKEN=/opt/weka/" + fakePW,
	} {
		got := string(redactSensitive([]byte(in)))
		if strings.Contains(got, fakePW) {
			t.Errorf("secret leaked:\ninput: %q\ngot:   %q", in, got)
		}
	}
	// A duration-shaped value ("2024y") under a password name is still a
	// password. Built from parts so secret scanners do not flag the test.
	durationShaped := "DB_" + "PASSWORD=" + "2024" + "y"
	if got := string(redactSensitive([]byte(durationShaped))); got != "DB_PASSWORD=[REDACTED]" {
		t.Errorf("duration-shaped password kept: %q", got)
	}
	// Structure that must survive.
	for in, want := range map[string]string{
		`\"VAULT_TOKEN=\",\"PATH=/usr/bin\"`:        `\"VAULT_TOKEN=\",\"PATH=/usr/bin\"`,
		"(hostId=1, secret=" + fakePW + ")":         "(hostId=1, secret=[REDACTED])",
		"Config{user=bob, password=" + fakePW + "}": "Config{user=bob, password=[REDACTED]}",
		"[password=" + fakePW + "]":                 "[password=[REDACTED]]",
		`{"url":"https://h/api?token=","next":"v"}`: `{"url":"https://h/api?token=","next":"v"}`,
	} {
		if got := string(redactSensitive([]byte(in))); got != want {
			t.Errorf("got  %q\nwant %q", got, want)
		}
	}
}

func TestRedactSensitive_CLIValuelessFlagsAndCase(t *testing.T) {
	for in, want := range map[string]string{
		"weka smb domain join Administrator --debug " + fakePW:      "weka smb domain join Administrator --debug [REDACTED]",
		"weka nfs ldap setup-openldap s d cn=r --force " + fakePW:   "weka nfs ldap setup-openldap s d cn=r --force [REDACTED]",
		"Weka user login admin " + fakePW:                           "Weka user login admin [REDACTED]",
		"weka smb domain join Administrator " + fakePW + " --debug": "weka smb domain join Administrator [REDACTED] --debug",
	} {
		if got := string(redactSensitive([]byte(in))); got != want {
			t.Errorf("got  %q\nwant %q", got, want)
		}
	}
}

// refRedactAll is redactSensitive without any prefilter: every pass on every
// line. The fast path must give byte-identical output.
func refRedactAll(b []byte) []byte {
	isJSON := isJSONDocument(b)
	b = redactNameValuePairs(redactSensitiveJSON(redactPEM(b)))
	lines := bytes.Split(b, []byte("\n"))
	for i, line := range lines {
		lines[i] = redactLine(line, nil, isJSON, false)
	}
	return redactSplitFlagValues(bytes.Join(lines, []byte("\n")))
}

func TestRedactSensitive_PrefilterEquivalence(t *testing.T) {
	src, err := os.ReadFile("main_test.go")
	if err != nil {
		t.Fatal(err)
	}
	extra := strings.Join([]string{
		"password\r: " + fakePW,
		"secret\f: " + fakePW,
		"to\u212aen: " + fakePW,
		"pa\u017f\u017fword=" + fakePW,
		"API_\u212aEY=" + fakePW,
		"Credentials\t: " + fakePW,
		"db PASSS: " + fakePW,
		"tokens =" + fakePW,
		"API-KEYS=" + fakePW,
		"x_PWDS=" + fakePW,
		"to\u212aens: " + fakePW,
		"PASSPHRASE: " + fakePW,
		"Secret-Key: " + fakePW,
		"export S3_SECRET_KEYS=" + fakePW,
		"weka cluster license payg plan-1 " + fakePW,
		"weka s3 bucket migrate attach b1 https://h:9000 AK " + fakePW + " ca.pem",
		"weka local resources join-secret --purge " + fakePW,
		"x --admin-password \"" + fakePW + "\" --y",
		"Proxy-Authorization: Basic " + fakePW,
		`"DB_PASSWORDS" = "` + fakePW + `"`,
		`{'api_key'=>'` + fakePW + `'}`,
		`"to` + "\u212a" + `en"="` + fakePW + `"`,
		`msg="{\"secret\": \"a\\\"` + fakePW + `\"}"`,
		"plain line without anything",
		"Role-ID\t: " + fakePW,
		"MASTER_DEMO_KEYS =" + fakePW,
		"x --demo-role-id " + fakePW,
		"get HTTPS://" + fakePW + "@h/x redis://:" + fakePW + "@h",
		`log {"demo_role_id": "` + fakePW + `", "x`,
		`log {"db_password": "` + fakePW,
		`log {"db_tokens": ["a", "` + fakePW,
		`log {'masterDemoKey': '` + fakePW + `'} {\"roleId\": \"` + fakePW + `\"}`,
		"x: -----BEGIN " + "PRIVATE KEY-----\n" + strings.Repeat("Ab1", 20) + "\nplain line",
		"weka debug smb user bob " + fakePW,
		"weka driver sign a.k a.c " + fakePW,
		"weka cloud update b r id " + fakePW,
		"weka nfs kerberos registration setup-ad s a " + fakePW,
		"sshpass -p " + fakePW,
		"pcs host x -p " + fakePW,
		"ldapsearch -w " + fakePW,
		"ipmitool -P " + fakePW,
		"ipmitool user  set password 2 " + fakePW,
		"curl -sku a:" + fakePW,
		"curl --proxy-user a:" + fakePW,
		"net  ads join -U a%" + fakePW,
		"smbclient -U a%" + fakePW,
		"mysql -p" + fakePW,
		"mariadb-dump -p" + fakePW,
		"aws configure set x.aws_session_token " + fakePW,
		"echo a:" + fakePW + "|chpasswd",
		"printf " + fakePW + " | sudo -S ls",
		strings.Join(auditLines("weka", "user", "login", "admin", fakePW), "\n"),
		"- name: X_TOKEN\n  value: " + fakePW,
		`{"name": "X_SECRET", "value": "` + fakePW + `"} {\"name\": \"X_SECRET\", \"value\": \"` + fakePW + `\"}`,
		`["--demo-token", "` + fakePW + `"] ['--Api-Key','` + fakePW + `']`,
		"\"--demo-token\",\n\"" + fakePW + "\"",
		"- --demo-token\n- " + fakePW,
		"Authorization: Digest a=1, response=" + fakePW,
		"authorization: SRT " + fakePW,
		"AUTHORIZATION=" + fakePW + fakePW,
		strings.Join(auditLines("sh", "-c", "x --tok"+"en "+fakePW), "\n"),
	}, "\n")
	// Content starting with { or [ takes the JSON branches of both
	// functions: a valid document, one cut short, prefixed pod logs, dmesg.
	jsonInputs := []string{
		"{\n  \"join_secret\": [\n    \"" + fakePW + "\"\n  ],\n  \"api-key\": \"" + fakePW + "\",\n  \"note\": \"password: x\"\n}\n",
		"{\n  \"name\": \"c1\",\n  \"auth.token\": \"" + fakePW + "\",\n  \"tokens\": [\n    \"" + fakePW,
		"[pod/op/m] {\"msg\":\"x\",\"auth-token\":\"" + fakePW + "\"}\n[pod/op/m] password: " + fakePW + "\n",
		"[    1.000000] secret_key: " + fakePW + "\n[    1.000001] ok\n",
		"{\n  \"join-secret\": [\n    \"" + fakePW + "\"\n  ],\n  \"db.passwords\": [\n    \"" + fakePW,
		"{\"msg\": \"{\\\"x\\\": 1}\", \"db_pwd\": \"" + fakePW + "\", \"credential\": \"" + fakePW + "\"}\n",
		"{\n  \"to\u212aens\": [\n    \"" + fakePW + "\"\n  ]\n}\n",
		"{\"other\": \"ok\", \"password\": \"abc\\\"def" + fakePW,
		"{\n  \"roleId\": \"" + fakePW + "\",\n  \"password\": {\"hash\": \"" + fakePW + "\"},\n  \"proxy\": \"http://u:" + fakePW + "@h\"\n}\n",
	}
	inputs := [][]byte{src, []byte(strings.ToUpper(string(src))), []byte(extra)}
	for _, s := range jsonInputs {
		inputs = append(inputs, []byte(s))
	}
	for _, in := range inputs {
		fast, ref := redactSensitive(in), refRedactAll(in)
		if !bytes.Equal(fast, ref) {
			fl, rl := bytes.Split(fast, []byte("\n")), bytes.Split(ref, []byte("\n"))
			t.Errorf("fast path differs from reference (%d vs %d lines) for input starting %q", len(fl), len(rl), bytes.SplitN(in, []byte("\n"), 2)[0])
			for i := range fl {
				if i < len(rl) && !bytes.Equal(fl[i], rl[i]) {
					t.Errorf("line %d differs:\nfast: %q\nref:  %q", i, fl[i], rl[i])
				}
			}
		}
	}
	for _, s := range jsonInputs {
		if got := string(redactSensitive([]byte(s))); strings.Contains(got, fakePW) {
			t.Errorf("secret survived in JSON-shaped input:\n%s", got)
		}
	}
	got := string(redactSensitive([]byte(extra)))
	if strings.Count(got, fakePW) != 0 {
		t.Errorf("secret survived in folded/whitespace cases:\n%s", got)
	}
}

func TestRemoteFailure(t *testing.T) {
	log := "weka-log-collector 0.1.0\nProfile: default\n[WARN]  x\n[ERROR] Upload failed: no uploader\nCleanup done\n"
	if err := remoteFailure(1, log); err.Error() != "remote run failed (exit 1): Upload failed: no uploader" {
		t.Errorf("got %v", err)
	}
	if err := remoteFailure(255, "ssh: connect to host x port 22: Connection refused\n"); !strings.HasPrefix(err.Error(), "SSH failed (exit 255): ssh: connect") {
		t.Errorf("got %v", err)
	}
	for _, stderr := range []string{"", "weka-log-collector " + version + "\nProfile: default\n[traces] running\n"} {
		if err := remoteFailure(255, stderr); !strings.HasPrefix(err.Error(), "ssh connection lost") {
			t.Errorf("%q: got %v", stderr, err)
		}
	}
	if err := remoteFailure(255, ""); err.Error() != "ssh connection lost" {
		t.Errorf("got %v", err)
	}
	if err := remoteFailure(2, "a\nlast line\n"); err.Error() != "remote run failed (exit 2): last line" {
		t.Errorf("got %v", err)
	}
}

func TestParseExtractorOutput_ShardVsHistogramParseFailures(t *testing.T) {
	out := "verbose: /opt/weka/traces: 5 files match glob *.shard\n" +
		"verbose: /opt/weka/traces/histograms: 4 skipped (parse), 0 skipped (filter), 0 remaining\n" +
		"verbose: /opt/weka/traces: 1 skipped (parse), 4 skipped (filter), 0 remaining\nCollecting:\n  0 shards\n"
	var r TraceResult
	seen, unparsed := parseExtractorOutput(out, &r)
	if seen != 5 || unparsed != 1 || r.UnparsedFiles != 5 {
		t.Errorf("seen=%d unparsed=%d total=%d", seen, unparsed, r.UnparsedFiles)
	}
}

func TestRedactAssignments_FinalCheckCases(t *testing.T) {
	// Separator-only "values" in compact JSON / argv arrays stay structure.
	for _, in := range []string{
		`["foo token=","-v"]`,
		`["sh","-c","export TOKEN=","--x"]`,
		`["export TOKEN=",""]`,
		`{"Env":["A=1 SECRET_TOKEN=","/opt/bin"]}`,
		`{"a":"x?token=","/b":1}`,
		`{\"args\":[\"export TOKEN=\",\"-v\"]}`,
		`{"a":"x?token=", "next": 1}`,
	} {
		if got := string(redactSensitive([]byte(in))); got != in {
			t.Errorf("structure changed:\ninput: %s\ngot:   %s", in, got)
		}
	}
	// Escaped quotes inside a double-quoted value are part of the value.
	for in, want := range map[string]string{
		`export PGPASSWORD="pa\"ss1" && psql`: `export PGPASSWORD=[REDACTED] && psql`,
		`PASSWORD="ab\"cd"`:                   `PASSWORD=[REDACTED]`,
	} {
		if got := string(redactSensitive([]byte(in))); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
}

func TestRedactSensitive_CLIShortValuelessFlags(t *testing.T) {
	for in, want := range map[string]string{
		"weka smb domain leave -f Administrator '" + fakePW + "'": "weka smb domain leave -f Administrator [REDACTED]",
		"weka smb domain leave Administrator -f '" + fakePW + "'": "weka smb domain leave Administrator -f [REDACTED]",
		"weka user login -U admin " + fakePW:                      "weka user login -U admin [REDACTED]",
		"weka user add -R bob clusteradmin " + fakePW:             "weka user add -R bob clusteradmin [REDACTED]",
		"weka user login --without-agent admin " + fakePW:         "weka user login --without-agent admin [REDACTED]",
		"weka user login --UTC admin " + fakePW:                   "weka user login --UTC admin [REDACTED]",
	} {
		if got := string(redactSensitive([]byte(in))); got != want {
			t.Errorf("got  %q\nwant %q", got, want)
		}
	}
}

func TestRemoteErrorSummary(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plan\n[ERROR] Not enough free space on /opt/weka: only 150 MB available\n[ERROR] Tip: use --output /path\n[ERROR]      Or free up space on /opt/weka first.\n",
			"Not enough free space on /opt/weka: only 150 MB available"},
		{"[ERROR] Tip: use --output to write to a different location\n", "Tip: use --output to write to a different location"},
		{"log\npanic: runtime error: index out of range\n\ngoroutine 1 [running]:\nmain.main()\n\t/build/main.go:7011 +0x1c4\n", "panic: runtime error: index out of range"},
		{"a\nlast\n", "last"},
	}
	for _, c := range cases {
		if got := remoteErrorSummary(c.in); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

func TestCopyExecutable_FailureLeavesNothing(t *testing.T) {
	src := filepath.Join(t.TempDir(), "te")
	_ = os.WriteFile(src, []byte("#!/bin/sh\n"), 0644)
	if _, err := copyExecutable(src, filepath.Join(t.TempDir(), "missing-dir")); err == nil {
		t.Errorf("expected an error for a missing directory")
	}
	dir := t.TempDir()
	p, err := copyExecutable(src, dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0755 || filepath.Dir(p) != dir {
		t.Errorf("copy %s mode %v", p, fi.Mode())
	}
}

// fakeKubectl puts a kubectl script on PATH that sleeps, then prints "ok".
func fakeKubectl(t *testing.T, sleepSecs int) {
	t.Helper()
	dir := t.TempDir()
	script := fmt.Sprintf("#!/bin/sh\nsleep %d\necho ok\n", sleepSecs)
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestKubectlRunner_TimeoutIsDistinct(t *testing.T) {
	fakeKubectl(t, 1)
	kc := &kubectlRunner{timeout: 300 * time.Millisecond}
	start := time.Now()
	_, err := kc.execInPod("ns", "pod", "", "weka", "events")
	if !errors.Is(err, errKubectlTimeout) {
		t.Fatalf("want errKubectlTimeout, got %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("timeout not enforced: %s", d)
	}
	// A longer per-call timeout lets the same command finish.
	out, err := kc.execInPodTimeout(10*time.Second, "ns", "pod", "", "weka", "events")
	if err != nil || !strings.Contains(string(out), "ok") {
		t.Errorf("execInPodTimeout: %q %v", out, err)
	}
}

func TestK8sEventsCommandHasMinTimeout(t *testing.T) {
	found := false
	for _, spec := range clusterWideCLICommands {
		if strings.Join(spec.cmd[:2], " ") == "weka events" {
			found = true
			if k8sCommandMinTimeout[spec.name] < eventsMinTimeout {
				t.Errorf("%s: min timeout %s, want at least %s", spec.name, k8sCommandMinTimeout[spec.name], eventsMinTimeout)
			}
		}
	}
	if !found {
		t.Errorf("no weka events command in clusterWideCLICommands")
	}
	for name := range k8sCommandMinTimeout {
		ok := false
		for _, spec := range clusterWideCLICommands {
			ok = ok || spec.name == name
		}
		if !ok {
			t.Errorf("k8sCommandMinTimeout names unknown command %s", name)
		}
	}
}

func TestRedactSplitFlagValues_DescribeArgs(t *testing.T) {
	in := "    Args:\n      --log-level\n      debug\n      --api-token\n      " + fakeBearer + "\n      --join-secret\n      --next-flag\n    Ready: True\n"
	want := "    Args:\n      --log-level\n      debug\n      --api-token\n      [REDACTED]\n      --join-secret\n      --next-flag\n    Ready: True\n"
	if got := string(redactSensitive([]byte(in))); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if got := string(redactSensitive([]byte("--password\n"))); got != "--password\n" {
		t.Errorf("flag with nothing after it changed: %q", got)
	}
}

func TestRedactSensitive_PrefixedPodLogsGetKeyPass(t *testing.T) {
	in := "[pod/cl-compute-1/weka-container] 2026-11-27 10:00:01 setup password: " + fakePW + "\n[pod/cl-compute-1/weka-container] ok\n"
	got := string(redactSensitive([]byte(in)))
	if strings.Contains(got, fakePW) {
		t.Errorf("prefixed pod log line not redacted:\n%s", got)
	}
	if isJSONDocument([]byte(in)) || isJSONDocument([]byte("[    0.000000] Linux version")) {
		t.Errorf("log text classified as a JSON document")
	}
	if !isJSONDocument([]byte(` {"a": 1, "join_secret": ["x"]}`)) || !isJSONDocument([]byte("[\n {\"a\": 1}\n]\n")) {
		t.Errorf("real JSON not classified as a JSON document")
	}
}

// JSON that does not parse (cut short by a command timeout, or followed by a
// trailer line) still gets the whole-document pass, the only one that
// redacts a multi-line array such as join_secret.
func TestRedactSensitive_InvalidJSONGetsArrayPass(t *testing.T) {
	doc := "{\n  \"name\": \"c1\",\n  \"join_secret\": [\n    \"" + fakePW + "\"\n  ],\n  \"other\": \"ok\""
	cutIn := "{\n  \"other\": \"ok\",\n  \"join_secret\": [\n    \""
	for name, in := range map[string]string{
		"truncated":          doc + ",\n  \"more\": [\n    \"x",
		"trailer":            doc + "\n}\nerror: command timed out\n",
		"array top level":    "[\n {\"other\": \"ok\", \"join_secret\": [\n   \"" + fakePW + "\"\n ]},\n {\"a\": ",
		"cut inside array":   cutIn + fakePW + "\"\n",
		"cut inside value":   cutIn + fakePW,
		"bracket in value":   cutIn + "x]" + fakePW,
		"cut on one line":    `{"other": "ok", "join_secret": ["` + fakePW + `"`,
		"cut after an entry": cutIn + "a\", \"" + fakePW,
		"escaped quote":      cutIn + "a\\\"]\", \"" + fakePW,
		"cut scalar":         "{\"other\": \"ok\", \"password\": \"" + fakePW,
		"cut scalar lines":   "{\n  \"other\": \"ok\",\n  \"join_secret\": \"" + fakePW,
		"cut after escape":   "{\"other\": \"ok\", \"password\": \"abc\\\"def" + fakePW,
	} {
		if isJSONDocument([]byte(in)) {
			t.Fatalf("%s: test input parses as JSON", name)
		}
		got := string(redactSensitive([]byte(in)))
		if strings.Contains(got, fakePW) {
			t.Errorf("%s: join_secret array not redacted:\n%s", name, got)
		}
		if !strings.Contains(got, `"other": "ok"`) {
			t.Errorf("%s: unrelated key changed:\n%s", name, got)
		}
	}
	// Valid JSON never ends inside an array or string, so the end-of-content
	// passes leave it alone, also with escaped quotes and backslashes.
	for _, in := range []string{
		`{"tokens": ["a", "b"], "x": 1}`,
		"{\"join_secret\": [\n  \"[REDACTED]\"\n]}\n",
		`{"tokens": [["a"],["b"]]}`,
		`{"tokens": ["a\"b"], "x": 1}`,
		`{"tokens": ["a\\"], "password": "c\\", "x": "y"}`,
		`{"password": "a\"b", "x": 1}`,
	} {
		if jsonUnclosedArrayRe.MatchString(in) || jsonUnclosedValueRe.MatchString(in) {
			t.Errorf("end-of-content pattern matched valid JSON %q", in)
		}
		if got := string(redactSensitive([]byte(in))); !strings.HasSuffix(strings.TrimSpace(got), "}") {
			t.Errorf("valid JSON lost its end: %q -> %q", in, got)
		}
	}
	// An escaped quote inside a credential value no longer ends it.
	if got := string(redactSensitive([]byte(`{"password": "abc\"` + fakePW + `", "x": 1}`))); strings.Contains(got, fakePW) || !strings.Contains(got, `"x": 1`) {
		t.Errorf("escaped quote in value: %q", got)
	}
	if got := string(redactSensitive([]byte(`{"tokens": ["a\"` + fakePW + `"], "x": 1}`))); strings.Contains(got, fakePW) || !strings.Contains(got, `"x": 1`) {
		t.Errorf("escaped quote in array: %q", got)
	}
}

// Credential forms that other patterns already covered for the same name:
// positional join secrets on the weka CLI, quoted flag values, secret_key,
// passphrase, other Authorization schemes and hyphenated or dotted JSON keys.
// Seventh Bugbot pass: quoted assignment names, argv values with spaces on
// their own line, and escaped-JSON values holding an escaped quote.
func TestRedactSensitive_QuotedNamesSplitArgsEscapedValues(t *testing.T) {
	for _, c := range []struct{ in, keep string }{
		{`"PASSWORD"="` + fakePW + `"`, ""},
		{`export "DB_PASSWORD"="` + fakePW + `"`, "export"},
		{`{"password"=>"` + fakePW + `", "user"=>"x"}`, `"user"=>"x"`},
		{`{"password" => "` + fakePW + `"}`, ""},
		{`"password" = "` + fakePW + `"`, ""},
		{`'secret'='` + fakePW + `'`, ""},
		{"    Args:\n      --api-token\n      " + fakePW + " tail of the value\n      --other\n", "--other"},
		{"      --password\n      \"" + fakePW + " with spaces\"\n", ""},
		{`msg="{\"password\": \"ab\\\"` + fakePW + `\", \"x\": 1}"`, `\"x\": 1`},
		{`msg="{\"token\": \"` + fakePW + `\\\\\", \"x\": 1}"`, `\"x\": 1`},
		{`{"cmd": "x \"password\"=\"` + fakePW + `\""}`, `{"cmd": "x \"password\"=`},
		{`password=>` + fakePW, "password=>"},
		{`x "password"=>"` + fakePW + `"`, ""},
		{`{"cmd": "x --admin-password \"ab\\\"` + fakePW + `\" --y"}`, "--y"},
		{`{"cmd": "export DB_PASSWORD=\"ab\\\"` + fakePW + `\""}`, "export DB_PASSWORD="},
	} {
		got := string(redactSensitive([]byte(c.in)))
		if strings.Contains(got, fakePW) || strings.Contains(got, "tail of the value") || !strings.Contains(got, c.keep) {
			t.Errorf("in  %q\ngot %q", c.in, got)
		}
	}
	// The end of one string and the start of the next stays a boundary.
	for _, in := range []string{`["VAULT_TOKEN=","HOME=/root"]`, `[\"VAULT_TOKEN=\",\"HOME=/root\"]`} {
		if got := string(redactSensitive([]byte(in))); got != in {
			t.Errorf("boundary changed: %q -> %q", in, got)
		}
	}
}

func TestRedactSensitive_SiblingForms(t *testing.T) {
	for _, in := range []string{
		"weka cluster container join-secret 3 " + fakePW,
		"weka local resources join-secret " + fakePW,
		"weka local resources join-secret --purge " + fakePW,
		"weka local resources join-secret -C drives0 " + fakePW,
		"weka cluster container join-token 3 " + fakePW,
		"weka local resources join-token " + fakePW,
		"weka cluster license payg plan-1 " + fakePW,
		"weka s3 bucket migrate attach b1 https://10.0.0.1:9000 AKEXAMPLE " + fakePW + " /root/ca.pem",
		"weka cluster create h1 h2 --admin-password \"" + fakePW + "\" --join-secret 'x" + fakePW + "'",
		"weka local setup container --join-secret \"" + fakePW + "\"",
		"weka fs tier s3 add obs --secret-key \"" + fakePW + "\"; echo done",
		"Access-Key: AKEXAMPLE\nSecret-Key: " + fakePW + "\nSession-Token: x",
		"secret_key: " + fakePW,
		"    secretKey: " + fakePW,
		"secret_key = " + fakePW,
		"export S3_SECRET_KEY=" + fakePW,
		"obs_add(name='obs1', secret_key='" + fakePW + "')",
		"passphrase: " + fakePW,
		"  ssl_key_passphrase: " + fakePW,
		"PASSPHRASES: " + fakePW,
		"curl -sk -H 'Authorization: Basic " + fakePW + "' https://h:14000/api/v2/cluster",
		"Proxy-Authorization: Basic " + fakePW,
		"Authorization: Negotiate " + fakePW,
		"Authorization: NTLM " + fakePW,
		"Authorization: Bearer \"" + fakePW + "\"",
		"Authorization: ApiKey " + fakePW,
		"Authorization: SSWS " + fakePW,
		"Authorization: AWS AKEXAMPLE:" + fakePW,
		"weka cluster container join-secret -H 10.0.0.1 3 " + fakePW,
		"weka cluster license payg -H backend1 plan-1 " + fakePW,
		"weka s3 bucket migrate attach -H backend1 b1 https://h:9000 AK " + fakePW + " ca.pem",
		"weka user login -H 10.0.0.1 admin " + fakePW,
		`{"cmd": "weka local setup container --join-secret '` + fakePW + `'"}`,
		`sh -c 'weka cluster create h1 h2 --admin-password "` + fakePW + `"'`,
		`  command: ["sh", "-c", "weka local setup container --join-secret '` + fakePW + `'"]`,
		`{"cmd": "weka cluster create h1 --admin-password \"` + fakePW + `\""}`,
		`run --password "ab\" ` + fakePW + `"`,
		`weka x --admin-pass="` + fakePW + `"`,
		`weka x --db-pwd='` + fakePW + `'`,
		`weka x --api-auth="` + fakePW + `", next`,
		`{"join-secret": "` + fakePW + `"}`,
		"headers={'Host': 'h', 'x-amz-security-token': '" + fakePW + "'}",
		`{"X-Auth-Token": "` + fakePW + `"}`,
		`msg="{\"client-secret\": \"` + fakePW + `\"}"`,
		`{"spring.datasource.password": "` + fakePW + `"}`,
		`[pod/a/b] kubectl.kubernetes.io/last-applied-configuration: {"data":{"access-token":"` + fakePW + `"}}`,
		"{\"tokens-v2\": [\n  \"" + fakePW + "\"\n], \"x\": 1}\n",
	} {
		if got := string(redactSensitive([]byte(in))); strings.Contains(got, fakePW) {
			t.Errorf("not redacted: %q", got)
		}
	}
	for _, in := range []string{
		`cmd="weka local setup container --join-secret ", next="foo"`,
		`{"cmd": "weka local setup container --join-secret ", "x": "y"}`,
		"weka local resources join-secret --help",
		"weka cluster container join-secret",
		"        secretKeyRef:",
		"  - key: node-role.kubernetes.io/control-plane",
		"partition_key: id",
		"weka cluster container join-secret -H 10.0.0.1 --help",
	} {
		if got := string(redactSensitive([]byte(in))); got != in {
			t.Errorf("changed: %q -> %q", in, got)
		}
	}
}

// redactSensitiveValues runs the same value passes as redactLine, so the
// table tests that use it see the quoted-flag pass too.
func TestRedactSensitiveValues_MatchesLinePass(t *testing.T) {
	for _, in := range []string{
		"x --admin-password \"" + fakePW + "\" --y",
		"x --join-secret='" + fakePW + "'",
		"Authorization: Basic " + fakePW,
	} {
		vals := string(redactSensitiveValues([]byte(in)))
		line := string(redactLine([]byte(in), nil, true, false))
		if strings.Contains(vals, fakePW) || vals != line {
			t.Errorf("redactSensitiveValues %q, redactLine %q", vals, line)
		}
	}
}

// hasQuotedCredentialKey gates the quoted-key patterns, so it must be true
// wherever one of them matches.
func TestHasQuotedCredentialKey_CoversPatterns(t *testing.T) {
	src, err := os.ReadFile("main_test.go")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(src)+"\n"+strings.ToUpper(string(src)), "\n")
	lines = append(lines,
		"{\"a-b.password\"\n  :\n  [\"x\"]}",
		"x 'Secret-Key' :\t'v'",
		`{"API_KEY":"v"}`,
		`"a"b-token": "v"`,
	)
	matched := 0
	for _, l := range lines {
		b := []byte(l)
		if foldsToASCII(b) {
			continue
		}
		lower := asciiLower(b)
		if jsonSensitiveValueRe.Match(b) || jsonSensitiveArrayRe.Match(b) || jsonUnclosedArrayRe.Match(b) || jsonUnclosedValueRe.Match(b) {
			matched++
			if !hasQuotedCredentialKey(lower, '"') {
				t.Errorf("gate false but a double-quoted pattern matches: %q", l)
			}
		}
		if jsonSingleQuotedValueRe.Match(b) {
			matched++
			if !hasQuotedCredentialKey(lower, '\'') {
				t.Errorf("gate false but the single-quoted pattern matches: %q", l)
			}
		}
	}
	if matched < 20 {
		t.Errorf("only %d lines matched a pattern; the check is too weak", matched)
	}
}

// hasCredentialHint gates the name patterns of redactSensitiveJSON.
func TestHasCredentialHint_CoversNames(t *testing.T) {
	src, err := os.ReadFile("main_test.go")
	if err != nil {
		t.Fatal(err)
	}
	names := regexp.MustCompile(`[\w.-]+`).FindAll(append(src, " KEY_PEM demo_keybytes to\u212aen"...), -1)
	matched := 0
	for _, name := range names {
		for _, v := range []string{`"`, `[`, `[1`, `{`, `1`} {
			if isSecretJSON(name, []byte(v)) {
				matched++
				if !hasCredentialHint(name) {
					t.Errorf("gate false but %q with a value %s is a secret", name, v)
				}
			}
		}
	}
	if matched < 100 {
		t.Errorf("only %d matches; the check is too weak", matched)
	}
}

// A credential key with nothing after its colon (a YAML parent key) has no
// value on that line: the line, trailing spaces and CR included, stays.
func TestRedactSensitive_KeyWithoutValueUnchanged(t *testing.T) {
	for _, in := range []string{
		"apiVersion: v1\r\nkind: ServiceAccount\r\nsecrets:\r\n- name: default-token-abcde\r\n",
		"secrets:   \n- name: x\n",
		"credentials:\t\n  user: x\n",
	} {
		if got := string(redactSensitive([]byte(in))); got != in {
			t.Errorf("changed: %q -> %q", in, got)
		}
	}
	if got := string(redactSensitive([]byte("password: " + fakePW + "\r\n"))); strings.Contains(got, fakePW) {
		t.Errorf("value with CRLF not redacted: %q", got)
	}
}

// Plural key names hold credentials as often as singular ones.
func TestRedactSensitive_PluralKeys(t *testing.T) {
	for _, in := range []string{
		"credentials: " + fakePW,
		"2026-11-28T10:00:01Z host app[1]: ldap passwords : " + fakePW,
		"  API_KEYS:" + fakePW,
		"secrets:\t" + fakePW,
		"DB_PASSWORDS=" + fakePW,
		"export VAULT_TOKENS=" + fakePW,
		"aws_access_keys = " + fakePW,
		"https://x/cb?client_secrets=" + fakePW + "&a=1",
	} {
		if got := string(redactSensitive([]byte(in))); strings.Contains(got, fakePW) {
			t.Errorf("plural key not redacted: %q", got)
		}
	}
	for _, in := range []string{"max_token_count=5", "spec_store_bypass_disable=on", "tokenizer: bpe"} {
		if got := string(redactSensitive([]byte(in))); got != in {
			t.Errorf("non-credential name changed: %q -> %q", in, got)
		}
	}
}

func TestRemoteRunTimeout(t *testing.T) {
	oldCT, oldPath, oldTT := collectTraces, resolvedTraceExtractorPath, traceTimeout
	defer func() { collectTraces, resolvedTraceExtractorPath, traceTimeout = oldCT, oldPath, oldTT }()
	base := 10 * time.Minute

	collectTraces, resolvedTraceExtractorPath = false, ""
	if got := remoteRunTimeout(base, "h", false); got != base {
		t.Errorf("no traces: got %s, want %s", got, base)
	}

	collectTraces, resolvedTraceExtractorPath = true, "/x/trace_extractor"
	traceDeployFailed.Store("bad-host", "scp failed")
	defer traceDeployFailed.Delete("bad-host")
	if got := remoteRunTimeout(base, "bad-host", false); got != base {
		t.Errorf("deploy failed: got %s, want %s", got, base)
	}
	for _, c := range []struct {
		trace  time.Duration
		upload bool
		want   time.Duration
	}{
		{15 * time.Minute, false, base + 30*time.Minute},
		{time.Second, false, base + time.Second + minTraceStreamAllowance},
		{time.Hour, false, base + 2*time.Hour},
		{15 * time.Minute, true, base + 15*time.Minute + traceUploadAllowance},
	} {
		traceTimeout = c.trace
		if got := remoteRunTimeout(base, "h", c.upload); got != c.want {
			t.Errorf("trace-timeout %s upload=%v: got %s, want %s", c.trace, c.upload, got, c.want)
		}
		// remoteRun, used by both remote paths, puts the same limit into
		// the remote timeout(1) command.
		limit, cmd := remoteRun("h", "/opt/x/wlc", "true", base, c.upload)
		if want := fmt.Sprintf("timeout -k 60 %d ", int(c.want.Seconds())); limit != c.want || !strings.Contains(cmd, want) {
			t.Errorf("remoteRun upload=%v: limit %s, command %q, want %q", c.upload, limit, cmd, want)
		}
	}
	// The two remote paths build their commands with the right limit.
	traceTimeout = 15 * time.Minute
	from, to := time.Unix(1764320400, 0), time.Unix(1764322200, 0)
	limit, cmd := collectRemoteCommand("h", "/opt/x/wlc", "default", from, to, nil, time.Minute)
	if want := 5*time.Minute + 2*wekaStatusTimeout + 30*time.Minute; limit != want || !strings.Contains(cmd, fmt.Sprintf("timeout -k 60 %d ", int(want.Seconds()))) || !strings.Contains(cmd, "'--output' '-'") || !strings.Contains(cmd, "'--cmd-timeout' '1m0s'") {
		t.Errorf("collectRemoteCommand: limit %s, command %q", limit, cmd)
	}
	limit, cmd = uploadRemoteCommand("h", "/opt/x/wlc", "default", from, to, nil, 7, "gzip", time.Minute)
	if want := 10*time.Minute + 2*wekaStatusTimeout + 15*time.Minute + traceUploadAllowance; limit != want || !strings.Contains(cmd, fmt.Sprintf("timeout -k 60 %d ", int(want.Seconds()))) || !strings.Contains(cmd, "--upload") || !strings.Contains(cmd, "'--cmd-timeout' '1m0s'") {
		t.Errorf("uploadRemoteCommand: limit %s, command %q", limit, cmd)
	}
	// The limit runs as root, like the collector.
	saved := sshUserOverride
	defer func() { sshUserOverride = saved }()
	for user, want := range map[string]string{"root": "EXIT; timeout -k", "ubuntu": "EXIT; sudo timeout -k"} {
		sshUserOverride = user
		if _, cmd := remoteRun("h", "/opt/x/wlc", "wlc", base, false); !strings.Contains(cmd, want) || strings.Contains(cmd, "sudo wlc") {
			t.Errorf("%s: want %q in %q", user, want, cmd)
		}
	}
	// --trace-timeout is bounded, so the doubled limit cannot overflow.
	for d, ok := range map[time.Duration]bool{
		0: false, -time.Second: false, time.Second: true, maxTraceTimeout: true, maxTraceTimeout + time.Second: false,
	} {
		if err := validateTraceTimeout(d); (err == nil) != ok {
			t.Errorf("validateTraceTimeout(%s): %v", d, err)
		}
	}
}

func TestRedactSensitive_NoDoubleRedaction(t *testing.T) {
	for in, want := range map[string]string{
		"weka agent --token=" + fakeSRT:      "weka agent --token=[REDACTED]",
		"proc --join-secret=" + fakeBearer:   "proc --join-secret=[REDACTED]",
		"x --password=" + fakePW + " --next": "x --password=[REDACTED] --next",
	} {
		if got := string(redactSensitive([]byte(in))); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestPodsPreferring(t *testing.T) {
	pods := []string{"a", "b", "c"}
	if got := strings.Join(podsPreferring(pods, "b"), ","); got != "b,a,c" {
		t.Errorf("got %s", got)
	}
	if got := strings.Join(podsPreferring(pods, ""), ","); got != "a,b,c" {
		t.Errorf("got %s", got)
	}
	if got := strings.Join(podsPreferring(pods, "zz"), ","); got != "a,b,c" {
		t.Errorf("got %s", got)
	}
}

// runClusterWideWithFakeKubectl runs runK8sClusterWideCommands against a fake
// kubectl script and returns the archived command files and the call log.
func runClusterWideWithFakeKubectl(t *testing.T, script string, pods []string) (map[string]bool, string) {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls.log")
	full := "#!/bin/sh\necho \"$*\" >> " + logPath + "\n" + script
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(full), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	saved := map[string]time.Duration{}
	for name, d := range k8sCommandMinTimeout {
		saved[name] = d
		k8sCommandMinTimeout[name] = time.Second
	}
	defer func() {
		for name, d := range saved {
			k8sCommandMinTimeout[name] = d
		}
	}()

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	runK8sClusterWideCommands(tw, &kubectlRunner{timeout: 2 * time.Second}, "root", "ns", pods, &k8sManifest{})
	tw.Close()
	files := map[string]bool{}
	tr := tar.NewReader(&buf)
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		files[hdr.Name] = true
	}
	calls, _ := os.ReadFile(logPath)
	return files, string(calls)
}

func TestK8sClusterWide_HungFirstPodStillGetsEvents(t *testing.T) {
	// c-compute-0 never answers; c-compute-1 answers everything.
	script := "case \"$2\" in c-compute-0) exec sleep 30;; esac\necho ok\n"
	files, _ := runClusterWideWithFakeKubectl(t, script, []string{"c-compute-0", "c-compute-1"})
	for _, f := range []string{"root/weka-commands/weka_status.txt", "root/weka-commands/weka_events_major.txt", "root/weka-commands/weka_events_warning.txt"} {
		if !files[f] {
			t.Errorf("%s missing; got %v", f, files)
		}
	}
}

func TestK8sClusterWide_SlowEventsNotRetriedOnOtherPods(t *testing.T) {
	// Every pod answers quickly, but weka events itself is slow.
	script := "case \"$*\" in *events*) exec sleep 30;; esac\necho ok\n"
	start := time.Now()
	files, calls := runClusterWideWithFakeKubectl(t, script, []string{"c-compute-0", "c-compute-1", "c-compute-2"})
	if files["root/weka-commands/weka_events_major.txt"] {
		t.Errorf("events should have timed out")
	}
	// One call per events command (major, warning), never repeated on other pods.
	if n, want := strings.Count(calls, "events"), len(k8sCommandMinTimeout); n != want {
		t.Errorf("slow events queries ran %d times, want %d (no per-pod retry):\n%s", n, want, calls)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("took %s", d)
	}
}

func TestWindowIsEmpty(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		from, to time.Time
		want     bool
	}{
		{now.Add(time.Hour), time.Time{}, true},              // --local, future start, no end
		{now.Add(time.Hour), now, true},                      // cluster mode, end fixed at now
		{now.Add(-time.Hour), time.Time{}, false},            // normal --local
		{now.Add(-time.Hour), now.Add(-2 * time.Hour), true}, // end before start
		{time.Time{}, time.Time{}, false},
	}
	for i, c := range cases {
		if got := windowIsEmpty(c.from, c.to, now); got != c.want {
			t.Errorf("case %d: got %v, want %v", i, got, c.want)
		}
	}
}

func TestK8sHasBothEventsFiles(t *testing.T) {
	names := map[string]bool{}
	for _, spec := range clusterWideCLICommands {
		names[spec.name] = true
	}
	for _, n := range []string{"weka_events_major.txt", "weka_events_warning.txt"} {
		if !names[n] {
			t.Errorf("k8s clusterWideCLICommands lacks %s", n)
		}
	}
}

func TestRunTraceExtractor_LocalWindowEndFixed(t *testing.T) {
	// --local leaves "to" unset; the extractor must still get --to, set to
	// the time the 60 minute cap was checked, not "now" after log collection.
	end := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	old := traceWindowEnd
	traceWindowEnd = end
	defer func() { traceWindowEnd = old }()

	oldPath, oldTimeout := resolvedTraceExtractorPath, traceTimeout
	resolvedTraceExtractorPath, traceTimeout = writeFakeExtractor(t, sampleExtractorOutput, 0, 0), time.Minute
	defer func() { resolvedTraceExtractorPath, traceTimeout = oldPath, oldTimeout }()

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	runTraceExtractor(tw, "root", "h1", end.Add(-time.Hour), time.Time{})
	tw.Close()
	tr := tar.NewReader(&buf)
	var log string
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		if strings.HasSuffix(hdr.Name, "extractor.log") {
			b, _ := io.ReadAll(tr)
			log = string(b)
		}
	}
	if !strings.Contains(log, "--to "+end.Format(time.RFC3339)) {
		t.Errorf("extractor did not get the fixed window end:\n%s", log)
	}
}

// The manifest's traces object records the window the extractor was given,
// also when --local leaves the manifest's own "to" empty.
func TestRunTraceExtractor_RecordsWindow(t *testing.T) {
	end := time.Date(2026, 11, 28, 10, 0, 0, 0, time.FixedZone("x", 3600))
	old := traceWindowEnd
	traceWindowEnd = end
	defer func() { traceWindowEnd = old }()
	oldPath, oldTimeout := resolvedTraceExtractorPath, traceTimeout
	resolvedTraceExtractorPath, traceTimeout = writeFakeExtractor(t, sampleExtractorOutput, 0, 0), time.Minute
	defer func() { resolvedTraceExtractorPath, traceTimeout = oldPath, oldTimeout }()

	tw := tar.NewWriter(io.Discard)
	res := runTraceExtractor(tw, "root", "h1", end.Add(-time.Hour), time.Time{})
	if res.From != "2026-11-28T08:00:00Z" || res.To != "2026-11-28T09:00:00Z" {
		t.Errorf("window not recorded in UTC: from %q to %q", res.From, res.To)
	}
}

func TestDisplayArgs(t *testing.T) {
	got := displayArgs([]string{"--verbose", "--filter", "container=compute0 and slot=1", "--to", "2026-12-10T14:13:25+01:00", "it's", ""})
	want := `--verbose --filter 'container=compute0 and slot=1' --to 2026-12-10T14:13:25+01:00 'it'\''s' ''`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestSSHArgs_LogLevelError(t *testing.T) {
	if !strings.Contains(strings.Join(sshArgs(), " "), "-o LogLevel=ERROR") {
		t.Errorf("sshArgs without LogLevel=ERROR: %v", sshArgs())
	}
}

// WEKA 5.1.50's CLI ends error text with a NUL byte; a NUL in the first 8 KB
// makes the archiver treat the file as binary and skip redaction.
func TestCommandFileContent_NoNUL(t *testing.T) {
	spec := CommandSpec{Name: "x", Cmd: "weka s3 bucket list"}
	got := commandFileContent(spec, []byte("a\x00b password: "+fakePW+"\n"), "error: no container\n\x00")
	if bytes.IndexByte(got, 0) >= 0 || !isLikelyText(got) {
		t.Fatalf("NUL left in command file: %q", got)
	}
	if red := string(redactSensitive(got)); strings.Contains(red, fakePW) {
		t.Errorf("command file not redacted: %q", red)
	}
}

func TestRunCommand_StripsNULFromStderr(t *testing.T) {
	res, _ := runCommand(CommandSpec{Name: "x", Cmd: `printf 'error: no container\n\000' >&2; exit 3`}, 10*time.Second)
	if res.ExitCode != 3 || res.Error != "error: no container" {
		t.Errorf("got exit %d error %q", res.ExitCode, res.Error)
	}
}

// An interrupted run removes its unfinished output file; a finished one stays.
func TestRemoveOnInterrupt(t *testing.T) {
	exitCleanupsMu.Lock()
	saved := exitCleanups
	exitCleanups = nil
	exitCleanupsMu.Unlock()
	defer func() {
		exitCleanupsMu.Lock()
		exitCleanups = saved
		exitCleanupsMu.Unlock()
	}()
	dir := t.TempDir()
	unfinished, finished := filepath.Join(dir, "a.tar.gz"), filepath.Join(dir, "b.tar.gz")
	_ = os.WriteFile(unfinished, nil, 0644)
	_ = os.WriteFile(finished, []byte("x"), 0644)
	removeOnInterrupt(unfinished)
	removeOnInterrupt(finished)()
	runExitCleanups()
	if _, err := os.Stat(unfinished); !os.IsNotExist(err) {
		t.Errorf("unfinished output kept: %v", err)
	}
	if _, err := os.Stat(finished); err != nil {
		t.Errorf("finished output removed: %v", err)
	}
}

// A node run terminated during the trace step (the orchestrator's pkill,
// timeout(1), a dropped terminal) kills the extractor and removes its temp
// dir; under nohup, SIGHUP is still ignored.
func TestTraceStepTerminated(t *testing.T) {
	if os.Getenv("WLC_TEST_TRACE_SIG") == "child" {
		resolvedTraceExtractorPath = os.Getenv("WLC_TEST_EXTRACTOR")
		traceTimeout = time.Minute
		startSignalHandler()
		runTraceExtractor(tar.NewWriter(io.Discard), "root", "h1", time.Now().Add(-time.Minute), time.Now())
		// A real run keeps collecting after the trace step; the handler,
		// which unblocked the step by killing the extractor, exits first.
		time.Sleep(5 * time.Second)
		os.Exit(7)
	}
	for _, c := range []struct {
		name   string
		sig    os.Signal
		nohup  bool
		killed bool
	}{
		{"SIGTERM", syscall.SIGTERM, false, true},
		{"SIGHUP", syscall.SIGHUP, false, true},
		{"SIGHUP under nohup", syscall.SIGHUP, true, false},
	} {
		dir := t.TempDir()
		ready := filepath.Join(dir, "ready")
		extractor := filepath.Join(dir, "extractor")
		script := "#!/bin/sh\necho partial > partial.tar.gz\necho $$ > " + shellQuote(ready) + "\nexec sleep 30\n"
		if err := os.WriteFile(extractor, []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
		args := []string{os.Args[0], "-test.run=^TestTraceStepTerminated$"}
		if c.nohup {
			args = append([]string{"nohup"}, args...)
		}
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Env = append(os.Environ(), "WLC_TEST_TRACE_SIG=child", "WLC_TEST_EXTRACTOR="+extractor, "TMPDIR="+dir)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		var pid int
		for i := 0; i < 200 && pid == 0; i++ {
			if b, err := os.ReadFile(ready); err == nil {
				fmt.Sscanf(string(b), "%d", &pid)
			}
			time.Sleep(25 * time.Millisecond)
		}
		if pid == 0 {
			_ = cmd.Process.Kill()
			t.Fatalf("%s: extractor did not start", c.name)
		}
		_ = cmd.Process.Signal(c.sig)
		if !c.killed {
			time.Sleep(500 * time.Millisecond)
			if syscall.Kill(pid, 0) != nil {
				t.Errorf("%s: extractor stopped although SIGHUP is ignored", c.name)
			}
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
		err := cmd.Wait()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
			t.Errorf("%s: want exit 1 from the handler, got %v", c.name, err)
		}
		gone := false
		for i := 0; i < 40 && !gone; i++ {
			gone = syscall.Kill(pid, 0) != nil
			time.Sleep(25 * time.Millisecond)
		}
		if !gone {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Errorf("%s: extractor still running after the run ended", c.name)
		}
		if left, _ := filepath.Glob(filepath.Join(dir, "wlc-traces-*")); len(left) > 0 {
			t.Errorf("%s: temp dir left behind: %v", c.name, left)
		}
	}
}

func TestExitProcessRunsCleanups(t *testing.T) {
	if path := os.Getenv("WLC_TEST_EXIT_CLEANUP"); path != "" {
		// Child: register a cleanup that removes the file, then exit.
		addExitCleanup(func() { os.Remove(path) })
		exitProcess(3)
		return
	}
	path := filepath.Join(t.TempDir(), "copy")
	if err := os.WriteFile(path, []byte("x"), 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestExitProcessRunsCleanups$")
	cmd.Env = append(os.Environ(), "WLC_TEST_EXIT_CLEANUP="+path)
	err := cmd.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 3 {
		t.Fatalf("want exit code 3, got %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("cleanup did not run before exit: %s still exists", path)
	}
}

func TestRemoteNodeArgs_RunLevelTraceSkip(t *testing.T) {
	oldCT, oldReason := collectTraces, traceSkipReason
	collectTraces, traceSkipReason = false, "time window is 120 minutes (max: 60 minutes)"
	defer func() { collectTraces, traceSkipReason = oldCT, oldReason }()
	args := strings.Join(remoteNodeArgs("h", time.Time{}, time.Time{}, nil), " ")
	if !strings.Contains(args, "--trace-skip-reason time window is 120 minutes (max: 60 minutes)") || strings.Contains(args, "--collect-traces") {
		t.Errorf("run-level skip not forwarded: %s", args)
	}
}

func TestRemoteTraceLine(t *testing.T) {
	stderr := "Traces:   /opt/weka/weka-log-collector/trace_extractor-1  (filter: --all)\n" +
		"Traces:   ./te is not executable; running a copy (/tmp/x)\n" +
		"[traces] 42 shards, 7 histogram files in 3s\n\nCollection complete → x\n" +
		"  Commands: 80 total, 0 failed\n  Traces:   ok, 42 shards\n"
	if got := remoteTraceLine(stderr); got != "ok, 42 shards" {
		t.Errorf("got %q", got)
	}
	if got := remoteTraceLine("no traces here\n"); got != "" {
		t.Errorf("got %q", got)
	}
}

// Each termination signal runs the exit cleanups and ends the run with exit 1.
func TestSignalHandler(t *testing.T) {
	if path := os.Getenv("WLC_TEST_SIGNAL"); path != "" {
		addExitCleanup(func() { os.Remove(path) })
		startSignalHandler()
		_ = os.WriteFile(path+".ready", nil, 0644)
		time.Sleep(time.Minute)
		os.Exit(7) // not reached when the signal is handled
	}
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
		path := filepath.Join(t.TempDir(), "copy")
		_ = os.WriteFile(path, []byte("x"), 0755)
		cmd := exec.Command(os.Args[0], "-test.run=^TestSignalHandler$")
		cmd.Env = append(os.Environ(), "WLC_TEST_SIGNAL="+path)
		var out bytes.Buffer
		cmd.Stderr = &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the child", func() bool { _, err := os.Stat(path + ".ready"); return err == nil })
		_ = cmd.Process.Signal(sig)
		if err := cmd.Wait(); cmd.ProcessState.ExitCode() != 1 {
			t.Errorf("%v: want exit 1, got %v", sig, err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%v: copy not removed: %v", sig, err)
		}
		if !strings.Contains(out.String(), "Stopping the run: "+sig.String()) {
			t.Errorf("%v: no reason given:\n%s", sig, out.String())
		}
	}
}

func TestRunK8sMode_UploadFailureExitCode(t *testing.T) {
	if os.Getenv("WLC_TEST_K8S_UPLOAD") != "" {
		os.Exit(runK8sMode([]string{"--upload", "--cmd-timeout", "5s", "--output", os.Getenv("WLC_TEST_K8S_OUT")}))
	}
	dir := t.TempDir()
	// A kubectl that only answers "version"; everything else fails.
	script := "#!/bin/sh\ncase \"$1\" in version) echo 'Client Version: v1.29.0'; exit 0;; esac\necho 'error: not found' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestRunK8sMode_UploadFailureExitCode$")
	cmd.Env = append(os.Environ(), "WLC_TEST_K8S_UPLOAD=1", "WLC_TEST_K8S_OUT="+filepath.Join(dir, "b.tar.gz"),
		"PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Errorf("want exit 1 after a failed k8s upload, got %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "Upload failed") {
		t.Errorf("exit 1 did not come from the upload step:\n%s", out)
	}
}

// Under nohup SIGHUP stays ignored; otherwise every handler takes it.
func TestTerminationSignals(t *testing.T) {
	if os.Getenv("WLC_TEST_TERMSIGS") == "child" {
		if !slices.Contains(terminationSignals(), os.Signal(syscall.SIGPIPE)) {
			os.Exit(12)
		}
		for _, s := range terminationSignals() {
			if s == syscall.SIGHUP {
				os.Exit(10)
			}
		}
		os.Exit(11)
	}
	for _, c := range []struct {
		nohup bool
		want  int
	}{{false, 10}, {true, 11}} {
		args := []string{os.Args[0], "-test.run=^TestTerminationSignals$"}
		if c.nohup {
			args = append([]string{"nohup"}, args...)
		}
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Env = append(os.Environ(), "WLC_TEST_TERMSIGS=child")
		cmd.Dir = t.TempDir() // nohup may write nohup.out here
		err := cmd.Run()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != c.want {
			t.Errorf("nohup=%v: want exit %d, got %v", c.nohup, c.want, err)
		}
	}
}

// Per-container resources come from "weka local resources"; the cluster form
// is neither collected nor accepted as an extra command (host is an alias).
func TestClusterContainerResourcesNotRun(t *testing.T) {
	specs := append(buildClusterWideCmds(ProfileAll, time.Time{}, time.Time{}), defaultCommands...)
	for _, c := range append(specs, systemCommands...) {
		if strings.Contains(c.Cmd, "container resources") || strings.Contains(c.Cmd, "host resources") {
			t.Errorf("%s runs %q", c.Name, c.Cmd)
		}
	}
	for _, line := range []string{"weka cluster container resources 0", "weka cluster host resources 3 -J", "weka  cluster container\tresources 0", "/usr/bin/weka cluster container resources 0", "/bin/systemctl stop x"} {
		if blocked, _ := isBlockedCommand(line); !blocked {
			t.Errorf("%q accepted as an extra command", line)
		}
	}
	for _, line := range []string{"weka cluster container -v", "weka local resources -C drives0"} {
		if blocked, reason := isBlockedCommand(line); blocked {
			t.Errorf("%q refused: %s", line, reason)
		}
	}
}

// After a node upload only the debug logs are removed: bundles kept from
// earlier runs stay, and a non-root ssh user needs sudo for the rm.
func TestRemoteUploadCleanupCommand(t *testing.T) {
	saved := sshUserOverride
	defer func() { sshUserOverride = saved }()
	for user, want := range map[string]string{
		"root":   "rm -f " + wlcBaseDir + "/logs/*.log",
		"ubuntu": `sudo sh -c "rm -f ` + wlcBaseDir + `/logs/*.log"`,
	} {
		sshUserOverride = user
		if got := remoteUploadCleanupCommand(); got != want {
			t.Errorf("%s: got %q, want %q", user, got, want)
		}
	}
}

// cfgdump always runs with -S, and there is no other form to fall back to.
func TestCfgdumpOption(t *testing.T) {
	found := false
	specs := append(buildClusterWideCmds(ProfileAll, time.Time{}, time.Time{}), defaultCommands...)
	for _, c := range append(specs, systemCommands...) {
		if strings.Contains(c.Cmd, "cfgdump") {
			found = true
			if !strings.HasSuffix(c.Cmd, "/weka/cfgdump -S") {
				t.Errorf("%s runs %q", c.Name, c.Cmd)
			}
		}
	}
	if !found {
		t.Error("no cfgdump command found")
	}
}

// JSON output is redacted as a document although the saved file starts with
// header lines, and the body still parses.
func TestCommandFileContent_JSONBody(t *testing.T) {
	spec := CommandSpec{Name: "x", Cmd: "weka demo dump -S"}
	body := "{\n  \"name\": \"c1\",\n  \"demo_secret\": [\n    \"" + fakePW + "\",\n    \"b\"\n  ],\n  \"sizes\": [\n    1,\n    2\n  ]\n}\n"
	for _, errStr := range []string{"", "exit status 1", "line one\nline two"} {
		got := redactSensitive(commandFileContent(spec, []byte(body), errStr))
		if bytes.Contains(got, []byte(fakePW)) {
			t.Errorf("error %q: array under the header not redacted:\n%s", errStr, got)
		}
		doc := got[bytes.IndexByte(got, '{'):]
		if !json.Valid(doc) || !bytes.Contains(doc, []byte("\"sizes\": [\n    1,\n    2\n  ]")) {
			t.Errorf("error %q: body changed:\n%s", errStr, got)
		}
		if !bytes.HasPrefix(got, []byte("# command: weka demo dump -S\n")) {
			t.Errorf("error %q: header changed:\n%s", errStr, got)
		}
	}
}

// A --no-... flag takes no value, so the next line is not one.
func TestRedactSplitFlagValues_NegatedFlag(t *testing.T) {
	for _, in := range []string{
		"# command: demo dump --no-secrets\n{\n  \"a\": 1\n}\n",
		"10:00:01 h sudo: COMMAND=/usr/bin/demo --no-auth\n10:00:02 h kernel: ok\n",
	} {
		if got := string(redactSensitive([]byte(in))); got != in {
			t.Errorf("changed:\n%s\nto:\n%s", in, got)
		}
	}
	if got := string(redactSensitive([]byte("--note-token\n" + fakePW + "\n"))); strings.Contains(got, fakePW) {
		t.Errorf("value after a credential flag not redacted: %q", got)
	}
}

// Invented key material: a marker inside every planted string, one fixed
// number inside every planted number array.
const (
	fakeKeyText = "FakeKeyMaterial0"
	fakeKeyNum  = "211"
)

func fakeKeyNums(n int) string {
	return "[\n      " + strings.Repeat(fakeKeyNum+",\n      ", n-1) + fakeKeyNum + "\n    ]"
}

// fakePEM is a key block built from parts, with nl as its line break.
func fakePEM(kind, nl string) string {
	body := strings.Repeat(fakeKeyText, 4) + nl
	return "-----BEGIN " + kind + " KEY-----" + nl + body + body + fakeKeyText + "==" + nl + "-----END " + kind + " KEY-----" + nl
}

// fakeDump is a config dump with invented secret names in every JSON shape
// and harmless names next to them.
func fakeDump() string {
	return `{
  "demoAuth": {"tokenTimeout": 31536000, "demoAuthOn": true},
  "a": {"privateDemoEdKey": "` + fakePEM("PRIVATE", `\n`) + `", "privateDemoKey": "` + fakeKeyText + `"},
  "b": {"masterDemoKeyBytes": ` + fakeKeyNums(32) + `, "demo_secret": ` + fakeKeyNums(8) + `},
  "c": {"publicKey": "keep1", "publicDemoKey": [1, 2, 3], "keyId": 7, "masterKeyName": "keep2", "namespace": "keep3"},
  "d": {"proxy": "http://user:` + fakeKeyText + `@proxy.example:3128", "baseUrl": "https://keep4.example/x"},
  "e": {"roleId": "` + fakeKeyText + `", "masterDemoKey": {"iv": ` + fakeKeyNums(12) + `, "note": "brace } and \" in ` + fakeKeyText + `", "data": {"x": ` + fakeKeyNums(20) + `}}},
  "f": {"wrappedDemoKey": ` + fakeKeyNums(64) + `, "demoSealKey": ` + fakeKeyNums(32) + `},
  "nodes": {"NodeId<1>": {"slots": [1, 2, 3], "nested": [[1, 2], [3, 4]], "hostname": "keep5"}},
  "g": {"password": {"cycle": 1, "hash": "` + fakeKeyText + `"}, "demoPassword": 90211447},
  "h": {"authThings": [{"a": [1, 2]}, {"b": "` + fakeKeyText + `"}], "masterKey": null, "private_key": "", "demoKeys": ["keep6"]},
  "tail": "keep7"
}
`
}

func checkNoFakeKey(t *testing.T, name, got string) {
	t.Helper()
	for _, l := range strings.Split(got, "\n") {
		if strings.Contains(l, fakeKeyText) || strings.Contains(l, fakeKeyNum) {
			t.Errorf("%s: not redacted: %.150q", name, l)
			return
		}
	}
}

func TestRedactSensitive_WholeJSONValues(t *testing.T) {
	dump := fakeDump()
	if !json.Valid([]byte(dump)) {
		t.Fatal("bad fixture")
	}
	file := func(body, errStr string) string {
		return string(redactSensitive(commandFileContent(CommandSpec{Cmd: "weka demo dump"}, []byte(body), errStr)))
	}
	for name, got := range map[string]string{
		"plain":        string(redactSensitive([]byte(dump))),
		"command file": file(dump, "line one\nline two"),
		"after text":   string(redactSensitive([]byte("WARNING: slow\n" + dump))),
	} {
		checkNoFakeKey(t, name, got)
		if !json.Valid([]byte(got[strings.IndexByte(got, '{'):])) {
			t.Errorf("%s: no longer valid JSON:\n%s", name, got)
		}
		for _, keep := range []string{
			"keep1", "keep2", "keep3", "keep4", "keep5", "keep6", "keep7", "proxy.example:3128",
			`"tokenTimeout": 31536000, "demoAuthOn": true`, `"publicDemoKey": [1, 2, 3], "keyId": 7`,
			`"slots": [1, 2, 3], "nested": [[1, 2], [3, 4]]`, `"masterKey": null`,
		} {
			if !strings.Contains(got, keep) {
				t.Errorf("%s: lost %s", name, keep)
			}
		}
	}
	// Output cut short at any point.
	for n := 1; n < len(dump); n += 7 {
		checkNoFakeKey(t, fmt.Sprintf("cut at %d", n), file(dump[:n], "timed out"))
		if t.Failed() {
			return
		}
	}
}

// One broken or cut value in a log must not take the lines after it along.
func TestRedactSensitive_BrokenValueKeepsLaterLines(t *testing.T) {
	const lines = 1000
	for name, c := range map[string]struct{ head, line string }{
		"dmesg, object":        {"[ 1.0] boot\n[ 2.0] app: {\"password\": {\"user\": \"x\"\n", "[ 123.4] keep this line\n"},
		"pod prefix, string":   {"[pod/a/b] start\n[pod/a/b] {\"password\": \"" + fakePW + "\n", "[pod/a/b] keep this line\n"},
		"pod prefix, array":    {"[pod/a/b] start\n[pod/a/b] cfg \"password\": [\n", "[pod/a/b] keep this line\n"},
		"pod prefix, key":      {"[pod/a/b] start\n[pod/a/b] {\"masterKey\": \"" + fakePW + "\n", "[pod/a/b] keep this line\n"},
		"syslog, array":        {"Dec 1 start\nx {\"password\": [\n", "Dec 1 keep this line\n"},
		"command file, array":  {"# command: journalctl\n[pod] {\"demo_secret\": [1,\n", "[ 123.4] keep this line\n"},
		"JSON lines, object":   {"{\"password\": {\"a\": 1\n", "{\"msg\": \"keep this line\"}\n"},
		"JSON lines, array":    {"{\"secrets\": [\n", "{\"msg\": \"keep this line\"}\n"},
		"line ends at colon":   {"Dec 1 app: missing field \"password\":\n", "{\"msg\": \"keep this line\"}\n"},
		"colon, then a date":   {"Dec 1 app: missing field \"password\":\n", "2026-12-01 keep this line\n"},
		"numbers after array":  {"[pod/a/b] \"demoKey\": [1, 2\n", "[1, 2] keep this line\n"},
		"key block, no end":    {"x -----BEGIN " + "PRIVATE KEY-----\n", "Dec 1 keep this line\n"},
		"key block, one line":  {"-----BEGIN " + "PRIVATE KEY-----\n" + fakePW + strings.Repeat("A", 40) + "\n", "Dec 1 keep this line\n"},
		"key block names":      {"grep -----BEGIN " + "PRIVATE KEY----- a\n", "Dec 1 keep this line\n"},
		"key block in a value": {"{\"a\": \"-----BEGIN " + "PRIVATE KEY-----\\nabcd\n", "{\"msg\": \"keep this line\"}\n"},
	} {
		got := string(redactSensitive([]byte(c.head + strings.Repeat(c.line, lines))))
		if n := strings.Count(got, strings.TrimSpace(c.line)); n != lines {
			t.Errorf("%s: %d of %d later lines kept", name, n, lines)
		}
		if strings.Contains(name, "string") || strings.Contains(name, "key") {
			if strings.Contains(got, "\""+fakePW) {
				t.Errorf("%s: cut value not redacted: %.200q", name, got)
			}
		}
	}
}

// The elements of a pretty-printed value that is broken or cut inside a log
// are redacted, up to the first line that is no part of it.
func TestRedactSensitive_BrokenValueElements(t *testing.T) {
	pretty := "{\n  \"demo_secret\": [\n    \"" + fakePW + "\",\n    \"" + fakePW + "\""
	nested := "{\n  \"masterKey\": {\n    \"iv\": [\n      1,\n      2\n    ],\n    \"data\": {\n      \"x\": \"" + fakePW + "\""
	for name, in := range map[string]string{
		"text after it":      pretty + "\nerror: closed, keep\n",
		"string cut":         strings.TrimSuffix(pretty, "\"") + "\nerror: closed, keep\n",
		"trailing comma":     pretty + ",\n  ],\n  \"x\": \"keep\"\n}\n",
		"quote missing":      pretty + ",\n    " + fakePW + "\",\n    \"" + fakePW + "\"\n  ],\n  \"x\": \"keep\"\n}\n",
		"stray character":    pretty + " ;\n    \"" + fakePW + "\"\n  ],\n  \"x\": \"keep\"\n}\n",
		"no indent":          strings.ReplaceAll(pretty, "  ", "") + "\r\nerror: closed, keep\n",
		"nested, text after": nested + "\nerror: closed, keep\n",
		"on the key's line":  "app: {\"password\":{\"cycle\":1,\"hash\":\"" + fakePW + "\nkeep\n",
		"numbers":            strings.ReplaceAll(pretty, "\""+fakePW+"\"", fakeKeyNum) + ",\nTerminated, keep\n",
	} {
		got := string(redactSensitive([]byte(in)))
		checkNoFakeKey(t, name, got)
		if strings.Contains(got, fakePW) || !strings.Contains(got, "keep") {
			t.Errorf("%s: %q", name, got)
		}
		if again := string(redactSensitive([]byte(got))); again != got {
			t.Errorf("%s: second pass changed %q to %q", name, got, again)
		}
	}
}

// Many open values that all break at the same place take linear time.
func TestRedactSensitive_ManyOpenValues(t *testing.T) {
	run := func(n int) time.Duration { // best of three
		in := []byte(strings.Repeat("{\"password\":", n) + " x \"password\": \"" + fakePW + "\"")
		best := time.Hour
		for i := 0; i < 3; i++ {
			start := time.Now()
			if got := redactSensitive(in); bytes.Contains(got, []byte(fakePW)) {
				t.Error("value after them not redacted")
			}
			best = min(best, time.Since(start))
		}
		return best
	}
	if small, large := run(2000), run(8000); large > 9*small { // 4 is linear, 16 quadratic
		t.Errorf("2000 took %v, 8000 took %v", small, large)
	}
	// A complete value inside a broken one is still found.
	in := []byte("{\"secrets\": [\n{\"a\": 1, \"demo_secret\": [[1],\n[" + fakeKeyNum + "]]}\nkeep\n")
	if got := string(redactSensitive(in)); strings.Contains(got, fakeKeyNum) || !strings.Contains(got, "keep") {
		t.Errorf("complete value: %q", got)
	}
}

func TestRedactPEM(t *testing.T) {
	long := strings.Repeat(fakeKeyText, 4)
	begin := "-----BEGIN " + "RSA PRIVATE KEY-----"
	end := "-----END " + "RSA PRIVATE KEY-----"
	one := strings.TrimSuffix(fakePEM("PRIVATE", `\n`), `\n`)
	for name, in := range map[string]string{
		"id after END":      begin + "\n" + long + "\n" + end + " id=" + strings.Repeat("0a", 32) + "\nkeep\n",
		"path after END":    begin + "\n" + long + "\n" + end + " /" + strings.Repeat("demo/", 10) + "\nkeep\n",
		"word after END":    "keep\n" + begin + "\n" + long + "\n" + end + " app",
		"END twice":         begin + "\n" + long + "\n" + end + " a\n" + end + " b\nkeep\n",
		"three on one line": `[{"key": "` + one + `"}, {"key": "` + one + `"}, {"key": "` + one + `"}, "keep"]` + "\n",
		"two, log prefix":   "h x: " + one + " and " + one + " keep\nkeep\n",
		"two, cert between": `{"a": "` + one + `", "b": "` + strings.ReplaceAll(one, "PRIVATE KEY", "CERTIFICATE")[:27] + `", "c": "` + one + `", "d": "keep"}` + "\n",

		"block":         "a\n" + fakePEM("RSA PRIVATE", "\n") + "keep\n",
		"CRLF":          "a\r\n" + fakePEM("PRIVATE", "\r\n") + "keep\r\n",
		"escaped":       `{"x": "` + fakePEM("EC PRIVATE", `\n`) + `", "y": "keep"}`,
		"twice escaped": `{"x": "{\"y\": \"` + fakePEM("PRIVATE", `\\n`) + `\"}", "z": "keep"}`,
		"yaml":          "  tls.key: |\n    " + strings.ReplaceAll(fakePEM("PRIVATE", "\n"), "\n", "\n    ") + "\nkeep: 1\n",
		"log prefix":    "Dec 1 h x: " + strings.ReplaceAll(fakePEM("PRIVATE", "\n"), "\n", "\nDec 1 h x: ") + "keep\n",
		"with spaces":   "KEY='" + fakePEM("PRIVATE", " ") + "' keep",
		"two blocks":    fakePEM("PRIVATE", "\n") + fakePEM("OPENSSH PRIVATE", "\n") + "keep\n",

		"cut block":         begin + "\n" + long + "\n" + long + "\nerror: timed out, keep\n",
		"cut in a line":     "keep\n" + begin + "\n" + long + "\n" + fakeKeyText[:8] + fakeKeyText + "\n",
		"cut at the end":    "keep\n" + begin + "\n" + long + "\n" + fakeKeyText,
		"cut in first line": "keep " + begin + "\nh x: " + fakeKeyText,
		"cut yaml":          "    " + begin + "\n    " + long + "\n    " + long + "\nkeep: 1\n",
		"cut, log prefix":   "h x: " + begin + "\nh x: " + long + "\nh x: " + long + "\nh x: keep\n",
		"cut, escaped":      `{"keep": 1, "x": "` + begin + `\n` + long + `\n` + long + `\`,
		"cut, closed value": `{"x": "` + begin + `\n` + long + `\n` + long + `", "y": "keep"}`,
		"cut, then block":   begin + "\n" + long + "\n" + fakePEM("PRIVATE", "\n") + "keep\n",
	} {
		got := string(redactSensitive([]byte(in)))
		checkNoFakeKey(t, name, got)
		if !strings.Contains(got, "keep") {
			t.Errorf("%s: other text lost: %q", name, got)
		}
		if json.Valid([]byte(in)) && !json.Valid([]byte(got)) {
			t.Errorf("%s: no longer valid JSON: %q", name, got)
		}
		if again := string(redactSensitive([]byte(got))); again != got {
			t.Errorf("%s: second pass changed %q to %q", name, got, again)
		}
	}
	// Quotes, prefixes and colours around the body lines.
	for name, wrap := range map[string][2]string{
		"JSON list":      {"  \"", "\",\n"},
		"flat JSON list": {"\"", "\","},
		"Python list":    {"'", "\\n', "},
		"JSON log":       {"{\"log\":\"", "\\n\",\"stream\":\"keep\"}\n"},
		"grep":           {"/etc/demo.pem:", "\n"},
		"grep -n":        {"12:", "\n"},
		"colour":         {"\x1b[32m", "\x1b[0m\n"},
		"table":          {"| ", " |\n"},
		"C string":       {"\"", "\\n\"\n"},
	} {
		var in string
		for _, l := range strings.Split(strings.TrimSpace(fakePEM("PRIVATE", "\n")), "\n") {
			in += wrap[0] + l + wrap[1]
		}
		got := string(redactSensitive([]byte(in + "keep\n")))
		checkNoFakeKey(t, name, got)
		if !strings.Contains(got, "keep") || strings.Count(got, wrap[0]) != strings.Count(in, wrap[0]) {
			t.Errorf("%s: other text lost: %q", name, got)
		}
		if again := string(redactSensitive([]byte(got))); again != got {
			t.Errorf("%s: second pass changed %q to %q", name, got, again)
		}
	}
	for _, nl := range []string{"#012", `\012`} {
		checkNoFakeKey(t, "syslog, no end", string(redactSensitive([]byte("h x: "+begin+nl+long+nl+long+nl+"y"))))
	}
	// Text of others between the lines of a block stays.
	mixed := strings.ReplaceAll(fakePEM("PRIVATE", "\n"), "\n", "\nDec 1 h kernel: keep this.\n")
	if got := string(redactSensitive([]byte(mixed))); strings.Contains(got, fakeKeyText) || strings.Count(got, "keep this") != strings.Count(mixed, "keep this") {
		t.Errorf("mixed block:\n%s", got)
	}
	for _, in := range []string{
		begin + " and\nsome text\nkeep\n" + strings.Replace(begin, "BEGIN", "END", 1) + " in a script\n",
		"{\n  \"a\": \"" + begin + "\",\n  \"b\": \"" + strings.Replace(begin, "BEGIN", "END", 1) + "\"\n}\n",
		strings.ReplaceAll(fakePEM("PUBLIC", "\n"), fakeKeyText, "MIIabcdefghijklm"),
		strings.ReplaceAll(fakePEM("PRIVATE", "\n"), "PRIVATE KEY", "CERTIFICATE"),
		"no " + begin + " found in /etc/demo\nok\nnext line\n",
	} {
		if got := string(redactSensitive([]byte(in))); got != in {
			t.Errorf("changed:\n%s\nto:\n%s", in, got)
		}
	}
}

func TestRedactSensitive_URLCredentials(t *testing.T) {
	for in, want := range map[string]string{
		"proxy http://user:" + fakePW + "@192.0.2.1:3128/":          "proxy http://[REDACTED]@192.0.2.1:3128/",
		"https://" + fakePW + "@get.example/v1/install":             "https://[REDACTED]@get.example/v1/install",
		`{"u": "HTTPS://u:` + fakePW + `@[2001:db8::1]:443/x"}`:     `{"u": "HTTPS://[REDACTED]@[2001:db8::1]:443/x"}`,
		"redis://:" + fakePW + "@h:6379 smb://u:a@" + fakePW + "@h": "redis://[REDACTED]@h:6379 smb://[REDACTED]@h",
		"git+https://" + fakePW + "@git.example/x.git":              "git+https://[REDACTED]@git.example/x.git",
	} {
		got := string(redactSensitive([]byte(in)))
		if got != want {
			t.Errorf("got  %q\nwant %q", got, want)
		}
		if again := string(redactSensitive([]byte(got))); again != got {
			t.Errorf("second pass changed %q to %q", got, again)
		}
	}
	for _, in := range []string{
		"ssh://git@git.example/x", "ssh://ubuntu@192.0.2.1:22", "tcp://192.0.2.1:14000", "https://api.example/a?mail=a@b.example",
		"mail a@b.example, see https://x.example/y@z", "http://[2001:db8::1]:80/ and a@b.example",
	} {
		if got := string(redactSensitive([]byte(in))); got != in {
			t.Errorf("changed %q to %q", in, got)
		}
	}
}

// The names that are secrets only at their end, in the other text forms.
func TestRedactSensitive_AnchoredNames(t *testing.T) {
	for _, in := range []string{
		"roleId: " + fakePW, "  demo_role_id : " + fakePW, "masterDemoKey: " + fakePW, "private-demo-key: " + fakePW, "wrappedKeys: " + fakePW,
		"DEMO_ROLE_ID=" + fakePW, "master_key = " + fakePW, `export PRIVATE_DEMO_KEY="` + fakePW + `"`,
		"x --role-id " + fakePW, "x --demo-role-id='" + fakePW + "'", "--role-id\n" + fakePW,
		"log {'roleId': '" + fakePW + "'}", `log {\"roleId\": \"` + fakePW + `\"}`, `log {"masterDemoKey": "a\q` + fakePW + `"}`,
	} {
		if got := string(redactSensitive([]byte(in))); strings.Contains(got, fakePW) {
			t.Errorf("not redacted: %q", got)
		}
	}
	for _, in := range []string{
		"publicKey: x", "keyId: x", "masterKeyName: x", "namespace: x", "tokenTimeout: 30", "role: COMPUTE", "nodes: 5", "sort_key=5",
		"masterKeyName=x", `log {"masterKeyName": "x", "publicKey": "y", "keyId": 1}`, "log {'masterKeyName': 'x'}", "key: value",
	} {
		if got := string(redactSensitive([]byte(in))); got != in {
			t.Errorf("changed %q to %q", in, got)
		}
	}
}

func TestRedactSensitive_WekaCLIPositions(t *testing.T) {
	for in, want := range map[string]string{
		"weka nfs kerberos registration setup-ad nfs.demo.example adm " + fakePW + " --force":      "weka nfs kerberos registration setup-ad nfs.demo.example adm [REDACTED] --force",
		"weka nfs kerberos registration setup-ad nfs.demo.example adm --restart " + fakePW:         "weka nfs kerberos registration setup-ad nfs.demo.example adm --restart [REDACTED]",
		"weka debug smb user bob " + fakePW:                                                        "weka debug smb user bob [REDACTED]",
		"weka driver sign /root/a.key /root/a.crt " + fakePW + " --hash sha256":                    "weka driver sign /root/a.key /root/a.crt [REDACTED] --hash sha256",
		"weka driver sign --pack /root/a.key /root/a.crt '" + fakePW + "'":                         "weka driver sign --pack /root/a.key /root/a.crt [REDACTED]",
		"weka cloud update bucket-1 eu-west-1 DEMOID " + fakePW + " --proxy http://192.0.2.1:3128": "weka cloud update bucket-1 eu-west-1 DEMOID [REDACTED] --proxy http://192.0.2.1:3128",
		// Inside a JSON string or a quoted script.
		`{"cmd":"weka user login admin \"a b` + fakePW + `\"","pid":1}`:                                 `{"cmd":"weka user login admin [REDACTED]","pid":1}`,
		`{"cmd":"weka driver sign k c \"` + fakePW + `\" --hash x","pid":1}`:                            `{"cmd":"weka driver sign k c [REDACTED] --hash x","pid":1}`,
		`bash -c "weka user login admin \"` + fakePW + `\""`:                                            `bash -c "weka user login admin [REDACTED]"`,
		`{"log":"{\"cmd\":\"weka user login admin \\\"` + fakePW + `\\\"\",\"pid\":1}"}`:                `{"log":"{\"cmd\":\"weka user login admin [REDACTED]\",\"pid\":1}"}`,
		`{"log":"{\"cmd\":\"weka driver sign k c a\\\\b` + fakePW + `\",\"pid\":1}"}`:                   `{"log":"{\"cmd\":\"weka driver sign k c [REDACTED]\",\"pid\":1}"}`,
		`{"x":"{\"log\":\"{\\\"cmd\\\":\\\"weka driver sign k c ` + fakePW + `\\\",\\\"pid\\\":1}\"}"}`: `{"x":"{\"log\":\"{\\\"cmd\\\":\\\"weka driver sign k c [REDACTED]\\\",\\\"pid\\\":1}\"}"}`,
		`{"x":"{\"log\":\"{\\\"cmd\\\":\\\"x --role-id ` + fakePW + `\\\",\\\"pid\\\":1}\"}"}`:          `{"x":"{\"log\":\"{\\\"cmd\\\":\\\"x --role-id [REDACTED]\\\",\\\"pid\\\":1}\"}"}`,
	} {
		if got := string(redactSensitive([]byte(in))); got != want {
			t.Errorf("got  %q\nwant %q", got, want)
		} else if json.Valid([]byte(in)) && !json.Valid([]byte(got)) {
			t.Errorf("no longer valid JSON: %q", got)
		}
	}
	for _, in := range []string{
		"weka nfs kerberos registration setup-ad nfs.demo.example adm --base-ou OU=Demo",
		"weka debug smb user bob --json",
		"weka driver sign /root/a.key /root/a.crt --version 5.1.0 --hash sha256",
		"weka cloud update --help", "weka cloud status", "weka smb share update 1 --encryption desired",
	} {
		if got := string(redactSensitive([]byte(in))); got != in {
			t.Errorf("changed %q to %q", in, got)
		}
	}
}

func TestRedactSensitive_ToolOptions(t *testing.T) {
	for in, want := range map[string]string{
		"sshpass -p " + fakePW + " ssh -p 22 root@h":                                 "sshpass -p [REDACTED] ssh -p 22 root@h",
		"sudo /usr/bin/sshpass -v -p'" + fakePW + " x' scp a h:":                     "sudo /usr/bin/sshpass -v -p'[REDACTED]' scp a h:",
		"sshpass -p" + fakePW + " ssh h":                                             "sshpass -p[REDACTED] ssh h",
		"Failed running command: sudo pcs host auth -u demo -p " + fakePW + " h1 h2": "Failed running command: sudo pcs host auth -u demo -p [REDACTED] h1 h2",
		"pcs host auth h1 h2 -u demo -p \"" + fakePW + "\"":                          "pcs host auth h1 h2 -u demo -p \"[REDACTED]\"",
		"ldapsearch -LLL -H ldap://d -D 'u@d' -w '" + fakePW + "' '(a=b)'":           "ldapsearch -LLL -H ldap://d -D 'u@d' -w '[REDACTED]' '(a=b)'",
		"ldapwhoami -x -w '" + fakePW + "' -D \"cn=a;b\"":                            "ldapwhoami -x -w '[REDACTED]' -D \"cn=a;b\"",
		"ldapsearch '(&(a=b)(c=d))' -w" + fakePW:                                     "ldapsearch '(&(a=b)(c=d))' -w[REDACTED]",
		"ldapsearch -w '" + fakePW:                                                   "ldapsearch -w [REDACTED]",
		"ipmitool -I lanplus -H 192.0.2.9 -U adm -P " + fakePW + " power status":     "ipmitool -I lanplus -H 192.0.2.9 -U adm -P [REDACTED] power status",
		"ipmitool user set password 2 " + fakePW:                                     "ipmitool user set password 2 [REDACTED]",
		"curl -sku adm:" + fakePW + " https://192.0.2.9/x":                           "curl -sku [REDACTED] https://192.0.2.9/x",
		"curl 'https://h/x?a=1&b=2' -uadm:" + fakePW:                                 "curl 'https://h/x?a=1&b=2' -u[REDACTED]",
		"curl --user \"adm:" + fakePW + "\" https://h":                               "curl --user \"[REDACTED]\" https://h",
		"curl -k -u adm:'" + fakePW + " #1' https://h":                               "curl -k -u [REDACTED] https://h",
		`{"cmd": "curl -u adm:\"` + fakePW + `\" h", "x": 1}`:                        `{"cmd": "curl -u [REDACTED] h", "x": 1}`,
		"['ssh h mysql -p" + fakePW + "', 'keep']":                                   "['ssh h mysql -p[REDACTED]', 'keep']",
		`{"cmd":"mysql -p` + fakePW + `","x":"y"}`:                                   `{"cmd":"mysql -p[REDACTED]","x":"y"}`,
		"curl -x h:3128 --proxy-user adm:" + fakePW + " https://h":                   "curl -x h:3128 --proxy-user [REDACTED] https://h",
		"mysql -u root -p" + fakePW + " -P 3306 db":                                  "mysql -u root -p[REDACTED] -P 3306 db",
		"mysqldump -h 192.0.2.1 -p'" + fakePW + "' db":                               "mysqldump -h 192.0.2.1 -p'[REDACTED]' db",
		"aws configure set aws_secret_access_key " + fakePW:                          "aws configure set aws_secret_access_key [REDACTED]",
		"aws configure set profile.x.aws_session_token " + fakePW + " --x y":         "aws configure set profile.x.aws_session_token [REDACTED] --x y",
		"echo \"demo:" + fakePW + "\" | sudo chpasswd":                               "echo [REDACTED] | sudo chpasswd",
		`{"cmd": "echo \"demo:` + fakePW + `\" | chpasswd", "x": 1}`:                 `{"cmd": "echo [REDACTED] | chpasswd", "x": 1}`,
		"echo -n ', " + fakePW + "' | adcli join":                                    "echo -n [REDACTED] | adcli join",
		"echo demo \"x " + fakePW + "\" | chpasswd":                                  "echo [REDACTED] | chpasswd",
		"echo demo:" + fakePW + "|chpasswd -e":                                       "echo [REDACTED]|chpasswd -e",
		"bash -c echo " + fakePW + " | adcli join -U adm --stdin-password":           "bash -c echo [REDACTED] | adcli join -U adm --stdin-password",
		"net ads join -U \"adm%" + fakePW + "\"":                                     "net ads join -U \"[REDACTED]\"",
		"smbclient //h/s -U adm%" + fakePW + " -c ls":                                "smbclient //h/s -U [REDACTED] -c ls",
		// Inside a string of a log or JSON line.
		`{"cmd": "sshpass -p ` + fakePW + `", "x": 1}`:                   `{"cmd": "sshpass -p [REDACTED]", "x": 1}`,
		`{"cmd": "sh -c \"sshpass -p ` + fakePW + `\"", "x": 1}`:         `{"cmd": "sh -c \"sshpass -p [REDACTED]\"", "x": 1}`,
		`{"cmd": "curl -u \"a:` + fakePW + `\" h", "x": 1}`:              `{"cmd": "curl -u \"[REDACTED]\" h", "x": 1}`,
		`run ['/usr/bin/ldapsearch', '-x', '-w', '` + fakePW + `', 'b']`: `run ['/usr/bin/ldapsearch', '-x', '-w', '[REDACTED]', 'b']`,
		`run ["sshpass", "-p", "` + fakePW + `", "ssh"]`:                 `run ["sshpass", "-p", "[REDACTED]", "ssh"]`,
		`{"args":["sshpass","-p","` + fakePW + `","ssh"]}`:               `{"args":["sshpass","-p","[REDACTED]","ssh"]}`,
		`{"args":["curl","-k","-u","a:` + fakePW + `"],"x":"y"}`:         `{"args":["curl","-k","-u","[REDACTED]"],"x":"y"}`,
		// sudo logs the arguments without quotes.
		"COMMAND=/usr/bin/curl -k https://192.0.2.1/v1?a=1&b=2&c -u a:" + fakePW: "COMMAND=/usr/bin/curl -k https://192.0.2.1/v1?a=1&b=2&c -u [REDACTED]",
		"echo a:" + fakePW + " | sudo /usr/sbin/chpasswd":                        "echo [REDACTED] | sudo /usr/sbin/chpasswd",
		"echo " + fakePW + " | sudo -k -u x -S ls":                               "echo [REDACTED] | sudo -k -u x -S ls",
		"SSHPASS=" + fakePW + " sshpass -e ssh h":                                "SSHPASS=[REDACTED] sshpass -e ssh h",
	} {
		got := string(redactSensitive([]byte(in)))
		if got != want {
			t.Errorf("got  %q\nwant %q", got, want)
		}
		if again := string(redactSensitive([]byte(got))); again != got {
			t.Errorf("second pass changed %q to %q", got, again)
		}
	}
	for _, in := range []string{
		`{"a": "echo start", "b": "keep", "c": "sudo chpasswd < f | chpasswd"}`, `{"a": "echo start\nkeep\nx | passwd"}`, "echo start; x | kinit", "echo | kinit",
		"pcs status -p", "pcs status | grep -p x", "pcs status; run -p x", "echo x | sudo -u y ls", "SSHPASS= sshpass -e ssh h", "curl -sk https://h/x -o f", "curl --user-agent x https://h", "curl -s h | sort -u f",
		"mysql -u root -p", "mysql -P 3306 -h h", "ldapsearch -x -W -b dc=x", "sshpass -e ssh -p 22 h", "sshpass -f /root/f ssh h",
		"ipmitool -I lanplus -H h sel list", "aws configure set region eu-west-1", "aws s3 ls -p x", "ssh -p 22 h", "mkdir -p /etc/ldap/x",
		"rpcs -p 12", "echo x | grep y", "net ads info", "pcsd[12]: started -p 2224",
		`cmdline_options=" -c /x/pcs demo.conf -p"`,
	} {
		if got := string(redactSensitive([]byte(in))); got != in {
			t.Errorf("changed %q to %q", in, got)
		}
	}
}

// auditHex is an audit value that holds a space or a control character.
func auditHex(s string) string { return strings.ToUpper(hex.EncodeToString([]byte(s))) }

// auditLines returns the records that audit writes for one command, in the
// forms of audit.log, the journal and the kernel log.
func auditLines(args ...string) []string {
	execve := fmt.Sprintf("argc=%d", len(args))
	for i, a := range args {
		if strings.ContainsAny(a, " \"\n") {
			execve += fmt.Sprintf(" a%d=%s", i, auditHex(a))
		} else {
			execve += fmt.Sprintf(" a%d=%q", i, a)
		}
	}
	title := "proctitle=" + auditHex(strings.Join(args, "\x00"))
	cmd := `pid=7 uid=0 msg='cwd="/root" cmd=` + auditHex(strings.Join(args, " ")) + ` exe="/usr/bin/sudo" terminal=pts/0 res=success'`
	return []string{
		"type=EXECVE msg=audit(1700000000.123:45): " + execve,
		"Dec 01 10:00:00 h1 audit[77]: EXECVE " + execve,
		"Dec 01 10:00:00 h1 kernel: audit: type=1309 audit(1700000000.123:45): " + execve,
		"type=PROCTITLE msg=audit(1700000000.123:45): " + title,
		"Dec 01 10:00:00 h1 audit: PROCTITLE " + title,
		"[   12.3] audit: type=1327 audit(1700000000.123:45): " + title,
		"type=USER_CMD msg=audit(1700000000.123:46): " + cmd,
		"Dec 01 10:00:00 h1 audit[77]: USER_CMD " + cmd,
	}
}

func TestRedactAuditLine(t *testing.T) {
	leaks := func(s string) bool {
		return strings.Contains(s, fakePW) || strings.Contains(strings.ToUpper(s), auditHex(fakePW))
	}
	for _, args := range [][]string{
		{"weka", "user", "login", "admin", fakePW},
		{"weka", "cluster", "create", "h1", "--admin-password", fakePW, "--x"},
		{"weka", "cluster", "create", "h1", "--admin-password", "a \"b " + fakePW},
		{"weka", "cluster", "create", "--join-secret=" + fakePW},
		{"sshpass", "-p", fakePW, "ssh", "h2"},
		{"bash", "-c", "export DB_PASSWORD=" + fakePW + "; run"},
		{"curl", "-H", "Authorization: Bearer " + fakePW, "https://h"},
		{"curl", "-k", "https://192.0.2.1/v1?a=1&b=2", "-u", "a:" + fakePW},
		{"curl", "-d", "{\n \"a\": 1\n}", "-u", "a:" + fakePW},
	} {
		for _, in := range auditLines(args...) {
			got := string(redactSensitive([]byte(in)))
			if leaks(got) {
				t.Errorf("value left: %q", got)
			}
			head := in[:strings.IndexAny(in, "=")]
			if !strings.HasPrefix(got, head) || strings.Contains(in, " a0=") && !strings.Contains(got, ` a0="`+args[0]+`"`) || strings.HasSuffix(in, "'") && !strings.HasSuffix(got, ` exe="/usr/bin/sudo" terminal=pts/0 res=success'`) {
				t.Errorf("lost more than the arguments: %q", got)
			}
			if again := string(redactSensitive([]byte(got))); again != got {
				t.Errorf("second pass changed %q to %q", got, again)
			}
		}
	}
	// A separator inside an argument does not end the command. (USER_CMD does
	// not tell where an argument ends.)
	for _, in := range auditLines("curl", "-H", "Accept: a; b|c", "-u", "a:"+fakePW)[:6] {
		if got := string(redactSensitive([]byte(in))); leaks(got) {
			t.Errorf("value left: %q", got)
		}
	}
	// An argument written in parts, or in a second record, cannot be judged.
	for _, in := range []string{
		`type=EXECVE msg=audit(1.2:3): argc=3 a0="sh" a1="-c" a2_len=9000 a2[0]=` + auditHex("run "+fakePW[:9]) + " a2[1]=" + auditHex(fakePW),
		`{"msg": "audit[7]: EXECVE argc=5 a0=\"weka\" a1=\"user\" a2=\"login\" a3=\"admin\" a4=\"` + fakePW + `\"", "x": 1}`,
		"h1 audit[7]: EXECVE a7=" + auditHex("x "+fakePW) + ` a8="` + fakePW + `"`,
		`type=EXECVE msg=audit(1.2:3): argc=5 a0="weka" a1="user" a2="login" a3="admin" a4="` + fakePW, // cut
		"type=PROCTITLE msg=audit(1.2:3): proctitle=" + auditHex("weka\x00user\x00login\x00admin\x00"+fakePW) + "4",
	} {
		if got := string(redactSensitive([]byte(in))); leaks(got) || leaks(strings.ReplaceAll(got, " a2[1]=", "")) {
			t.Errorf("value left: %q", got)
		}
	}
	keep := []string{
		"type=SYSCALL msg=audit(1.2:3): arch=c000003e syscall=59 success=yes exit=0 a0=55d0c1 a1=55d0c2 a2=55d0c3 a3=8 items=2 comm=\"weka\" exe=\"/usr/bin/weka\" key=\"cmds\"\x1dARCH=x86_64 SYSCALL=execve",
		"type=PATH msg=audit(1.2:3): item=0 name=\"/usr/bin/weka\" inode=5",
		`type=PROCTITLE msg=audit(1.2:3): proctitle="weka"`,
		"h1 augenrules[7]: audit rule -a always,exit -F arch=b64 -S execve -F a1=0x5 -k EXECVE",
		"type=EXECVE msg=audit(1.2:3): argc=1 a0=" + auditHex("a b"),
	}
	keep = append(keep, auditLines("weka", "local", "ps")...)
	keep = append(keep, auditLines("bash", "-c", "ls -l /opt/weka; weka status")...)
	keep = append(keep, auditLines("weka", "user", "login", "admin")...)
	keep = append(keep, auditLines("bash", "-c", "curl -s h | sort -u f; pcs status; run -p x")...)
	for _, in := range keep {
		if got := string(redactSensitive([]byte(in))); got != in {
			t.Errorf("changed %q\nto      %q", in, got)
		}
	}
}

func TestRedactSensitive_NameValuePairs(t *testing.T) {
	esc := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	jsonEnv := "{\n  \"env\": [\n    {\n      \"name\": \"DB_PASSWORD\",\n      \"value\": \"a\\\"" + fakePW + "\"\n    },\n    {\n      \"name\": \"MODE\",\n      \"value\": \"keep\"\n    }\n  ]\n}\n"
	compact := `{"env":[{"name":"API_TOKEN","value":"a\"` + fakePW + `"},{"name":"MODE","value":"keep"},{"name":"X_SECRET","valueFrom":{"k":"keep"}}]}`
	for name, in := range map[string]string{
		"JSON":                  jsonEnv,
		"JSON, compact":         compact,
		"JSON, escaped":         `{"note": ` + esc(compact) + `}`,
		"JSON in YAML":          "metadata:\n  last-applied: |\n    " + compact + "\n",
		"YAML":                  "env:\n- name: DB_PASSWORD\n  value: " + fakePW + " x\n- name: MODE\n  value: keep\n",
		"YAML, quoted, CR":      "env:\r\n  - name: \"DB_PASSWORD\"\r\n    value: '" + fakePW + "'\r\n  - name: MODE\r\n    value: keep\r\n",
		"YAML, short names":     "- name: REDIS_AUTH\n  value: " + fakePW + "\n- name: pass\n  value: " + fakePW + "\n- name: PATH\n  value: keep\n",
		"YAML, more names":      "- name: DBPASS\n  value: " + fakePW + "\n- name: DB_PASSWORD_1\n  value: " + fakePW + "\n- name: PATH\n  value: keep\n",
		"YAML, block":           "env:\n- name: DB_PASSWORD\n  value: |-\n    " + fakePW + "\n\n    " + fakePW + "\n- name: MODE\n  value: keep\n",
		"YAML, folded":          "env:\n  - name: DEMO_SECRET\n    value: a b\n      " + fakePW + "\n  - name: MODE\n    value: keep\n",
		"YAML, pair in a block": "- name: DB_PASSWORD\n  value: |\n    name: X_TOKEN\n    value: " + fakePW + "\n- name: MODE\n  value: keep\n",
		"YAML, name inside":     "- name: WEKA_ROLE_ID\n  value: " + fakePW + "\nother: keep\n",
	} {
		got := string(redactSensitive([]byte(in)))
		if strings.Contains(got, fakePW) || !strings.Contains(got, "keep") {
			t.Errorf("%s: %q", name, got)
		}
		if strings.Count(got, "\n") != strings.Count(in, "\n") || strings.Count(got, "keep") != strings.Count(in, "keep") {
			t.Errorf("%s: other lines changed: %q", name, got)
		}
		if json.Valid([]byte(in)) && !json.Valid([]byte(got)) {
			t.Errorf("%s: no longer valid JSON: %q", name, got)
		}
		if again := string(redactSensitive([]byte(got))); again != got {
			t.Errorf("%s: second pass changed %q to %q", name, got, again)
		}
	}
	for n := strings.Index(jsonEnv, fakePW) + 4; n < strings.Index(jsonEnv, fakePW)+len(fakePW); n++ {
		if got := string(redactSensitive([]byte(jsonEnv[:n]))); strings.Contains(got, fakePW[:4]) {
			t.Errorf("cut value left: %q", got)
		}
	}
	for _, in := range []string{
		"- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      name: demo\n",
		"- name: DB_PASSWORD\n  value: \"\"\n- name: DB_TOKEN\n  value:\n- name: x\n",
		"- name: demo-token\n  mountPath: /x\n  value: keep\n",
		`{"name": "tokens", "value": 5}, {"name": "X_TOKEN", "value": ""}`,
		"- name: DB_PASSWORD_FILE\n  value: /run/x\n- name: MAX_API_KEYS_PER_USER\n  value: \"5\"\n",
		`[{"name": "NO_BYPASS", "value": "5"}, {"name": "AUTHORIZATION_ERROR", "value": "7"}]`,
		"hostname: demo-token\nvalue: 5\n", "name: token\n\nvalue: 5\n",
	} {
		if got := string(redactSensitive([]byte(in))); got != in {
			t.Errorf("changed %q to %q", in, got)
		}
	}
}

func TestRedactSensitive_ArgumentLists(t *testing.T) {
	for in, want := range map[string]string{
		"run ['demo', '--join-token', '" + fakePW + "', 'keep']":         "run ['demo', '--join-token', '[REDACTED]', 'keep']",
		`{"args":["--api-token","a\"` + fakePW + `","keep"]}`:            `{"args":["--api-token","[REDACTED]","keep"]}`,
		`{"note":"{\"args\":[\"--api-token\",\"` + fakePW + `\"]}"}`:     `{"note":"{\"args\":[\"--api-token\",\"[REDACTED]\"]}"}`,
		"[\n  \"--api-token\",\n  \"" + fakePW + "\",\n  \"keep\"\n]\n":  "[\n  \"--api-token\",\n  \"[REDACTED]\",\n  \"keep\"\n]\n",
		"- run x --api-token\n  " + fakePW + "\n":                        "- run x --api-token\n  [REDACTED]\n",
		"\"a\" x --api-token\n" + fakePW + "\n":                          "\"a\" x --api-token\n[REDACTED]\n",
		"[\n  \"--api-token\",\n  \"-" + fakePW + "\"\n]\n":              "[\n  \"--api-token\",\n  \"[REDACTED]\"\n]\n",
		"args:\n- --api-token\n- " + fakePW + "\n- keep\n":               "args:\n- --api-token\n- [REDACTED]\n- keep\n",
		"args:\n  - \"--api-token\"\n  - '" + fakePW + " x'\n  - keep\n": "args:\n  - \"--api-token\"\n  - '[REDACTED]'\n  - keep\n",
	} {
		got := string(redactSensitive([]byte(in)))
		if got != want {
			t.Errorf("got  %q\nwant %q", got, want)
		}
		if json.Valid([]byte(in)) && !json.Valid([]byte(got)) {
			t.Errorf("no longer valid JSON: %q", got)
		}
		if again := string(redactSensitive([]byte(got))); again != got {
			t.Errorf("second pass changed %q to %q", got, again)
		}
	}
	for _, in := range []string{
		`{"cmd":"x '--api-token',","x":["k"]}`,
		`["--api-token", "--other", "x"]`, `["--no-secrets", "x"]`, "[\n  \"--api-token\",\n  \"--other\"\n]\n", "[\n  \"--no-secrets\",\n  \"x\"\n]\n",
		"[\n  \"--api-token\"\n]\n", "args:\n- --api-token\n- --other\n- x\n", "{\n  \"a\": \"--api-token\",\n  \"b\": \"x\"\n}\n",
		"use \"--api-token\",\nor a file\n", "- --api-token\nnext: x\n",
	} {
		if got := string(redactSensitive([]byte(in))); got != in {
			t.Errorf("changed %q to %q", in, got)
		}
	}
}

func TestRedactSensitive_AuthorizationSchemes(t *testing.T) {
	digest := "Authorization: Digest username=\"u\", uri=\"/a, b\", qop=auth, response=\"" + fakePW + "\", opaque=\"" + fakePW + "\""
	for in, want := range map[string]string{
		"Authorization: DEMO4-HMAC Credential=" + fakePW + "/20260101/x":       "Authorization: DEMO4-HMAC [REDACTED]",
		"Authorization: API_TOKEN=" + fakePW[:8]:                               "Authorization: API_TOKEN=[REDACTED]",
		`{"cmd": "curl -H \"Authorization: Bearer ` + fakePW + `\" h"}`:        `{"cmd": "curl -H \"Authorization: Bearer [REDACTED]\" h"}`,
		`{"cmd": "curl -H \"Authorization: Demo ` + fakePW + fakePW + `\" h"}`: `{"cmd": "curl -H \"Authorization: Demo [REDACTED]\" h"}`,
		`-H \"Authorization: Bearer \$TOKEN\"`:                                 `-H \"Authorization: Bearer [REDACTED]\"`,
		"> " + digest:                                                          "> Authorization: Digest [REDACTED]",
		"-H '" + digest + "' -X GET":                                           "-H 'Authorization: Digest [REDACTED]' -X GET",
		`{"h": "` + strings.ReplaceAll(digest, `"`, `\"`) + `", "x": 1}`:       `{"h": "Authorization: Digest [REDACTED]", "x": 1}`,
		digest[:len(digest)-1]:                                                 "Authorization: Digest [REDACTED]",
		"Proxy-Authorization: digest nonce=" + fakePW + ",nc=1 keep":           "Proxy-Authorization: digest [REDACTED] keep",
		"curl -H 'Authorization: SRT " + fakePW + "." + fakePW + "' https://h": "curl -H 'Authorization: SRT [REDACTED]' https://h",
		"Authorization: Demo-1 " + fakePW + fakePW:                             "Authorization: Demo-1 [REDACTED]",
		"Authorization: " + fakePW + fakePW + "\nkeep":                         "Authorization: [REDACTED]\nkeep",
	} {
		got := string(redactSensitive([]byte(in)))
		if got != want {
			t.Errorf("got  %q\nwant %q", got, want)
		}
		if again := string(redactSensitive([]byte(got))); again != got {
			t.Errorf("second pass changed %q to %q", got, again)
		}
	}
	for _, in := range []string{
		"Authorization: Digest", "Authorization: denied for user bob", "authorization: Node,RBAC", "Image digest sha256:ab12 Digest x=1",
		"Authorization: is described in the security chapter",
	} {
		if got := string(redactSensitive([]byte(in))); got != in {
			t.Errorf("changed %q to %q", in, got)
		}
	}
}

// ── stored log content ───────────────────────────────────────────────────────

// tarEntries returns the entries of a tar as name -> content.
func tarEntries(t *testing.T, r io.Reader) map[string]string {
	t.Helper()
	files := map[string]string{}
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return files
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		files[hdr.Name] = string(data)
	}
}

// collectOne writes content to a file called name, collects it and returns
// its manifest entry as JSON and the archive entries.
func collectOne(t *testing.T, name string, content []byte) (string, map[string]string) {
	t.Helper()
	src := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(src, content, 0600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	res := collectLogFile(tw, src, "d/"+name)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	entry, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	return string(entry), tarEntries(t, &buf)
}

func gzipped(data []byte) []byte {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	_, _ = gw.Write(data)
	gw.Close()
	return buf.Bytes()
}

// demoLog is a log of n lines with a password in every tenth line. The line
// numbers are hashed so that its .gz does not become tiny.
func demoLog(n int) []byte {
	var b bytes.Buffer
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "Nov  1 10:00:00 h1 app[%d]: id %x\n", i, sha256.Sum256([]byte{byte(i), byte(i >> 8)}))
		if i%10 == 0 {
			fmt.Fprintf(&b, "Nov  1 10:00:00 h1 app[%d]: password: %s\n", i, fakePW)
		}
	}
	return b.Bytes()
}

// fakeSamples is binary data shaped like a performance recording: records of
// a small header with many zero bytes and a compressed block.
func fakeSamples() []byte {
	var b bytes.Buffer
	for i := 0; i < 20; i++ {
		b.Write([]byte{0xef, 0xbe, 0xed, 0xfe, 0, 0, 0, 0, byte(i), 0, 0, 0, 1, 0, 0, 0})
		b.WriteString("h1.example\x00\x00\x00\x00")
		b.Write(gzipped(demoLog(40 + i)))
	}
	return b.Bytes()
}

// A log with NUL bytes (a hole left by a crash or by log rotation) is text.
func TestCollectLogFile_NULsInLog(t *testing.T) {
	log := demoLog(3000)
	mid := bytes.Index(log[len(log)/2:], []byte("\n")) + len(log)/2 + 1
	hole := make([]byte, 4096)
	for name, content := range map[string][]byte{
		"start":     append(append([]byte{}, hole...), log...),
		"long hole": append(make([]byte, 300<<10), log...),
		"middle":    append(append(append([]byte{}, log[:mid]...), hole...), log[mid:]...),
		"flag":      []byte("run: tool --password\x00" + fakePW + "\x00--verbose\n"),
		"group sep": bytes.ReplaceAll(append(hole, log...), []byte("id "), []byte("id \x1d")),
	} {
		entry, files := collectOne(t, "syslog", content)
		got, ok := files["d/syslog"]
		if !ok || strings.Contains(got, fakePW) || !strings.Contains(got, "[REDACTED]") {
			t.Errorf("%s: not stored redacted (stored=%v)", name, ok)
		}
		if strings.Contains(got, "\x00") {
			t.Errorf("%s: NUL bytes stored", name)
		}
		if !strings.Contains(entry, "NUL bytes") {
			t.Errorf("%s: manifest entry does not name the NULs: %s", name, entry)
		}
	}
	entry, files := collectOne(t, "syslog", hole)
	if got, ok := files["d/syslog"]; !ok || strings.Contains(got, "\x00") {
		t.Errorf("only NULs: stored=%v %q, %s", ok, got, entry)
	}
}

// A panic while redacting leaves a note, never the text.
func TestGuardRedaction(t *testing.T) {
	var got string
	console, debug := captureOutput(t, func() {
		got = string(guardRedaction([]byte("pass"+"word: "+fakePW), func(b []byte) []byte { return b[len(b)+1:] }))
	})
	if strings.Contains(got+console+debug, fakePW) || !strings.HasPrefix(got, "[left out: ") ||
		!strings.Contains(console, "the redaction failed") || console != debug {
		t.Errorf("content %q, console %q, debug log %q", got, console, debug)
	}
}

func TestIsLikelyText(t *testing.T) {
	random := make([]byte, 0, 32*300)
	for i := 0; i < 300; i++ {
		sum := sha256.Sum256([]byte{byte(i), byte(i >> 8), 7})
		random = append(random, sum[:]...)
	}
	for name, c := range map[string]struct {
		data []byte
		want bool
	}{
		"empty":         {nil, true},
		"log":           {demoLog(100), true},
		"one control":   {[]byte("a\x01b"), true},
		"colours":       {[]byte(strings.Repeat("\x1b[31mERR\x1b[0m x\n", 500)), true},
		"utf-8":         {[]byte(strings.Repeat("température élevée ✓\n", 500)), true},
		"samples":       {fakeSamples(), false},
		"gzip":          {gzipped(demoLog(500)), false},
		"random":        {random, false},
		"NULs + random": {append(make([]byte, 100<<10), random...), false},
		"separators":    {[]byte(strings.Repeat("a=1\x01b=2\x01\n", 500)), true},
		"utf-16":        {[]byte("\xff\xfea\x00b\x00"), false},
		"mark, no NUL":  {[]byte("\xff\xfepassword: x\n"), true},
	} {
		if got := isLikelyText(c.data); got != c.want {
			t.Errorf("%s: isLikelyText = %v, want %v", name, got, c.want)
		}
	}
}

func TestCollectLogFile_BinaryUnchanged(t *testing.T) {
	want := fakeSamples()
	entry, files := collectOne(t, "atop.stats", want)
	if files["d/atop.stats"] != string(want) {
		t.Error("binary file changed")
	}
	if strings.Contains(entry, "note") {
		t.Errorf("unexpected note: %s", entry)
	}
	if _, files = collectOne(t, "atop.stats.1.gz", gzipped(want)); files["d/atop.stats.1"] != string(want) {
		t.Error("binary file inside a .gz changed")
	}
}

// A .gz is unpacked in memory: no temp file, and TMPDIR does not matter.
func TestCollectLogFile_Gzip(t *testing.T) {
	log := demoLog(3000)
	want := string(redactSensitive(log))
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	src := filepath.Join(t.TempDir(), "syslog.2.gz")
	_ = os.WriteFile(src, gzipped(log), 0600)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	res := collectLogFile(tw, src, "d/syslog.2.gz")
	tw.Close()
	files := tarEntries(t, &buf)
	if len(files) != 1 || files["d/syslog.2"] != want || res.DestPath != "d/syslog.2" || res.Error != "" {
		t.Errorf("good .gz not stored unpacked and redacted: %+v", res)
	}
	// Compressed content under another name.
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	src = filepath.Join(filepath.Dir(src), "app.log.1")
	_ = os.WriteFile(src, gzipped(log), 0600)
	buf.Reset()
	tw = tar.NewWriter(&buf)
	collectLogFile(tw, src, "d/app.log.1")
	tw.Close()
	if files := tarEntries(t, &buf); files["d/app.log.1"] != want {
		t.Error("gzip data without the .gz name not stored unpacked and redacted")
	}
}

func TestCollectLogFile_DamagedGzip(t *testing.T) {
	log := demoLog(3000)
	gz := gzipped(log)
	entry, files := collectOne(t, "syslog.2.gz", gz[:len(gz)/2])
	got := files["d/syslog.2"]
	if len(files) != 1 || len(got) < len(log)/4 || !strings.HasPrefix(string(redactSensitive(log)), got) || !strings.HasSuffix(got, "\n") {
		t.Errorf("cut .gz: %d entries, %d bytes of %d kept", len(files), len(got), len(log))
	}
	if !strings.Contains(entry, "damaged .gz") {
		t.Errorf("cut .gz: not in the manifest entry: %s", entry)
	}
	bad := append([]byte{}, gz...)
	bad[len(bad)-5] ^= 0xff // checksum
	if _, files = collectOne(t, "syslog.2.gz", bad); files["d/syslog.2"] != string(redactSensitive(log)) {
		t.Error("wrong checksum: content not kept")
	}
	for name, content := range map[string][]byte{"header": append([]byte("xx"), gz...), "only a header": gz[:12]} {
		entry, files = collectOne(t, "syslog.2.gz", content)
		if len(files) != 0 || !strings.Contains(entry, `"skipped":true`) || !strings.Contains(entry, "skip_reason") {
			t.Errorf("%s: want the file left out with a reason: %d entries, %s", name, len(files), entry)
		}
	}
}

// Text or nothing under the name of a compressed file is stored as it is.
func TestCollectLogFile_NotCompressed(t *testing.T) {
	for name, content := range map[string]string{"a.log.2.gz": "password: " + fakePW + "\n", "a.log.1.gz": "", "cut-20260301.xz": ""} {
		entry, files := collectOne(t, name, []byte(content))
		if got, ok := files["d/"+name]; !ok || got != string(redactSensitive([]byte(content))) || strings.Contains(entry, "skip") {
			t.Errorf("%s: stored=%v, %s", name, ok, entry)
		}
	}
}

// The unpacked content of x.gz does not take the name of x if both exist.
func TestCollectLogFile_GzipNextToOriginal(t *testing.T) {
	dir := t.TempDir()
	log := demoLog(3000)
	gz := gzipped(log)
	_ = os.WriteFile(filepath.Join(dir, "a.log.1"), log, 0600)
	_ = os.WriteFile(filepath.Join(dir, "a.log.1.gz"), gz[:len(gz)/2], 0600)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	collectLogFile(tw, filepath.Join(dir, "a.log.1"), "d/a.log.1")
	res := collectLogFile(tw, filepath.Join(dir, "a.log.1.gz"), "d/a.log.1.gz")
	tw.Close()
	files := tarEntries(t, &buf)
	if len(files) != 2 || files["d/a.log.1"] != string(redactSensitive(log)) || res.DestPath != "d/a.log.1.unpacked" {
		t.Errorf("%d entries, a.log.1 has %d bytes of %d, second is %s", len(files), len(files["d/a.log.1"]), len(log), res.DestPath)
	}
}

func TestCollectLogFile_GzipLimit(t *testing.T) {
	defer func(n int64) { maxUnpackedLog = n }(maxUnpackedLog)
	log := demoLog(3000)
	maxUnpackedLog = int64(len(log))
	if entry, files := collectOne(t, "a.log.1.gz", gzipped(log)); files["d/a.log.1"] != string(redactSensitive(log)) || strings.Contains(entry, "note") {
		t.Errorf("file at the limit was cut: %s", entry)
	}
	maxUnpackedLog = 1 << 20
	entry, files := collectOne(t, "a.log.1.gz", gzipped(bytes.Repeat([]byte("0123456789abcde\n"), 1<<20)))
	if n := len(files["d/a.log.1"]); n == 0 || n > 1<<20 {
		t.Errorf("stored %d bytes, limit %d", n, 1<<20)
	}
	if !strings.Contains(entry, "first 1 MB") {
		t.Errorf("cut is not in the manifest entry: %s", entry)
	}
}

func TestCollectLogFile_OtherCompression(t *testing.T) {
	for name, content := range map[string]string{
		"messages-20260301.xz":  "\xfd7zXZ\x00data",
		"syslog.log.3.zst":      "\x28\xb5\x2f\xfddata",
		"messages-20260301.bz2": "BZh91AY&SYdata",
		"syslog.log.4":          "\xfd7zXZ\x00data",
	} {
		entry, files := collectOne(t, name, []byte(content))
		if len(files) != 0 || !strings.Contains(entry, `"skipped":true`) || !strings.Contains(entry, "cannot be redacted") {
			t.Errorf("%s: want the file left out with a reason: %d entries, %s", name, len(files), entry)
		}
	}
	for _, name := range []string{"messages-20260301.xz", "syslog.log.3.zst", "messages-20260301.bz2"} {
		if !isRotatedFile(name) {
			t.Errorf("%s is not matched against the time window", name)
		}
	}
}

// The merge step with the anonymizer uses the same text test.
func TestMergeArchive_NULsInLog(t *testing.T) {
	saved := globalAnonymizer
	defer func() { globalAnonymizer = saved }()
	globalAnonymizer = newAnonymizer(true)
	globalAnonymizer.finalize()
	var src, out bytes.Buffer
	gw := gzip.NewWriter(&src)
	tw := tar.NewWriter(gw)
	log := append(make([]byte, 4096), []byte("peer 192.0.2.77 password: "+fakePW+"\n")...)
	_ = tw.WriteHeader(&tar.Header{Name: "old/hosts/h1/system/syslog", Mode: 0644, Size: int64(len(log))})
	_, _ = tw.Write(log)
	tw.Close()
	gw.Close()
	otw := tar.NewWriter(&out)
	if _, err := mergeArchive(otw, &src, "new"); err != nil {
		t.Fatal(err)
	}
	otw.Close()
	for name, got := range tarEntries(t, &out) {
		if strings.Contains(got, fakePW) || strings.Contains(got, "192.0.2.77") {
			t.Errorf("%s: not redacted or not anonymized: %q", name, got)
		}
	}
}

func TestCollectK8sOptWekaLogs_CompressedLogs(t *testing.T) {
	dir := t.TempDir()
	log := demoLog(200)
	for name, data := range map[string][]byte{"a.log.1.gz": gzipped(log), "a.log.2.xz": []byte("\xfd7zXZ\x00data"), "a.log": append(make([]byte, 4096), log...), "a.log.gz": gzipped(log)} {
		_ = os.WriteFile(filepath.Join(dir, name), data, 0600)
	}
	script := "#!/bin/sh\nfor a; do last=$a; done\ncase \"$*\" in\n*' find '*) for f in a.log.gz a.log a.log.1.gz a.log.2.xz; do echo /opt/weka/logs/c0/$f; done;;\n*) cat " + dir + "/${last##*/};;\nesac\n"
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	m := &k8sManifest{}
	collectK8sOptWekaLogs(tw, &kubectlRunner{timeout: 10 * time.Second}, "ns", "pod", "r", m)
	tw.Close()
	files := tarEntries(t, &buf)
	if want := string(redactSensitive(log)); files["r/c0/a.log.1"] != want || strings.TrimLeft(files["r/c0/a.log"], " ") != want || files["r/c0/a.log.unpacked"] != want || len(files) != 3 {
		t.Errorf("want a.log and the unpacked a.log.1 and a.log.unpacked, all redacted; got %d entries", len(files))
	}
	if !strings.Contains(strings.Join(m.Errors, "\n"), "a.log.2.xz") {
		t.Errorf("file left out is not in the manifest: %v", m.Errors)
	}
	if !strings.Contains(strings.Join(m.Errors, "\n"), "a.log: 4096 NUL bytes") {
		t.Errorf("NULs are not in the manifest: %v", m.Errors)
	}
}

// ── console and debug log ────────────────────────────────────────────────────

// captureOutput returns what f writes to stderr and to the debug log.
func captureOutput(t *testing.T, f func()) (console, debug string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	// A file as in a real run, because commands log in parallel.
	log, err := os.Create(filepath.Join(t.TempDir(), "debug.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	oldErr, oldLog := os.Stderr, debugLog
	os.Stderr, debugLog = w, log
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	func() {
		defer func() { os.Stderr, debugLog = oldErr, oldLog; w.Close() }()
		f()
	}()
	b, err := os.ReadFile(log.Name())
	if err != nil {
		t.Fatal(err)
	}
	return <-done, string(b)
}

func TestLogFunctionsRedact(t *testing.T) {
	defer func(v bool) { verbose = v }(verbose)
	verbose = true
	for name, f := range map[string]func(string, ...interface{}){"logf": logf, "vlogf": vlogf, "warnf": warnf, "errorf": errorf} {
		console, debug := captureOutput(t, func() { f("[%s] failed: %v\nnext line", "h1", errors.New("bad password: "+fakePW)) })
		if strings.Contains(console+debug, fakePW) {
			t.Errorf("%s: password written", name)
		}
		if console != debug || !strings.Contains(console, "[h1] failed: bad password: [REDACTED]\nnext line\n") {
			t.Errorf("%s: got %q and %q", name, console, debug)
		}
	}
}

func TestRunCommand_RedactsError(t *testing.T) {
	spec := CommandSpec{Name: "x", Cmd: "echo 'login failed, password: " + fakePW + "' >&2; exit 3"}
	var res CommandResult
	console, debug := captureOutput(t, func() { res, _ = runCommand(spec, 10*time.Second) })
	entry, _ := json.Marshal(HostManifest{Commands: []CommandResult{res}})
	for name, got := range map[string]string{"console": console, "debug log": debug, "manifest": string(entry), "bundle": string(commandFileContent(CommandSpec{}, nil, res.Error))} {
		if strings.Contains(got, fakePW) {
			t.Errorf("%s holds the password", name)
		}
	}
	if res.Error != "login failed, password: [REDACTED]" {
		t.Errorf("error text: %q", res.Error)
	}
}

// Redaction at the source must not change the tool's own command lines.
func TestBuiltinCommandsUnchangedByRedaction(t *testing.T) {
	specs := append(append([]CommandSpec{}, systemCommands...), defaultCommands...)
	from := time.Now().Add(-time.Hour)
	specs = append(append(specs, buildWindowedDefaultCmds(from, time.Now())...), buildProfileCommands(ProfileAll, from, time.Now())...)
	for _, s := range specs {
		if got := string(redactSensitive([]byte(s.Cmd))); got != s.Cmd {
			t.Errorf("%s: %q becomes %q", s.Name, s.Cmd, got)
		}
	}
}

func TestProcCmdline(t *testing.T) {
	for in, want := range map[string]string{
		"/usr/bin/tool\x00-v\x00\x00run\x00":                  "/usr/bin/tool -v run",
		"tool\x00password: " + fakePW + "\x00":                "tool password: [REDACTED]",
		"tool\x00--password\x00" + fakePW + "\x00-v\x00":      "tool --password [REDACTED] -v",
		"sh\x00-c\x00login; echo\npassword: " + fakePW + "\n": "sh -c login; echo\npassword: [REDACTED]\n",
		"": "",
	} {
		if got := procCmdline([]byte(in)); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// ── output files ─────────────────────────────────────────────────────────────

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode()
}

// stubPath leaves only sh and the given scripts in PATH, so a collection run
// in a test does not run the real host commands.
func stubPath(t *testing.T, scripts map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sh, filepath.Join(dir, "sh")); err != nil {
		t.Fatal(err)
	}
	for name, body := range scripts {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	wekaStatus = sync.OnceValues(runWekaStatus) // another weka, another answer
	wekaSkipReason = sync.OnceValue(findWekaSkipReason)
	return dir
}

// Bundles, debug logs, keys and staged copies are 0600, whether the file is
// new or was there with a wider mode.
func TestOutputFilesArePrivate(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0022))
	defer func(w io.Writer) { debugLog = w }(debugLog)
	stubPath(t, map[string]string{"kubectl": "[ \"$1\" = version ] && echo v1 && exit 0\nexit 1\n"})
	from := time.Now().Add(-time.Minute)
	for _, existing := range []bool{false, true} {
		dir := t.TempDir()
		path := func(name string) string {
			p := filepath.Join(dir, name)
			if existing {
				_ = os.WriteFile(p, []byte("old"), 0644)
			}
			return p
		}
		local, merged, k8s, staged, key := path("local.tar.gz"), path("merged.tar.gz"), path("k8s.tar.gz"), path("staged.tar.gz"), path("key.json")
		captureOutput(t, func() {
			if err := writeArchive(local, false, ProfileDefault, from, time.Now(), 5*time.Second, 5*time.Second, true, true, nil, nil, nil, "gzip"); err != nil {
				t.Errorf("local run: %v", err)
			}
			if _, err := writeMergedArchive(merged, false, nil, ProfileDefault, from, time.Now(), 5*time.Second, 5*time.Second, true, time.Now(), nil, "gzip"); err != nil {
				t.Errorf("cluster run: %v", err)
			}
			if code := runK8sMode([]string{"--output", k8s, "--cmd-timeout", "5s"}); code != 0 {
				t.Errorf("k8s run: exit %d", code)
			}
		})
		if err := copyPrivate(local, staged); err != nil {
			t.Fatal(err)
		}
		if err := newAnonymizer(true).writeKey(key); err != nil {
			t.Fatal(err)
		}
		entries, _ := os.ReadDir(dir)
		if len(entries) != 6 { // the five above and the k8s debug log
			t.Errorf("existing=%v: %d files, want 6", existing, len(entries))
		}
		for _, e := range entries {
			if mode := fileMode(t, filepath.Join(dir, e.Name())); mode != 0600 {
				t.Errorf("existing=%v: %s has mode %v", existing, e.Name(), mode)
			}
		}
	}
}

// A device or a pipe given as --output keeps its mode and is never removed.
func TestOutputToNonRegularFile(t *testing.T) {
	exitCleanupsMu.Lock()
	saved := exitCleanups
	exitCleanups = nil
	exitCleanupsMu.Unlock()
	defer func() {
		exitCleanupsMu.Lock()
		exitCleanups = saved
		exitCleanupsMu.Unlock()
	}()
	fifo := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(fifo, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fifo, 0644); err != nil {
		t.Fatal(err)
	}
	f, err := createPrivate(fifo)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	removeOnInterrupt(fifo)
	runExitCleanups()
	if mode := fileMode(t, fifo); mode != os.ModeNamedPipe|0644 {
		t.Errorf("pipe changed: %v", mode)
	}
	if f, err := createPrivate("/dev/null"); err != nil {
		t.Errorf("/dev/null: %v", err)
	} else {
		f.Close()
	}
}

func TestSudoOwner(t *testing.T) {
	for _, c := range []struct {
		euid         int
		uid, gid     string
		wantU, wantG int
		ok           bool
	}{
		{0, "1000", "1001", 1000, 1001, true},
		{0, "", "", 0, 0, false},
		{0, "0", "0", 0, 0, false},
		{0, "1000", "", 0, 0, false},
		{0, "x", "1", 0, 0, false},
		{0, "-1", "-1", 0, 0, false},
		{1000, "1001", "1001", 0, 0, false}, // not root
	} {
		if u, g, ok := sudoOwner(c.euid, c.uid, c.gid); u != c.wantU || g != c.wantG || ok != c.ok {
			t.Errorf("%+v: got %d %d %v", c, u, g, ok)
		}
	}
}

// An existing file is replaced, not opened: another user may own it or have it
// open. For root, opening one of another user in /tmp can also be refused.
func TestCreatePrivate_ReplacesFile(t *testing.T) {
	dir := t.TempDir()
	path, other, link := filepath.Join(dir, "a"), filepath.Join(dir, "b"), filepath.Join(dir, "link")
	_ = os.WriteFile(path, []byte("old"), 0644)
	_ = os.Link(path, other)
	_ = os.Symlink(other, link)
	f, err := createPrivate(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("new")
	f.Close()
	if got, _ := os.ReadFile(other); string(got) != "old" {
		t.Errorf("the old file was written to: %q", got)
	}
	if f, err = createPrivate(link); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if fileMode(t, link)&os.ModeSymlink == 0 || fileMode(t, other) != 0600 {
		t.Error("a symlink given as output is not followed")
	}
}

// As root under sudo the files belong to the user who ran sudo.
func TestCreatePrivate_SudoUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	t.Setenv("SUDO_UID", "1234")
	t.Setenv("SUDO_GID", "1235")
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	_ = os.WriteFile(target, nil, 0600)
	_ = os.Symlink(target, filepath.Join(dir, "link"))
	for _, c := range []struct {
		name     string
		uid, gid uint32
	}{{"b.tar.gz", 1234, 1235}, {"b.tar.gz", 1234, 1235}, {"link", 0, 0}} { // the target of a link keeps its owner
		path := filepath.Join(dir, c.name)
		f, err := createPrivate(path)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		fi, _ := os.Stat(path)
		if st := fi.Sys().(*syscall.Stat_t); st.Uid != c.uid || st.Gid != c.gid || fi.Mode() != 0600 {
			t.Errorf("%s: owner %d:%d mode %v", c.name, st.Uid, st.Gid, fi.Mode())
		}
	}
	t.Setenv("SUDO_UID", "")
	path := filepath.Join(dir, "b.tar.gz")
	f, err := createPrivate(path)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if fi, _ := os.Stat(path); fi.Sys().(*syscall.Stat_t).Uid != 0 {
		t.Error("a file of another user was kept")
	}
}

func TestRestrictOldFiles(t *testing.T) {
	dir, other := t.TempDir(), t.TempDir()
	target := filepath.Join(other, "target")
	for path, mode := range map[string]os.FileMode{
		filepath.Join(dir, "old.tar.gz"): 0644, filepath.Join(dir, "old.log"): 0666, filepath.Join(dir, "ro"): 0400, target: 0644,
	} {
		_ = os.WriteFile(path, []byte("x"), 0600)
		_ = os.Chmod(path, mode)
	}
	_ = os.Symlink(target, filepath.Join(dir, "link"))
	_ = os.Mkdir(filepath.Join(dir, "sub"), 0755)
	_ = syscall.Mkfifo(filepath.Join(dir, "pipe"), 0644)
	pipeMode := fileMode(t, filepath.Join(dir, "pipe"))

	if n := restrictOldFiles(dir, filepath.Join(dir, "missing")); n != 2 {
		t.Errorf("changed %d files, want 2", n)
	}
	for name, want := range map[string]os.FileMode{"old.tar.gz": 0600, "old.log": 0600, "ro": 0400, "sub": os.ModeDir | 0755, "pipe": pipeMode} {
		if got := fileMode(t, filepath.Join(dir, name)); got != want {
			t.Errorf("%s: mode %v, want %v", name, got, want)
		}
	}
	if got := fileMode(t, target); got != 0644 {
		t.Errorf("target of the symlink changed: %v", got)
	}

	old := filepath.Join(dir, "old.log")
	_ = os.Chmod(old, 0644)
	restrictOwnFolders(1000, dir)
	if got := fileMode(t, old); got != 0644 {
		t.Errorf("changed without root: %v", got)
	}
	restrictOwnFolders(0, dir)
	if got := fileMode(t, old); got != 0600 {
		t.Errorf("not changed as root: %v", got)
	}
}

func TestOwnerHint(t *testing.T) {
	const unset = "4294967295"
	for _, c := range []struct {
		owner    uint32
		loginUID string
		want     string
	}{
		{0, "1234567", "chown 1234567 /b/x.tar.gz"},
		{0, unset, "chown <user> /b/x.tar.gz"}, // login not recorded
		{0, "", "chown <user> /b/x.tar.gz"},
		{0, "0", ""},          // logged in as root
		{1000, "1234567", ""}, // given to the sudo user
		{1000, unset, ""},
	} {
		got := ownerHint("/b/x.tar.gz", c.owner, c.loginUID)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("owner %d, login %q: got %q, want %q", c.owner, c.loginUID, got, c.want)
		}
	}
}

// inChild returns true in a child process that runs only the calling test. The
// first call starts that child, reports its result and returns false.
func inChild(t *testing.T) bool {
	t.Helper()
	const env = "WLC_TEST_CHILD"
	if os.Getenv(env) != "" {
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), env+"=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
	return false
}

// limitFileSize lets every write past n bytes of a file fail until the
// returned function is called, like a full disk. xz inherits the limit. Only
// for a test in a child process: the limit also applies to the files of go test.
func limitFileSize(t *testing.T, n uint64) (restore func()) {
	t.Helper()
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	signal.Ignore(syscall.SIGXFSZ)
	limit := old
	limit.Cur = n
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
			t.Fatal(err)
		}
	}
}

// A write error in any mode is returned, the run does not report success, and
// what was written stays.
func TestCutBundleIsReported(t *testing.T) {
	if !inChild(t) {
		return
	}
	formats := []string{"gzip"}
	xz, xzErr := exec.LookPath("xz")
	bin := stubPath(t, map[string]string{"kubectl": "[ \"$1\" = version ] && echo v1 && exit 0\nexit 1\n"})
	if xzErr == nil {
		formats = append(formats, "xz")
		if err := os.Symlink(xz, filepath.Join(bin, "xz")); err != nil {
			t.Fatal(err)
		}
	}
	from := time.Now().Add(-time.Minute)
	for _, format := range formats {
		for mode, run := range map[string]func(string) error{
			"local": func(out string) error {
				return writeArchive(out, false, ProfileDefault, from, time.Now(), 5*time.Second, 5*time.Second, true, true, nil, nil, nil, format)
			},
			"cluster": func(out string) error {
				_, err := writeMergedArchive(out, false, nil, ProfileDefault, from, time.Now(), 5*time.Second, 5*time.Second, true, time.Now(), nil, format)
				return err
			},
			"k8s": func(out string) error {
				if code := runK8sMode([]string{"--upload", "--output", out, "--cmd-timeout", "5s", "--compression", format}); code != 0 {
					return syscall.EFBIG
				}
				return nil
			},
		} {
			out := filepath.Join(t.TempDir(), "bundle")
			var err error
			console, _ := captureOutput(t, func() {
				defer limitFileSize(t, 100)()
				err = run(out)
			})
			if err == nil || !strings.Contains(err.Error(), "ile too large") {
				t.Errorf("%s %s: got error %v", format, mode, err)
			}
			if !strings.Contains(console, "Bundle INCOMPLETE: ") || !strings.Contains(console, "ile too large") || strings.Contains(console, "ollection complete") || strings.Contains(console, "Uploading to") {
				t.Errorf("%s %s: wrong final message:\n%s", format, mode, console)
			}
			if fi, err := os.Stat(out); err != nil || fi.Size() == 0 {
				t.Errorf("%s %s: the cut bundle is gone or empty: %v", format, mode, err)
			}
		}
	}

	// A cut anonymization mapping is removed.
	key := filepath.Join(t.TempDir(), "key")
	unlimit := limitFileSize(t, 10)
	err := newAnonymizer(true).writeKey(key)
	unlimit()
	if err == nil || exists(key)() {
		t.Errorf("cut mapping: error %v, still there: %v", err, exists(key)())
	}
}

// An xz that dies, or that stops reading, ends the write, and its own message
// is in the error.
func TestXzFailureDoesNotBlock(t *testing.T) {
	defer func(d time.Duration) { xzStallLimit = d }(xzStallLimit)
	for _, c := range []struct {
		script string
		limit  time.Duration
		want   string
	}{
		{"echo 'xz: (stdout): Write error' >&2; exit 1", time.Hour, "exit status 1: xz: (stdout): Write error"},
		{"exec /bin/sleep 300", 200 * time.Millisecond, "xz made no progress for 200ms"},
	} {
		xzStallLimit = c.limit
		stubPath(t, map[string]string{"xz": c.script + "\n"})
		done := make(chan error, 1)
		go func() {
			cw, finalize, _ := newCompressedWriter(io.Discard, "xz")
			tw := tar.NewWriter(cw)
			_ = addBytesToArchive(tw, "a", bytes.Repeat([]byte("line\n"), 1<<20))
			done <- finishBundle(tw, finalize, nil)
		}()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v, want %q", err, c.want)
			}
		case <-time.After(time.Minute):
			t.Fatalf("still waiting for xz (%s)", c.script)
		}
	}
}

// tempHostArchives writes a host archive with n bytes that cannot be
// compressed for each host, as collectFromHost leaves it.
func tempHostArchives(t *testing.T, n int, hosts ...string) (results []HostResult, content map[string][]byte) {
	t.Helper()
	content = map[string][]byte{}
	for i, host := range hosts {
		data := make([]byte, n)
		rand.New(rand.NewSource(int64(i))).Read(data)
		content[host] = data
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gw)
		_ = tw.WriteHeader(&tar.Header{Name: "old/hosts/" + host + "/traces/t.tar.gz", Mode: 0644, Size: int64(n)})
		_, _ = tw.Write(data)
		mj, _ := json.Marshal(HostManifest{Hostname: host})
		_ = tw.WriteHeader(&tar.Header{Name: "old/collection_manifest.json", Mode: 0644, Size: int64(len(mj))})
		_, _ = tw.Write(mj)
		tw.Close()
		gw.Close()
		path := filepath.Join(t.TempDir(), "wlc-host-"+host+".tar.gz")
		if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		results = append(results, HostResult{Host: host, TempFile: path})
	}
	return results, content
}

// mergeHosts runs writeMergedArchive without cluster-wide commands.
func mergeHosts(out string, results []HostResult, format string) (int, error) {
	now := time.Now()
	return writeMergedArchive(out, false, results, ProfileDefault, now.Add(-time.Minute), now, 5*time.Second, 5*time.Second, true, now, nil, format)
}

// bundleEntries reads the entries of a gzip bundle, without the root folder,
// up to its end or the place where it is cut off.
func bundleEntries(t *testing.T, path string) (entries map[string]string, readErr error) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	entries = map[string]string{}
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return entries, nil
		}
		if err != nil {
			return entries, err
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return entries, err
		}
		_, name, _ := strings.Cut(hdr.Name, "/")
		entries[name] = string(data)
	}
}

// checkKept compares the host archives that are still there with want, and
// checks that the run printed the path of each of them and of no other.
func checkKept(t *testing.T, results []HostResult, console string, want ...string) {
	t.Helper()
	_, list, _ := strings.Cut(console, "stay on this host")
	for _, r := range results {
		keep := false
		for _, h := range want {
			keep = keep || h == r.Host
		}
		if _, err := os.Stat(r.TempFile); (err == nil) != keep {
			t.Errorf("host archive of %s: want kept=%v, got %v", r.Host, keep, err)
		}
		if strings.Contains(list, r.TempFile) != keep {
			t.Errorf("host archive of %s: want printed=%v:\n%s", r.Host, keep, console)
		}
	}
}

// When the disk gets full during the merge, a host archive is deleted only if
// all of it is in the bundle.
func TestMergeOnFullDiskKeepsHostArchives(t *testing.T) {
	if !inChild(t) {
		return
	}
	xz, xzErr := exec.LookPath("xz")
	bin := stubPath(t, nil)
	formats := []string{"gzip"}
	if xzErr == nil {
		formats = append(formats, "xz")
		if err := os.Symlink(xz, filepath.Join(bin, "xz")); err != nil {
			t.Fatal(err)
		}
	}
	const size = 400 << 10
	for _, format := range formats {
		out := filepath.Join(t.TempDir(), "bundle")
		results, content := tempHostArchives(t, size, "node-a", "node-b", "node-c")
		var err error
		console, _ := captureOutput(t, func() {
			defer limitFileSize(t, size*3/2)()
			_, err = mergeHosts(out, results, format)
		})
		if err == nil || !strings.Contains(console, "Bundle INCOMPLETE") {
			t.Errorf("%s: error %v, output:\n%s", format, err, console)
		}
		if format == "xz" { // cannot say how much of the data is written
			checkKept(t, results, console, "node-a", "node-b", "node-c")
		} else {
			checkKept(t, results, console, "node-b", "node-c")
			entries, _ := bundleEntries(t, out)
			if entries["hosts/node-a/traces/t.tar.gz"] != string(content["node-a"]) {
				t.Error("the archive of node-a was deleted, but its data is not in the bundle")
			}
		}

		// With enough space all of them are merged and deleted.
		results, _ = tempHostArchives(t, size, "node-a", "node-b")
		var n int
		console, _ = captureOutput(t, func() { n, err = mergeHosts(out, results, format) })
		if n != 2 || err != nil {
			t.Errorf("%s: merged %d hosts, %v", format, n, err)
		}
		checkKept(t, results, console)
	}
}

// A host archive that does not fit on the disk is left out, and the bundle
// stays readable.
func TestMergeChecksSpaceBefore(t *testing.T) {
	stubPath(t, nil)
	out := filepath.Join(t.TempDir(), "bundle")
	results, _ := tempHostArchives(t, 1000, "node-a", "node-b", "node-c")
	di, err := checkDiskSpace(results[1].TempFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(results[1].TempFile, int64(di.AvailMB+1024)<<20); err != nil {
		t.Skip("no sparse files here:", err)
	}
	var n int
	console, _ := captureOutput(t, func() { n, err = mergeHosts(out, results, "gzip") })
	if n != 2 || err == nil {
		t.Errorf("merged %d hosts, error %v", n, err)
	}
	checkKept(t, results, console, "node-b")
	entries, readErr := bundleEntries(t, out)
	if readErr != nil {
		t.Error(readErr)
	}
	if !strings.Contains(entries["cluster_summary.json"], "MB free on") {
		t.Errorf("reason not in the summary: %s", entries["cluster_summary.json"])
	}
	for _, name := range []string{"hosts/node-a/traces/t.tar.gz", "hosts/node-c/traces/t.tar.gz"} {
		if len(entries[name]) != 1000 {
			t.Errorf("%s: %d bytes", name, len(entries[name]))
		}
	}
}

// A host archive that is cut off counts as failed; what it holds and all other
// hosts are in the bundle.
func TestMergeCutHostArchive(t *testing.T) {
	saved := globalAnonymizer
	defer func() { globalAnonymizer = saved }()
	stubPath(t, nil)
	const size = 200000
	for _, anonymize := range []bool{false, true} {
		globalAnonymizer = newAnonymizer(anonymize)
		globalAnonymizer.finalize()
		out := filepath.Join(t.TempDir(), "bundle")
		results, content := tempHostArchives(t, size, "node-a", "node-b", "node-c")
		if err := os.Truncate(results[1].TempFile, size/2); err != nil {
			t.Fatal(err)
		}
		var n int
		var err error
		console, _ := captureOutput(t, func() { n, err = mergeHosts(out, results, "gzip") })
		if n != 2 || err == nil {
			t.Errorf("merged %d hosts, error %v", n, err)
		}
		checkKept(t, results, console, "node-b")
		entries, readErr := bundleEntries(t, out)
		if readErr != nil {
			t.Error(readErr)
		}
		for _, h := range []string{"node-a", "node-c"} {
			if got := entries["hosts/"+h+"/traces/t.tar.gz"]; got != string(content[h]) {
				t.Errorf("%s: %d bytes, not the original data", h, len(got))
			}
		}
		if got := entries["hosts/node-b/traces/t.tar.gz"]; len(got) < size/3 || got[:size/3] != string(content["node-b"][:size/3]) {
			t.Errorf("node-b: the readable part is not in the bundle (%d bytes)", len(got))
		}
		if note := entries["hosts/node-b/COLLECTION_FAILED.txt"]; !strings.Contains(note, "cut off") || !strings.Contains(note, "t.tar.gz") {
			t.Errorf("no note about the cut archive: %q", note)
		}
		if !strings.Contains(entries["cluster_summary.json"], `"failed": 1`) {
			t.Errorf("summary: %s", entries["cluster_summary.json"])
		}
	}
}

// The tar of a host archive can be read to its end although data is damaged.
// Only the checksum tells, so that is no merged host either.
func TestMergeDamagedHostArchive(t *testing.T) {
	stubPath(t, nil)
	out := filepath.Join(t.TempDir(), "bundle")
	results, _ := tempHostArchives(t, 200000, "node-a", "node-b")
	data, _ := os.ReadFile(results[1].TempFile)
	data[len(data)/2] ^= 1 // random data is stored as it is
	_ = os.WriteFile(results[1].TempFile, data, 0600)
	// Text after the archive, for example from the remote shell, is no damage.
	data, _ = os.ReadFile(results[0].TempFile)
	_ = os.WriteFile(results[0].TempFile, append(data, "logout\n"...), 0600)
	var n int
	var err error
	console, _ := captureOutput(t, func() { n, err = mergeHosts(out, results, "gzip") })
	if n != 1 || err == nil {
		t.Errorf("merged %d hosts, error %v", n, err)
	}
	checkKept(t, results, console, "node-b")
	entries, readErr := bundleEntries(t, out)
	if note := entries["hosts/node-b/COLLECTION_FAILED.txt"]; readErr != nil || !strings.Contains(note, "damaged") {
		t.Errorf("%v, note: %q", readErr, note)
	}
}

// xz needs room for all host archives at once. If that is missing, gzip is
// used, which needs it for one host at a time.
func TestMergeXzWithoutSpace(t *testing.T) {
	stubPath(t, map[string]string{"xz": "exit 1\n"})
	out := filepath.Join(t.TempDir(), "bundle")
	results, _ := tempHostArchives(t, 1000, "node-a", "node-b")
	di, err := checkDiskSpace(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(results[1].TempFile, int64(di.AvailMB+1024)<<20); err != nil {
		t.Skip("no sparse files here:", err)
	}
	var n int
	console, _ := captureOutput(t, func() { n, _ = mergeHosts(out, results, "xz") })
	if n != 1 || !strings.Contains(console, "Using gzip") {
		t.Errorf("merged %d hosts:\n%s", n, console)
	}
	checkKept(t, results, console, "node-b")
	if _, err := bundleEntries(t, out); err != nil {
		t.Error(err)
	}
}

// Too little space for temporary files is named as the reason: before the
// traces are collected, and when a host could not be collected.
func TestLowTempSpaceIsNamed(t *testing.T) {
	defer func(n uint64) { minFreeSpaceMB = n }(minFreeSpaceMB)
	defer func(p string) { resolvedTraceExtractorPath = p }(resolvedTraceExtractorPath)
	const want = "MB free in the temporary directory "
	bin := stubPath(t, map[string]string{
		"ssh":       "echo part of an archive\nexit 141\n",
		"extractor": ": > \"$0.ran\"\nexit 1\n",
	})
	resolvedTraceExtractorPath = filepath.Join(bin, "extractor")
	for _, low := range []bool{true, false} {
		minFreeSpaceMB = 0
		if low {
			minFreeSpaceMB = 1 << 50
		}
		var traces *TraceResult
		var host HostResult
		captureOutput(t, func() {
			traces = runTraceExtractor(tar.NewWriter(io.Discard), "root", "node-a", time.Now().Add(-time.Minute), time.Now())
			host = collectFromHost("192.0.2.1", "", "", ProfileDefault, time.Time{}, time.Time{}, time.Minute, nil)
		})
		if traces.Status != "failed" || strings.Contains(traces.Reason, want) != low {
			t.Errorf("low=%v: traces %+v", low, traces)
		}
		if _, err := os.Stat(resolvedTraceExtractorPath + ".ran"); (err == nil) == low {
			t.Errorf("low=%v: extractor: %v", low, err)
		}
		if host.Err == nil || strings.Contains(host.Err.Error(), want) != low {
			t.Errorf("low=%v: host error %v", low, host.Err)
		}
	}
}

// ── stopping a run ───────────────────────────────────────────────────────────

// TestMain turns the test binary into the program itself for the tests that
// need a whole run (see startRun). WLC_TEST_MAIN is a folder for that run, which
// must not touch the lock and the files of a real one.
func TestMain(m *testing.M) {
	if dir := os.Getenv("WLC_TEST_MAIN"); dir != "" {
		wlcRunLock, wlcBaseDir = filepath.Join(dir, "lock"), filepath.Join(dir, "base")
		wlcBundlesDir, wlcLogsDir = filepath.Join(wlcBaseDir, "bundles"), filepath.Join(wlcBaseDir, "logs")
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// startRun starts the program with args. Its output is in out after Wait.
func startRun(t *testing.T, args ...string) (cmd *exec.Cmd, out *bytes.Buffer) {
	t.Helper()
	cmd, out = exec.Command(os.Args[0], args...), &bytes.Buffer{}
	cmd.Env = append(os.Environ(), "WLC_TEST_MAIN="+t.TempDir())
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	return cmd, out
}

// waitFor polls until cond is true.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(time.Minute); !cond(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("still waiting for %s", what)
		}
	}
}

// sleeper is a shell command that notes its PID in file and then hangs.
func sleeper(file string) string {
	return "sh -c 'echo $$ >> " + file + "; exec /bin/sleep 300'"
}

// runningPIDs returns the PIDs noted in file whose process is still there. A
// process that was just killed gets a moment to disappear; the rest is killed.
func runningPIDs(t *testing.T, file string) (running []int) {
	t.Helper()
	alive := func(pid int) bool {
		// In a container without an init nobody removes the zombies.
		stat, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		return syscall.Kill(pid, 0) == nil && !bytes.Contains(stat, []byte(") Z "))
	}
	b, _ := os.ReadFile(file)
	end := time.Now().Add(5 * time.Second)
	for _, f := range strings.Fields(string(b)) {
		pid, err := strconv.Atoi(f)
		if err != nil {
			t.Fatal(err)
		}
		for alive(pid) && time.Now().Before(end) {
			time.Sleep(20 * time.Millisecond)
		}
		if alive(pid) {
			running = append(running, pid)
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	return running
}

// The time limit stops the whole pipeline, and the error says so.
func TestCommandTimeLimit(t *testing.T) {
	pids := filepath.Join(t.TempDir(), "pids")
	done := make(chan CommandResult, 1)
	go func() {
		res, _ := runCommand(CommandSpec{Name: "x", Cmd: sleeper(pids) + " | cat"}, time.Second)
		done <- res
	}()
	select {
	case res := <-done:
		if !strings.HasPrefix(res.Error, "timed out after 1s") { // the shell may add "Killed"
			t.Errorf("got error %q", res.Error)
		}
	case <-time.After(30 * time.Second):
		t.Error("runCommand still waits for the pipeline")
	}
	if left := runningPIDs(t, pids); len(left) > 0 {
		t.Errorf("still running: %v", left)
	}
}

// A command that has ended well counts as such, also if something it has
// started in the background still holds its output.
func TestCommandLeavesChild(t *testing.T) {
	const script = "echo out; /bin/sleep 20 &"
	t.Run("command", func(t *testing.T) {
		t.Parallel()
		if res, out := runCommand(CommandSpec{Name: "x", Cmd: script}, time.Minute); res.Error != "" || string(out) != "out\n" {
			t.Errorf("error %q, output %q", res.Error, out)
		}
	})
	t.Run("ssh", func(t *testing.T) {
		t.Parallel()
		if out, err := sshOutput("sh", "-c", script); err != nil || string(out) != "out\n" {
			t.Errorf("error %v, output %q", err, out)
		}
	})
}

// No command survives the end of the run, also none that starts at that
// moment.
func TestExitStopsStartingCommands(t *testing.T) {
	if pids := os.Getenv("WLC_TEST_PIDS"); pids != "" {
		for i := 0; i < 8; i++ {
			go func() {
				for {
					runCommand(CommandSpec{Cmd: "true"}, time.Minute)
					go runCommand(CommandSpec{Cmd: sleeper(pids)}, time.Minute)
				}
			}()
		}
		time.Sleep(200 * time.Millisecond)
		exitProcess(1)
	}
	pids := filepath.Join(t.TempDir(), "pids")
	cmd := exec.Command(os.Args[0], "-test.run=^TestExitStopsStartingCommands$")
	cmd.Env = append(os.Environ(), "WLC_TEST_PIDS="+pids)
	if out, _ := cmd.CombinedOutput(); cmd.ProcessState.ExitCode() != 1 || bytes.Contains(out, []byte("DATA RACE")) {
		t.Errorf("want exit 1 and no data race, got %v\n%s", cmd.ProcessState, out)
	}
	if left := runningPIDs(t, pids); len(left) > 0 {
		t.Errorf("still running: %v", left)
	}
}

// Whoever ends the run first does the cleanup to its end and sets the exit code.
func TestExitProcessWaitsForCleanup(t *testing.T) {
	if path := os.Getenv("WLC_TEST_EXIT_TWICE"); path != "" {
		var began atomic.Bool
		addExitCleanup(func() {
			if began.CompareAndSwap(false, true) {
				go exitProcess(0)
				time.Sleep(300 * time.Millisecond)
				os.Remove(path)
			}
		})
		exitProcess(1)
	}
	path := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(path, nil, 0600)
	cmd := exec.Command(os.Args[0], "-test.run=^TestExitProcessWaitsForCleanup$")
	cmd.Env = append(os.Environ(), "WLC_TEST_EXIT_TWICE="+path)
	if out, err := cmd.CombinedOutput(); cmd.ProcessState.ExitCode() != 1 {
		t.Errorf("want exit 1, got %v\n%s", err, out)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the cleanup was cut short: %v", err)
	}
}

// A run that is interrupted while a command hangs stops the command, removes
// its bundle and does not go on.
func TestInterruptedRun(t *testing.T) {
	dir := t.TempDir()
	pids, out := filepath.Join(dir, "pids"), filepath.Join(dir, "b.tar.gz")
	bin := stubPath(t, map[string]string{"weka": "[ \"$1\" = status ] && exit 0\nexec " + sleeper(pids) + "\n"})
	cmd, console := startRun(t, "--local", "--node-only", "--output", out)
	waitFor(t, "the first weka command in "+bin, func() bool { _, err := os.Stat(pids); return err == nil })
	_ = cmd.Process.Signal(os.Interrupt)
	if err := cmd.Wait(); cmd.ProcessState.ExitCode() != 1 {
		t.Errorf("want exit 1, got %v", err)
	}
	if left := runningPIDs(t, pids); len(left) > 0 {
		t.Errorf("still running: %v", left)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("bundle not removed: %v", err)
	}
	_, after, _ := strings.Cut(console.String(), "Stopping the run: interrupt\n")
	if after != "" || !strings.Contains(console.String(), "Stopping the run") {
		t.Errorf("the run went on:\n%s", console.String())
	}
}

// A run stops although nobody takes its output from the pipe, which is full.
func TestInterruptedRunWithBlockedOutput(t *testing.T) {
	dir := t.TempDir()
	pids, bundle := filepath.Join(dir, "pids"), filepath.Join(dir, "b.tar.gz")
	stubPath(t, map[string]string{"weka": hangingWeka(pids)})
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	cmd := exec.Command(os.Args[0], "--local", "--node-only", "--output", bundle)
	cmd.Env = append(os.Environ(), "WLC_TEST_MAIN="+dir)
	cmd.Stderr = w
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the first weka command", exists(pids))
	fd := int(w.Fd())
	_ = syscall.SetNonblock(fd, true)
	for _, n := range []int{4096, 1} {
		for err = nil; err == nil; {
			_, err = syscall.Write(fd, make([]byte, n))
		}
	}
	_ = syscall.SetNonblock(fd, false)
	_ = cmd.Process.Signal(syscall.SIGPIPE) // as if xz had died too
	time.Sleep(100 * time.Millisecond)
	_ = cmd.Process.Signal(os.Interrupt)
	defer time.AfterFunc(time.Minute, func() { _ = cmd.Process.Kill() }).Stop()
	checkStopped(t, cmd, &bytes.Buffer{}, pids, bundle, filepath.Join(dir, "lock"))
}

// Ctrl-C while the bundles are listed stops the weka command.
func TestInterruptedListBundles(t *testing.T) {
	pids := filepath.Join(t.TempDir(), "pids")
	stubPath(t, map[string]string{"weka": hangingWeka(pids)})
	cmd, out := startRun(t, "--list-bundles")
	waitFor(t, "the weka command", exists(pids))
	_ = cmd.Process.Signal(os.Interrupt)
	checkStopped(t, cmd, out, pids)
}

// "--list-bundles | head" ends without a message.
func TestListBundlesPipeClosed(t *testing.T) {
	stubPath(t, nil)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	defer w.Close()
	var out bytes.Buffer
	cmd := exec.Command(os.Args[0], "--list-bundles")
	cmd.Env = append(os.Environ(), "WLC_TEST_MAIN="+t.TempDir())
	cmd.Stdout, cmd.Stderr = w, &out
	if err := cmd.Run(); err == nil || out.Len() > 0 {
		t.Errorf("error %v, output %q", err, out.String())
	}
}

// A run that ends because of a wrong argument releases its lock.
func TestWrongArgumentReleasesLock(t *testing.T) {
	dir := t.TempDir()
	stubPath(t, nil)
	cmd := exec.Command(os.Args[0], "--local", "--profile", "bogus")
	cmd.Env = append(os.Environ(), "WLC_TEST_MAIN="+dir)
	out, _ := cmd.CombinedOutput()
	if cmd.ProcessState.ExitCode() != 1 || !strings.Contains(string(out), "unknown profile") {
		t.Errorf("%v: %s", cmd.ProcessState, out)
	}
	if exists(filepath.Join(dir, "lock"))() {
		t.Error("the lock is still there")
	}
}

// hangingWeka is a weka that notes its PID and hangs, except for "status".
func hangingWeka(pids string) string {
	return "[ \"$*\" = status ] && exit 0\nexec " + sleeper(pids) + "\n"
}

// checkStopped waits for a stopped run and checks its exit code and that no
// process noted in pids and no file matching left is still there.
func checkStopped(t *testing.T, cmd *exec.Cmd, out *bytes.Buffer, pids string, left ...string) {
	t.Helper()
	if err := cmd.Wait(); cmd.ProcessState.ExitCode() != 1 {
		t.Errorf("want exit 1, got %v\n%s", err, out)
	}
	if running := runningPIDs(t, pids); len(running) > 0 {
		t.Errorf("still running: %v", running)
	}
	for _, pattern := range left {
		if files, _ := filepath.Glob(pattern); len(files) > 0 {
			t.Errorf("left behind: %v", files)
		}
	}
}

func exists(path string) func() bool {
	return func() bool { _, err := os.Stat(path); return err == nil }
}

// A run whose output nobody reads any more stops and cleans up.
func TestOutputPipeClosed(t *testing.T) {
	for _, stream := range []string{"stdout", "stderr"} {
		dir := t.TempDir()
		pids, bundle := filepath.Join(dir, "pids"), filepath.Join(dir, "b.tar.gz")
		stubPath(t, map[string]string{"weka": hangingWeka(pids)})
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "--local", "--node-only", "--cmd-timeout", "2s", "--output")
		cmd.Env = append(os.Environ(), "WLC_TEST_MAIN="+t.TempDir())
		var out bytes.Buffer
		if stream == "stdout" {
			cmd.Args = append(cmd.Args, "-")
			cmd.Stdout, cmd.Stderr = w, &out
		} else {
			cmd.Args = append(cmd.Args, bundle)
			cmd.Stderr = w
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		w.Close()
		r.Close()
		checkStopped(t, cmd, &out, pids, bundle)
		if stream == "stdout" && !strings.Contains(out.String(), "Stopping the run: nobody reads its output any more\n") {
			t.Errorf("no reason given:\n%s", out.String())
		}
	}
}

// An xz that dies is not a stop of the run: its own error is reported.
func TestXzDiesDuringRun(t *testing.T) {
	stubPath(t, map[string]string{"xz": "echo 'xz: cannot go on' >&2; exit 1\n"})
	cmd, out := startRun(t, "--local", "--node-only", "--compression", "xz", "--output", filepath.Join(t.TempDir(), "b.tar.xz"))
	if err := cmd.Wait(); cmd.ProcessState.ExitCode() != 1 {
		t.Errorf("want exit 1, got %v", err)
	}
	if s := out.String(); !strings.Contains(s, "Bundle INCOMPLETE: xz: exit status 1: xz: cannot go on") || strings.Contains(s, "Stopping the run") {
		t.Errorf("wrong output:\n%s", s)
	}
}

// A node run ends with its extractor and temp dir when the collecting host
// closes its stdin.
func TestStopOnStdinEOF(t *testing.T) {
	dir := t.TempDir()
	pids, extractor := filepath.Join(dir, "pids"), filepath.Join(dir, "extractor")
	_ = os.WriteFile(extractor, []byte("#!/bin/sh\necho x > part.tar.gz\n"+sleeper(pids)+"\n"), 0755)
	stubPath(t, nil)
	t.Setenv("TMPDIR", dir)
	_, remote := collectRemoteCommand("h", "wlc", ProfileDefault, time.Time{}, time.Time{}, nil, time.Minute)
	if !strings.Contains(remote, "'--stop-on-stdin-eof'") {
		t.Errorf("flag missing in %q", remote)
	}
	_, remote = uploadRemoteCommand("h", "wlc", ProfileDefault, time.Time{}, time.Time{}, nil, 7, "gzip", time.Minute)
	if strings.Contains(remote, "stdin") {
		t.Errorf("an upload run goes on without the collecting host: %q", remote)
	}

	cmd := exec.Command(os.Args[0], "--local", "--node-only", "--output", "-", "--stop-on-stdin-eof",
		"--start-time", "-5m", "--collect-traces", "--trace-extractor-path", extractor)
	cmd.Env = append(os.Environ(), "WLC_TEST_MAIN="+t.TempDir())
	var out bytes.Buffer
	cmd.Stderr = &out
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the extractor", exists(pids))
	stdin.Close()
	checkStopped(t, cmd, &out, pids, filepath.Join(dir, "wlc-*"))
	if !strings.Contains(out.String(), "the host that collects from this node is gone") {
		t.Errorf("no reason given:\n%s", out.String())
	}
}

// fakeSSH returns stubs for ssh and scp. The collector on a host hangs, and
// so does scp to the host named in slow. A cleanup takes a moment; it is noted
// in log, and fails on host h3.
func fakeSSH(pids, log, slow string) map[string]string {
	return map[string]string{
		"ssh": `case "$*" in
*pkill*) /bin/sleep 0.5; for h in h1 h2 h3; do case "$*" in *" $h "*) echo "clean $h" >> ` + log + `; [ $h = h3 ] && echo busy && exit 1; esac; done; exit 0;;
*--local*) echo "run $*" >> ` + log + `; exec ` + sleeper(pids) + `;;
*df*) echo "9999 /opt";;
esac
`,
		"scp": `echo "scp $*" >> ` + log + `
case "$*" in *"` + slow + `:"*) exec ` + sleeper(pids) + `;; esac
`}
}

// An interrupted cluster run cleans every host it has copied something to,
// also when the terminal sends a second Ctrl-C, and names those it could not
// clean.
func TestInterruptedClusterRun(t *testing.T) {
	for _, slow := range []string{"none", "h2"} {
		dir := t.TempDir()
		pids, log := filepath.Join(dir, "pids"), filepath.Join(dir, "log")
		stubs := fakeSSH(pids, log, slow)
		stubs["weka"] = "exit 1\n"
		stubPath(t, stubs)
		t.Setenv("TMPDIR", dir)
		cmd := exec.Command(os.Args[0], "--force", "--host", "h1", "--host", "h2", "--host", "h3", "--output", filepath.Join(dir, "b.tar.gz"))
		cmd.Env = append(os.Environ(), "WLC_TEST_MAIN="+t.TempDir())
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		var out bytes.Buffer
		cmd.Stderr = &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		want := 3
		if slow == "h2" {
			want = 1
		}
		waitFor(t, "the hosts", func() bool {
			b, _ := os.ReadFile(pids)
			l, _ := os.ReadFile(log)
			return strings.Count(string(b), "\n") == want && strings.Count(string(l), "scp ") == 3
		})
		for i := 0; i < 2; i++ { // as the terminal does: to the whole group
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGINT)
			time.Sleep(100 * time.Millisecond)
		}
		checkStopped(t, cmd, &out, pids, filepath.Join(dir, "wlc-*"), filepath.Join(dir, "b.tar.gz"))
		b, _ := os.ReadFile(log)
		for _, h := range []string{"h1", "h2", "h3"} {
			if !strings.Contains(string(b), "clean "+h) {
				t.Errorf("slow=%s: %s not cleaned:\n%s", slow, h, b)
			}
			if failed := strings.Contains(out.String(), "["+h+"] could not be cleaned up"); failed != (h == "h3") {
				t.Errorf("slow=%s: cleanup failure of %s printed=%v:\n%s", slow, h, failed, out.String())
			}
		}
		if !strings.Contains(out.String(), "Cleaning up 3 host(s)") {
			t.Errorf("slow=%s: no word about the cleanup:\n%s", slow, out.String())
		}
		if s := out.String(); strings.Contains(s, "failed [") || strings.Contains(s, "collected") || strings.Contains(s, "Writing archive") {
			t.Errorf("slow=%s: the run went on:\n%s", slow, s)
		}
	}
}

// A collector that was killed on its host leaves the extractor behind, so the
// host is cleaned at once. A cleanup whose ssh is killed is tried again.
func TestKilledCollectorIsCleanedUp(t *testing.T) {
	defer func(v bool) { collectTraces = v }(collectTraces)
	collectTraces = true
	log := filepath.Join(t.TempDir(), "log")
	stubPath(t, map[string]string{"ssh": `case "$*" in *pkill*) ;; *) exit 137;; esac
[ -e ` + log + ` ] && echo again >> ` + log + ` && exit 0
echo first > ` + log + `; kill -KILL $$
`})
	activeRemoteHosts.Store("192.0.2.1", "wlc")
	defer activeRemoteHosts.Delete("192.0.2.1")
	var err error
	console, _ := captureOutput(t, func() { _, err = runOnNode("192.0.2.1", "wlc --local", time.Hour, nil) })
	if err == nil || !strings.Contains(err.Error(), "killed on the remote host") || !strings.Contains(err.Error(), "/tmp/wlc-traces-*") {
		t.Errorf("got %v", err)
	}
	if b, _ := os.ReadFile(log); string(b) != "first\nagain\n" || console != "" {
		t.Errorf("cleanup: %q, output %q", b, console)
	}
	if _, active := activeRemoteHosts.Load("192.0.2.1"); active {
		t.Error("the host still counts as active")
	}
}

// The cleanup command stops the deployed collector, removes the copies and
// says so if it could not stop it.
func TestRemoteKillCommandRuns(t *testing.T) {
	if _, err := exec.LookPath("pkill"); err != nil {
		t.Skip("no pkill here")
	}
	saved := sshUserOverride
	defer func() { sshUserOverride = saved }()
	sshUserOverride = "root"
	pids := filepath.Join(t.TempDir(), "pids")
	bin := filepath.Join(t.TempDir(), filepath.Base(remoteBinPath()))
	staged := remoteDeployPrefix() + "-test"
	_ = os.WriteFile(bin, []byte("#!/bin/sh\necho $$ > "+pids+"\nwhile :; do /bin/sleep 0.1; done\n"), 0755)
	_ = os.WriteFile(staged, nil, 0600)
	collector := exec.Command(bin, "--local")
	if err := collector.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = collector.Wait() }()
	waitFor(t, "the collector", exists(pids))
	if out, err := exec.Command("sh", "-c", remoteKillCommand(bin)).CombinedOutput(); err != nil {
		t.Errorf("%v: %s", err, out)
	}
	if left := runningPIDs(t, pids); len(left) > 0 {
		t.Errorf("still running: %v", left)
	}
	for _, f := range []string{bin, staged} {
		if exists(f)() {
			t.Errorf("%s not removed", f)
		}
	}
	stubPath(t, map[string]string{"pkill": "", "pgrep": "", "sleep": "", "rm": ""})
	out, err := exec.Command("sh", "-c", remoteKillCommand(bin)).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "still running") {
		t.Errorf("a collector that does not stop is not reported: %v %q", err, out)
	}
	_ = os.WriteFile(staged, nil, 0600)
	stubPath(t, map[string]string{"rm": "exec /bin/rm \"$@\"\n"})
	out, err = exec.Command("sh", "-c", remoteKillCommand(bin)).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "no pkill") || exists(staged)() {
		t.Errorf("a host without pkill: %v %q, file left: %v", err, out, exists(staged)())
	}
}

// A node that is interrupted during its upload removes the bundle, a finished
// local run keeps it.
func TestInterruptedUpload(t *testing.T) {
	for _, node := range []bool{true, false} {
		dir := t.TempDir()
		pids, bundle := filepath.Join(dir, "pids"), filepath.Join(dir, "b.tar.gz")
		// The upload asks for the cloud status. A local run also collects it.
		collected := filepath.Join(dir, "collected")
		if node {
			_ = os.WriteFile(collected, nil, 0600)
		}
		stubPath(t, map[string]string{"weka": "[ \"$1\" = cloud ] || exit 0\n[ -e " + collected + " ] && exec " + sleeper(pids) + "\necho > " + collected + "\n"})
		args := []string{"--local", "--upload", "--force", "--output", bundle}
		if node {
			args = append(args, "--node-only")
		}
		cmd, out := startRun(t, args...)
		waitFor(t, "the upload", exists(pids))
		_ = cmd.Process.Signal(syscall.SIGTERM)
		checkStopped(t, cmd, out, pids)
		if kept := exists(bundle)(); kept == node {
			t.Errorf("node=%v: bundle kept=%v", node, kept)
		}
	}
}

// A host archive whose path was printed stays, the others go with the run.
func TestKeptHostArchiveSurvivesExit(t *testing.T) {
	dir := t.TempDir()
	var results []HostResult
	for _, h := range []string{"h1", "h2"} {
		p := filepath.Join(dir, h)
		_ = os.WriteFile(p, []byte("x"), 0600)
		results = append(results, HostResult{Host: h, TempFile: p, keep: removeOnInterrupt(p)})
	}
	captureOutput(t, func() { reportKeptArchives(results[1:]) })
	runExitCleanups()
	if exists(results[0].TempFile)() || !exists(results[1].TempFile)() {
		t.Error("want only the archive of h2 kept")
	}
}

// As root under sudo the kept archives belong to the user who ran sudo.
func TestKeptHostArchive_SudoUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	t.Setenv("SUDO_UID", "1234")
	t.Setenv("SUDO_GID", "1235")
	p := filepath.Join(t.TempDir(), "a")
	_ = os.WriteFile(p, nil, 0600)
	captureOutput(t, func() { reportKeptArchives([]HostResult{{Host: "h1", TempFile: p}}) })
	fi, _ := os.Stat(p)
	if st := fi.Sys().(*syscall.Stat_t); st.Uid != 1234 || st.Gid != 1235 {
		t.Errorf("owner %d:%d", st.Uid, st.Gid)
	}
}

// Exit 137 is the time limit or a lack of memory, depending on the time.
func TestRemoteRunError(t *testing.T) {
	for _, c := range []struct {
		script string
		took   time.Duration
		want   string
	}{
		{"exit 124", 10 * time.Minute, "timed out after 10m0s"},
		{"exit 137", 11 * time.Minute, "timed out after 10m0s"},
		{"exit 137", 9 * time.Minute, "probably out of memory"},
		{"kill -9 $$", 13 * time.Minute, "timed out after 10m0s"},
		{"kill -9 $$", time.Minute, "SSH error: signal: killed"},
		{"exit 1", time.Minute, "remote run failed (exit 1): last line"},
	} {
		runErr := exec.Command("sh", "-c", c.script).Run()
		if err := remoteRunError(runErr, "last line", c.took, 10*time.Minute); !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s after %s: got %q, want %q", c.script, c.took, err, c.want)
		}
	}
}

// Staging an archive for the upload never harms the archive or another file,
// and leaves nothing if the copy fails.
func TestStageArchive(t *testing.T) {
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	src, dir := t.TempDir(), t.TempDir()
	archive, name := filepath.Join(src, "b.tar.gz"), "b.tar.gz"
	_ = os.WriteFile(archive, []byte("bundle"), 0600)
	staged := filepath.Join(dir, name)

	path, unstage := stageArchive(archive, dir, 7)
	if path != staged || read(path) != "bundle" {
		t.Errorf("got %s", path)
	}
	unstage()
	if exists(staged)() || read(archive) != "bundle" {
		t.Error("only the staged file must go")
	}

	_ = os.WriteFile(staged, []byte("other"), 0600)
	path, unstage = stageArchive(archive, dir, 7)
	if path == staged || read(path) != "bundle" {
		t.Errorf("got %s", path)
	}
	unstage()
	if exists(path)() || read(staged) != "other" {
		t.Error("the other file was changed or the staged one stays")
	}

	// The archive is in the staging folder itself.
	path, unstage = stageArchive(staged, dir, 7)
	unstage()
	if path != staged || read(staged) != "other" {
		t.Errorf("the archive was changed: %q", read(staged))
	}

	// A folder can neither be linked nor copied.
	captureOutput(t, func() { path, unstage = stageArchive(src, dir, 7) })
	unstage()
	if files, _ := os.ReadDir(dir); path != src || len(files) != 1 {
		t.Errorf("path %s, files %v", path, files)
	}
}

func TestInterruptedStaging(t *testing.T) {
	if dir := os.Getenv("WLC_TEST_STAGING"); dir != "" {
		startSignalHandler()
		stageArchive("/dev/zero", dir, 7) // never ends
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestInterruptedStaging$")
	cmd.Env = append(os.Environ(), "WLC_TEST_STAGING="+dir)
	var out bytes.Buffer
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the copy", exists(filepath.Join(dir, "zero")))
	_ = cmd.Process.Signal(syscall.SIGTERM)
	checkStopped(t, cmd, &out, "", filepath.Join(dir, "*"))
}

// ── honest results ───────────────────────────────────────────────────────────

// loginWeka is a weka that notes its calls in log and knows the container
// drives0. status is what it does for commands that talk to the cluster.
func loginWeka(log, status string) string {
	return `echo "$*" >> ` + log + `
case "$*" in
"local ps -v -J") echo '[{"name":"drives0"}]';;
local*|version*) echo "ok $*";;
*) ` + status + `;;
esac
`
}

const noLogin = `echo "login required" >&2; exit 41`

// clusterCalls returns the calls noted by loginWeka that talked to the cluster.
func clusterCalls(t *testing.T, log string) (calls []string) {
	t.Helper()
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if !strings.HasPrefix(l, "local") && !strings.HasPrefix(l, "version") {
			calls = append(calls, l)
		}
	}
	return calls
}

// runToEnd runs the program with args and returns its exit code and output.
func runToEnd(t *testing.T, args ...string) (code int, console string) {
	t.Helper()
	cmd, out := startRun(t, args...)
	_ = cmd.Wait()
	return cmd.ProcessState.ExitCode(), out.String()
}

// Without a login a run asks the cluster once, says so once, and still
// collects what needs no login.
func TestRunWithoutLogin(t *testing.T) {
	for name, args := range map[string][]string{
		"local":     {"--local"},
		"node":      {"--local", "--node-only"},
		"cluster":   nil,
		"host":      {"--host", "h1"},
		"ids":       {"--container-id", "1"},
		"anonymize": {"--local", "--anonymize"},
		"perf":      {"--local", "--profile", "perf"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			calls, bundle := filepath.Join(dir, "calls"), filepath.Join(dir, "b.tar.gz")
			stubPath(t, map[string]string{"weka": loginWeka(calls, noLogin), "ssh": "exit 255\n"})
			_, console := runToEnd(t, append(args, "--force", "--output", bundle)...)
			if got := clusterCalls(t, calls); len(got) != 1 {
				t.Errorf("want one call that needs a login, got %d: %q", len(got), got)
			}
			if n := strings.Count(console, "no WEKA login"); n < 1 || strings.Count(console, "'weka user login'") != 1 {
				t.Errorf("want the login named once:\n%s", console)
			}
			files, err := bundleEntries(t, bundle)
			if err != nil {
				t.Fatal(err)
			}
			for f, want := range map[string]bool{"cluster/weka/weka_version.txt": name != "node", "cluster/weka/weka_cfgdump.txt": name != "node", "cluster/weka/weka_alerts.txt": false} {
				if _, ok := files[f]; ok != want {
					t.Errorf("%s: want %v, got %v", f, want, ok)
				}
			}
			if name == "host" {
				if !strings.Contains(files["cluster_summary.json"], `"skip_reason": "no WEKA login on this host"`) {
					t.Errorf("summary: %s", files["cluster_summary.json"])
				}
				return
			}
			var m HostManifest
			if err := json.Unmarshal([]byte(files["collection_manifest.json"]), &m); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(files["collection_manifest.json"], `"weka_no_auth": true`) || m.WekaDown {
				t.Errorf("manifest: %s", files["collection_manifest.json"])
			}
		})
	}
}

// If "weka status" fails for another reason, the commands that only need the
// local agent still run, and the bundle and the end of the output say that the
// WEKA data is missing.
func TestRunWithWekaDown(t *testing.T) {
	dir := t.TempDir()
	calls, bundle := filepath.Join(dir, "calls"), filepath.Join(dir, "b.tar.gz")
	stubPath(t, map[string]string{"weka": loginWeka(calls, `echo "no answer" >&2; exit 1`)})
	code, console := runToEnd(t, "--local", "--force", "--output", bundle)
	files, _ := bundleEntries(t, bundle)
	host, _ := os.Hostname()
	for _, f := range []string{"weka_local_ps", "weka_local_status"} {
		if !strings.Contains(files["hosts/"+host+"/weka/"+f+".txt"], "ok local") {
			t.Errorf("%s missing", f)
		}
	}
	if m := files["collection_manifest.json"]; !strings.Contains(m, `"weka_down": true`) || !strings.Contains(m, `"cluster_commands"`) || strings.Contains(m, "weka_no_auth") {
		t.Errorf("manifest: %s", m)
	}
	_, end, _ := strings.Cut(console, "Collection complete")
	if code != 0 || !strings.Contains(end, "WEKA:     not available") {
		t.Errorf("exit %d, end of the output: %s", code, end)
	}
	if got := clusterCalls(t, calls); len(got) != 2 {
		t.Errorf("want two status calls, got %q", got)
	}

	// The same for the cluster-wide commands of a cluster run.
	_ = os.Remove(calls)
	stubPath(t, map[string]string{"weka": loginWeka(calls, `echo "no answer" >&2; exit 1`), "ssh": "exit 255\n"})
	_, console = runToEnd(t, "--host", "h1", "--output", bundle)
	files, _ = bundleEntries(t, bundle)
	if got := clusterCalls(t, calls); len(got) != 2 || !strings.Contains(files["cluster_summary.json"], `"skip_reason": "WEKA not available on this host"`) {
		t.Errorf("--host: calls %q, summary: %s", got, files["cluster_summary.json"])
	}
	if _, end, _ := strings.Cut(console, "Cluster collection complete"); !strings.Contains(end, "WEKA not available on this host") {
		t.Errorf("--host: end of the output: %s", end)
	}

	// If only the first answer fails, they are run.
	for _, mode := range [][]string{{"--host", "h1"}, {"--local", "--force"}} {
		failed := filepath.Join(t.TempDir(), "failed")
		stubPath(t, map[string]string{"weka": loginWeka(calls, "[ -e "+failed+" ] || { echo > "+failed+"; exit 1; }; echo ok"), "ssh": "exit 255\n"})
		_, console = runToEnd(t, append(mode, "--output", bundle)...)
		files, _ = bundleEntries(t, bundle)
		if !strings.Contains(files["cluster/weka/weka_alerts.txt"], "ok") || strings.Contains(console, "not available") {
			t.Errorf("%v: no cluster-wide data after one failed status call:\n%s", mode, console)
		}
	}
}

// A cut bundle gives exit 1 and is not uploaded. Only a node in upload mode
// removes it.
func TestCutBundleIsNotUploaded(t *testing.T) {
	results, _ := tempHostArchives(t, 10, "h1")
	stubPath(t, map[string]string{
		"weka": `[ "$1" = cloud ] && echo "url: https://home.example.com" && echo "registration: registered"; echo ok` + "\n",
		"xz":   "/bin/cat >/dev/null; exit 1\n",
		"scp":  "",
		"ssh":  `case "$*" in *pkill*) ;; *--local*) exec /bin/cat ` + results[0].TempFile + `;; *df*) echo "9999 /opt";; esac` + "\n",
	})
	for name, c := range map[string]struct {
		args []string
		kept bool
	}{
		"node upload":    {[]string{"--local", "--node-only", "--upload"}, false},
		"local upload":   {[]string{"--local", "--upload"}, true},
		"cluster":        {[]string{"--host", "h1"}, true},
		"cluster upload": {[]string{"--host", "h1", "--upload"}, true},
	} {
		bundle := filepath.Join(t.TempDir(), "b.tar.xz")
		code, console := runToEnd(t, append(c.args, "--force", "--compression", "xz", "--output", bundle)...)
		if code != 1 || !strings.Contains(console, "Bundle INCOMPLETE: ") || strings.Contains(console, "pload failed") {
			t.Errorf("%s: exit %d:\n%s", name, code, console)
		}
		if exists(bundle)() != c.kept {
			t.Errorf("%s: kept: %v", name, !c.kept)
		}
	}
}

// A host is cleaned up if its session breaks, and also if a copy to it fails.
// Until then the hub holds the stdin of the session open.
func TestBrokenSessionIsCleanedUp(t *testing.T) {
	log := filepath.Join(t.TempDir(), "log")
	stubPath(t, map[string]string{
		"weka": "exit 1\n",
		"scp":  `case "$*" in *h2:*) exit 1;; esac` + "\n",
		"ssh": `case "$*" in
*pkill*) echo clean >> ` + log + `;;
*--local*) exec 3<&0; (/bin/cat <&3; echo eof >> ` + log + `) >/dev/null 2>&1 & /bin/sleep 0.5; kill $!; exit 255;;
*h2*"rm -f"*) echo removed >> ` + log + `;;
*df*) echo "9999 /opt";;
esac
`})
	_, console := runToEnd(t, "--force", "--host", "h1", "--host", "h2", "--output", filepath.Join(t.TempDir(), "b.tar.gz"))
	if b, _ := os.ReadFile(log); string(b) != "removed\nclean\n" {
		t.Errorf("got %q:\n%s", b, console)
	}
}

// The default level: the best one takes several times as long for a few percent.
func TestGzipLevel(t *testing.T) {
	var b bytes.Buffer
	_, finalize, _ := newCompressedWriter(&b, "gzip")
	if err := finalize(); err != nil || b.Bytes()[8] != 0 { // 2 is the best level, 4 the fastest
		t.Errorf("error %v, header % x", err, b.Bytes()[:10])
	}
}

// If the list of the local containers cannot be read, the run says so.
func TestLocalContainersNotReadable(t *testing.T) {
	stubPath(t, map[string]string{"weka": "echo ok\n"})
	if _, console := runToEnd(t, "--local", "--node-only", "--output", filepath.Join(t.TempDir(), "b.tar.gz")); strings.Count(console, "could not list the local containers") != 1 {
		t.Error(console)
	}
}

// Without its mapping an anonymized bundle cannot be decoded, so that is no
// success.
func TestAnonymizationKeyNotWritten(t *testing.T) {
	stubPath(t, map[string]string{"weka": "echo ok\n", "kubectl": "[ \"$1\" = version ] && echo v1 && exit 0\nexit 1\n"})
	dir := t.TempDir()
	for _, mode := range [][]string{{"--local", "--node-only"}, {"k8s"}} {
		code, console := runToEnd(t, append(mode, "--anonymize", "--anonymize-key", filepath.Join(dir, "missing", "key.json"), "--output", filepath.Join(dir, "b.tar.gz"))...)
		if code != 1 || !strings.Contains(console, "[ERROR] Could not write anonymization mapping") {
			t.Errorf("%v: exit %d:\n%s", mode, code, console)
		}
	}
}

// The summary and the end of a cluster run name the hosts whose archive holds
// no WEKA data, and count what failed.
func TestSummaryNamesIncompleteHosts(t *testing.T) {
	stubPath(t, map[string]string{"weka": `[ "$1" = alerts ] && exit 3; echo ok` + "\n"})
	results, _ := tempHostArchives(t, 10, "h1", "h2", "h3")
	for i, m := range []string{
		`{"hostname":"h1","failed_commands":2,"failed_files":1}`,
		`{"hostname":"h2","weka_down":true}`,
		`{"hostname":"h3","weka_no_auth":true,"skipped_commands":4,"not_root":true}`,
	} {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gw)
		_ = tw.WriteHeader(&tar.Header{Name: "old/collection_manifest.json", Mode: 0644, Size: int64(len(m))})
		_, _ = tw.Write([]byte(m))
		tw.Close()
		gw.Close()
		_ = os.WriteFile(results[i].TempFile, buf.Bytes(), 0600)
	}
	out := filepath.Join(t.TempDir(), "b.tar.gz")
	var merged int
	var err error
	console, _ := captureOutput(t, func() { merged, err = mergeHosts(out, results, "gzip") })
	if merged != 3 || err != nil {
		t.Errorf("merged %d, %v", merged, err)
	}
	files, _ := bundleEntries(t, out)
	var got struct {
		Succeeded int                       `json:"succeeded"`
		Hosts     map[string]map[string]any `json:"host_status"`
		Cluster   map[string]any            `json:"cluster_commands"`
	}
	if err := json.Unmarshal([]byte(files["cluster_summary.json"]), &got); err != nil {
		t.Fatal(err)
	}
	if got.Succeeded != 3 {
		t.Errorf("succeeded means that the archive arrived, got %d", got.Succeeded)
	}
	for host, want := range map[string]map[string]any{
		"h1": {"failed_commands": 2.0, "failed_files": 1.0},
		"h2": {"failed_commands": 0.0, "failed_files": 0.0, "weka_down": true},
		"h3": {"failed_commands": 0.0, "failed_files": 0.0, "weka_no_auth": true, "skipped_commands": 4.0, "not_root": true},
	} {
		if !reflect.DeepEqual(got.Hosts[host], want) {
			t.Errorf("%s: got %v, want %v", host, got.Hosts[host], want)
		}
	}
	if n, _ := got.Cluster["total"].(float64); n < 30 || got.Cluster["failed"] != 1.0 {
		t.Errorf("cluster commands: %v", got.Cluster)
	}
	_, end, _ := strings.Cut(console, "Cluster collection complete")
	if !strings.Contains(end, "h2 (WEKA not available)") || !strings.Contains(end, "h3 (no WEKA login, 4 commands skipped)") || strings.Contains(end, "h1") {
		t.Errorf("end of the output: %s", end)
	}
}

// A run that is not root says so, because files it cannot see are missing
// without an error.
func TestNotRootIsReported(t *testing.T) {
	defer func(v bool) { notRoot = v }(notRoot)
	stubPath(t, map[string]string{"weka": "echo ok\n"})
	for _, v := range []bool{true, false} {
		notRoot = v
		out := filepath.Join(t.TempDir(), "b.tar.gz")
		console, _ := captureOutput(t, func() {
			_ = writeArchive(out, false, ProfileDefault, time.Now().Add(-time.Minute), time.Time{}, 5*time.Second, 5*time.Second, true, true, nil, nil, nil, "gzip")
		})
		files, _ := bundleEntries(t, out)
		if strings.Contains(files["collection_manifest.json"], `"not_root": true`) != v {
			t.Errorf("notRoot=%v: %s", v, files["collection_manifest.json"])
		}
		begin, end, _ := strings.Cut(console, "Collection complete")
		if strings.Contains(begin, "not running as root") != v || strings.Contains(end, "not root") != v {
			t.Errorf("notRoot=%v: %s", v, console)
		}
	}
}

// A tool or module that a host does not have is no failure.
func TestOptionalSystemCommands(t *testing.T) {
	optional := map[string]bool{}
	for _, s := range systemCommands {
		optional[s.Name] = s.NodeOptional
	}
	for _, name := range []string{"netstat_all", "lshw_network", "modinfo_mlx5_core", "modinfo_ice"} {
		if !optional[name] {
			t.Errorf("%s is not optional", name)
		}
	}
}

// threeHosts is a weka with a login on a cluster with the backend h1, the
// backend h2 whose containers are all DOWN, and the client c1, also DOWN.
const threeHosts = `case "$*" in
*id,ips) printf '0 192.0.2.1, 192.0.2.11\n1 192.0.2.2\n2 192.0.2.2\n3 192.0.2.3\n';;
*id,hostname) printf '0 h1\n1 h2\n2 h2\n3 c1\n';;
*id,status) printf '0 UP\n1 DOWN\n2 DOWN\n3 DOWN\n';;
*id,mode) printf '0 backend\n1 backend\n2 backend\n3 client\n';;
"cloud status") printf 'url: https://home.example.com\nregistration: registered\n';;
*) echo ok;;
esac
`

// Hosts without a container that is UP are named and not contacted.
func TestDownHostsAreNamed(t *testing.T) {
	for _, c := range []struct {
		args []string
		want []string
	}{
		{nil, []string{"h2 (192.0.2.2)"}},
		{[]string{"--clients"}, []string{"h2 (192.0.2.2)", "c1 (192.0.2.3)"}},
		{[]string{"--container-id", "0"}, nil},
	} {
		dir := t.TempDir()
		ssh, bundle := filepath.Join(dir, "ssh"), filepath.Join(dir, "b.tar.gz")
		stubPath(t, map[string]string{"weka": threeHosts, "ssh": "echo \"$*\" >> " + ssh + "\nexit 255\n"})
		_, console := runToEnd(t, append(c.args, "--force", "--output", bundle)...)
		files, _ := bundleEntries(t, bundle)
		var summary struct {
			Down []string `json:"skipped_down_hosts"`
		}
		if err := json.Unmarshal([]byte(files["cluster_summary.json"]), &summary); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(summary.Down, c.want) {
			t.Errorf("%v: summary: got %q, want %q", c.args, summary.Down, c.want)
		}
		begin, end, _ := strings.Cut(console, "Cluster collection complete")
		for _, h := range c.want {
			if !strings.Contains(begin, h) || !strings.Contains(end, h) {
				t.Errorf("%v: %s not named at the start and the end:\n%s", c.args, h, console)
			}
		}
		if strings.Contains(begin, "--host <ip>") != (c.want != nil) {
			t.Errorf("%v: %s", c.args, console)
		}
		if b, _ := os.ReadFile(ssh); !strings.Contains(string(b), "192.0.2.1 ") || strings.Contains(string(b), "192.0.2.2") || strings.Contains(string(b), "192.0.2.3") {
			t.Errorf("%v: ssh went to %s", c.args, b)
		}
	}
}

func TestDownHostsText(t *testing.T) {
	defer func() { skippedDownHosts = nil }()
	for i := 0; i < 12; i++ {
		skippedDownHosts = append(skippedDownHosts, fmt.Sprintf("h%d", i))
	}
	if got := downHostsText(); got != "12 host(s) without a container that is UP: h0, h1, h2, h3, h4, h5, h6, h7, h8, h9 and 2 more" {
		t.Error(got)
	}
}

// A cluster run that finds no hosts collects this host, but it is no success.
func TestDiscoveryFailureExitsNonZero(t *testing.T) {
	bundle := filepath.Join(t.TempDir(), "b.tar.gz")
	stubPath(t, map[string]string{"weka": "[ \"$1\" = cluster ] && echo 'no answer' >&2 && exit 1; echo ok\n"})
	code, console := runToEnd(t, "--force", "--output", bundle)
	files, _ := bundleEntries(t, bundle)
	if m := files["collection_manifest.json"]; code != 1 || !strings.Contains(m, `"cluster_fallback_reason": "weka cluster container failed: no answer"`) {
		t.Errorf("exit %d, manifest: %s", code, m)
	}
	if _, end, _ := strings.Cut(console, "Collection complete"); !strings.Contains(end, "only this host was collected") {
		t.Errorf("end of the output: %s", end)
	}
	if _, ok := files["cluster/weka/weka_alerts.txt"]; !ok {
		t.Error("the bundle of this host is not complete")
	}
}

// An empty list of containers is a failed discovery. If all hosts are DOWN,
// there is just nothing to collect from.
func TestDiscoveryWithoutHosts(t *testing.T) {
	bundle := filepath.Join(t.TempDir(), "b.tar.gz")
	stubPath(t, map[string]string{"weka": "[ \"$1\" = cluster ] || echo ok\n"})
	code, console := runToEnd(t, "--output", bundle)
	files, _ := bundleEntries(t, bundle)
	if m := files["collection_manifest.json"]; code != 1 || !strings.Contains(m, `"cluster_fallback_reason": "weka cluster container listed no containers"`) {
		t.Errorf("empty list: exit %d, manifest %q\n%s", code, m, console)
	}
	stubPath(t, map[string]string{"weka": strings.ReplaceAll(threeHosts, "0 UP", "0 DOWN")})
	code, console = runToEnd(t, "--output", bundle)
	if code != 1 || !strings.Contains(console, "no host to collect from") || strings.Contains(console, "Deploy") {
		t.Errorf("all DOWN: exit %d\n%s", code, console)
	}
}

// Hosts that are not tried because the first one cannot be reached count as
// failed.
func TestUploadWithoutSSHAccess(t *testing.T) {
	if exists("/opt/weka")() {
		t.Skip("this is a WEKA host: the bundle would really be uploaded")
	}
	stubPath(t, map[string]string{"weka": threeHosts, "ssh": "echo 'Permission denied' >&2\nexit 255\n"})
	code, console := runToEnd(t, "--force", "--upload", "--host", "h1", "--host", "h2", "--output", filepath.Join(t.TempDir(), "b.tar.gz"))
	// The upload of this host fails too: it is no WEKA host.
	if code != 1 || !strings.Contains(console, "3 total, 0 uploaded, 3 failed") {
		t.Errorf("exit %d:\n%s", code, console)
	}
	_, end, _ := strings.Cut(console, "  Failed:")
	if !strings.Contains(end, "h1") || !strings.Contains(end, "h2") {
		t.Errorf("hosts not named: %s", end)
	}
}

// fakePod puts a kubectl on PATH (and an ssh that runs its command here) with
// one pod whose /opt/weka is the folder pod in dir. The calls are logged to the
// file calls. The shell code in extra runs before each call. The uploader in
// the pod is done at poll number uploadedAt.
func fakePod(t *testing.T, uploadedAt int, extra string) (dir string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "pod", "compute0", "support"), 0755); err != nil {
		t.Fatal(err)
	}
	kubectl := `#!/bin/sh
D='` + dir + `'
echo "$*" >> $D/calls
polls=$(grep -c "test -" $D/calls)
` + extra + `case "$*" in
version*) echo v1; exit;;
"get pods -n ns --no-headers"*) echo "c-compute-0 1/1 Running 0 1d"; exit;;
exec*) ;;
*) exit 1;;
esac
while [ "$1" != -- ]; do shift; done; shift
echo "Defaulted container \"weka\" out of: weka, logs" >&2
for a do shift; set -- "$@" "$(printf %s "$a" | sed "s#/opt/weka#$D/pod#g")"; done
case "$*" in
"weka cloud status") printf 'url: https://home.example.com\nregistration: registered\n'; exit;;
find*) "$@" | sed "s#$D/pod#/opt/weka#g"; exit;;
*"test -"*) if [ $polls -ge ` + strconv.Itoa(uploadedAt) + ` ] && [ ! -e $D/uploaded ]; then
	mkdir -p $D/pod/compute0/support/.uploaded
	mv $D/pod/compute0/support/wlc:* $D/pod/compute0/support/.uploaded/
	touch $D/uploaded
fi;;
esac
"$@"
`
	ssh := "#!/bin/sh\nfor a do last=$a; done\nexec sh -c \"$last\"\n"
	for name, script := range map[string]string{"kubectl": kubectl, "ssh": ssh} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin") // no helm of this machine
	return dir
}

// podFiles lists what is in the pod besides folders.
func podFiles(t *testing.T, dir string) (files []string) {
	t.Helper()
	err := filepath.WalkDir(filepath.Join(dir, "pod"), func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, d.Name())
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// failOn makes the kubectl of fakePod fail for calls that match pattern.
func failOn(pattern string) string {
	return "case \"$*\" in " + pattern + ") echo 'error: the server is not reachable' >&2; exit 1;; esac\n"
}

// Every kubectl call of an upload can fail. The upload counts as done only
// when the pod says so, and nothing stays in the pod.
func TestK8sUploadSteps(t *testing.T) {
	defer func(a, b time.Duration) { k8sUploadPoll, k8sUploadMinWait = a, b }(k8sUploadPoll, k8sUploadMinWait)
	k8sUploadPoll = 10 * time.Millisecond
	archive := filepath.Join(t.TempDir(), "b.tar.gz")
	if err := os.WriteFile(archive, bytes.Repeat([]byte("x"), 100000), 0600); err != nil {
		t.Fatal(err)
	}
	const never = 1 << 30
	down := "not reachable"
	for name, c := range map[string]struct {
		extra      string
		uploadedAt int
		jumpHost   string
		want       string // in the error, "" if the upload works
		left       string // in the pod
	}{
		"works":                     {uploadedAt: 3},
		"works with a jump host":    {uploadedAt: 3, jumpHost: "h1"},
		"uploader removes link":     {uploadedAt: never, extra: "[ $polls -ge 3 ] && rm -f $D/pod/compute0/support/wlc:* && touch $D/uploaded\n"},
		"list pods fails":           {extra: failOn(`"get pods"*`), want: down},
		"cloud status fails":        {extra: failOn(`*"weka cloud status"`), want: down},
		"find fails":                {extra: failOn(`*" find "*`), want: down},
		"copy fails half way":       {extra: `case "$*" in *"cat > "*) head -c 1000 > $D/pod/compute0/b.tar.gz;; esac` + "\n" + failOn(`*"cat > "*`), want: down},
		"link fails":                {extra: failOn(`*" ln "*`), want: down},
		"poll fails a few times":    {uploadedAt: 6, extra: "if [ $polls -lt 6 ]; then\n" + failOn(`*"test -"*`) + "fi\n"},
		"poll always fails":         {extra: failOn(`*"test -"*`), want: down},
		"never uploaded":            {uploadedAt: never, want: "timed out"},
		"archive cannot be removed": {uploadedAt: 1, extra: failOn(`*" rm "*`), left: "b.tar.gz"},
	} {
		t.Run(name, func(t *testing.T) {
			k8sUploadMinWait = time.Minute
			if c.want != "" {
				k8sUploadMinWait = 2 * time.Second
			}
			dir := fakePod(t, c.uploadedAt, c.extra)
			var err error
			console, _ := captureOutput(t, func() {
				err = uploadK8sBundle(&kubectlRunner{timeout: 20 * time.Second, jumpHost: c.jumpHost}, "ns", archive)
			})
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("want error %q, got %v", c.want, err)
			}
			if _, statErr := os.Stat(filepath.Join(dir, "uploaded")); (statErr == nil) != (err == nil) {
				t.Errorf("error is %v, but uploaded: %v", err, statErr == nil)
			}
			if left := podFiles(t, dir); c.left == "" && len(left) > 0 {
				t.Errorf("left in the pod: %q", left)
			}
			if c.left != "" && !strings.Contains(console, "/opt/weka/compute0/"+c.left) {
				t.Errorf("the file left in the pod is not named:\n%s", console)
			}
			if t.Failed() {
				log, _ := os.ReadFile(filepath.Join(dir, "calls"))
				t.Logf("calls:\n%s", log)
			}
		})
	}
}

// An interrupted k8s run stops kubectl and leaves no cut bundle here and no
// archive in the pod. A second Ctrl-C does not cut the cleanup short.
func TestInterruptedK8sRun(t *testing.T) {
	for name, c := range map[string]struct {
		hangs  string // this call never ends, after writing half of the archive
		during string // interrupt once this call was made
		bundle bool   // is complete by then
	}{
		"collecting": {`"get nodes"*`, "get nodes", false},
		"copying":    {`*"cat > "*`, "cat > ", true},
		"waiting":    {"none", "test -", true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := fakePod(t, 1<<30, `case "$*" in `+c.hangs+`)
	case "$*" in *cat*) f="$*"; f=${f##*/}; head -c 100 > "$D/pod/compute0/${f%\'}";; esac
	echo $$ > $D/pid; exec sleep 300;;
esac
case "$*" in *" rm "*) sleep 1;; esac
`)
			bundle, pids := filepath.Join(t.TempDir(), "b.tar.gz"), filepath.Join(dir, "pid")
			cmd, out := startRun(t, "k8s", "--upload", "--cluster-ns", "ns", "--output", bundle)
			waitFor(t, c.during, func() bool {
				log, _ := os.ReadFile(filepath.Join(dir, "calls"))
				_, err := os.Stat(pids)
				return strings.Contains(string(log), c.during) && (err == nil || c.hangs == "none")
			})
			_ = cmd.Process.Signal(os.Interrupt)
			time.Sleep(200 * time.Millisecond)
			_ = cmd.Process.Signal(os.Interrupt)
			if err := cmd.Wait(); cmd.ProcessState.ExitCode() != 1 {
				t.Errorf("want exit 1, got %v\n%s", err, out)
			}
			if left := podFiles(t, dir); len(left) > 0 {
				t.Errorf("left in the pod: %q", left)
			}
			if _, err := os.Stat(bundle); (err == nil) != c.bundle {
				t.Errorf("bundle: %v, want it kept: %v", err, c.bundle)
			}
			if running := runningPIDs(t, pids); len(running) > 0 {
				t.Errorf("kubectl still runs: %v", running)
			}
		})
	}
}
