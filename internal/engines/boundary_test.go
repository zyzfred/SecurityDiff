package engines

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestNativeBoundary(t *testing.T) {
	binDir := t.TempDir()
	bin := filepath.Join(binDir, "opensca-cli")
	if !cleanOpenSCACache(bin) {
		t.Fatal("fresh install rejected")
	}
	if err := os.Mkdir(filepath.Join(binDir, ".opensca-cache"), 0700); err != nil {
		t.Fatal(err)
	}
	if !cleanOpenSCACache(bin) {
		t.Fatal("empty cache rejected")
	}
	sample(t, binDir, ".opensca-cache/sample", "stale")
	if cleanOpenSCACache(bin) {
		t.Fatal("stale cache accepted")
	}
	if !openSCAIncomplete([]byte("load 0 vulnerability")) || !openSCAIncomplete([]byte("load 2 vulnerability [WARN]")) || openSCAIncomplete([]byte("load 2 vulnerability")) {
		t.Fatal("invalid DB status")
	}
	dir := t.TempDir()
	sample(t, dir, "db/trivy.db", "placeholder")
	sample(t, dir, "db/metadata.json", `{"Version":2,"NextUpdate":"2000-01-01T00:00:00Z"}`)
	t.Setenv("SECURITY_DIFF_TRIVY_CACHE", dir)
	args, note := trivyArgs(t.TempDir(), t.TempDir())
	if !strings.Contains(note, "更新时间") || !slices.Contains(args, "vuln,secret") {
		t.Fatal(args, note)
	}
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	args, _ = trivyArgs(root, t.TempDir())
	if !slices.Contains(args, "secret") {
		t.Fatal("accepted DB from untrusted repository")
	}
}

func TestSubprocessErrorsAreOpaque(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX fixture executables")
	}
	root := t.TempDir()
	sample(t, root, "source.py", "pass")
	cases := []struct{ content, state string }{
		{"echo PRIVATE_MARKER >&2; exit 1", "error"},
		{"echo PRIVATE_MARKER", "error"},
		{"exec /bin/sleep 5", "error"},
		{"test -z \"$SENSITIVE_MARKER\" && test -f input/source.py && test ! -f input/missing.py && echo '{\"results\":[]}'", "ok"},
	}
	t.Setenv("SENSITIVE_MARKER", "PRIVATE_MARKER")
	for _, test := range cases {
		bin := sample(t, t.TempDir(), "program with spaces", "#!/bin/sh\n"+test.content+"\n")
		if err := os.Chmod(bin, 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SECURITY_DIFF_SEMGREP", bin)
		limit := 2 * time.Second
		if strings.Contains(test.content, "sleep") {
			limit = 50 * time.Millisecond
		}
		ctx, cancel := context.WithTimeout(t.Context(), limit)
		r := Run(ctx, root, []string{"source.py"}, []string{"semgrep"})
		cancel()
		if len(r.Statuses) != 1 || r.Statuses[0].State != test.state || strings.Contains(r.Statuses[0].Detail, "PRIVATE_MARKER") {
			t.Fatal(r)
		}
	}
}

func TestEngineOutputLimit(t *testing.T) {
	var buf limitedOutput
	src := strings.NewReader(strings.Repeat("a", maxReportBytes+1))
	if _, err := io.Copy(struct{ io.Writer }{&buf}, src); err == nil || buf.Len() > maxReportBytes {
		t.Fatal("unbounded report")
	}
}

func TestOfflinePom(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  bool
	}{
		{"<project><name>mirror-repository</name><!-- mirror --></project>", true},
		{"<project><description>repository</description><url>https://example.invalid</url></project>", true},
		{"<project><profiles><profile><repositories><repository/></repositories></profile></profiles></project>", false},
		{"<project xmlns:m='urn:maven'><m:mirrors><m:mirror/></m:mirrors></project>", false},
		{"<project><pluginRepositories/></project>", false},
		{"<!DOCTYPE project><project/>", false},
		{"<project>", false},
	} {
		if got := offlinePom([]byte(tc.input)); got != tc.want {
			t.Errorf("offlinePom(%q) = %v", tc.input, got)
		}
	}
}

func TestReadFrozenIndexOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX fixture executable")
	}
	root := t.TempDir()
	sample(t, root, "existing.py", "disk")
	bin := sample(t, t.TempDir(), "mock", `#!/bin/sh
test "$(cat input/existing.py)" = index || exit 4
test -f input/new.py || exit 5
echo '{"results":[{"check_id":"sample","path":"input/new.py","start":{"line":1}}]}'`)
	if err := os.Chmod(bin, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SECURITY_DIFF_SEMGREP", bin)
	data := map[string][]byte{
		"existing.py": []byte("index"),
		"new.py":      []byte("new"),
	}
	r := RunSnapshot(t.Context(), root, data, []string{"semgrep"})
	if r.Statuses[0].State != "ok" || len(r.Findings) != 1 || r.Findings[0].Path != "new.py" {
		t.Fatal(r)
	}
}
