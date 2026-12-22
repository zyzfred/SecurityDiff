package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func invoke(t *testing.T, input string, args ...string) (string, int, error) {
	t.Helper()
	dir := t.TempDir()
	out, e := os.CreateTemp(dir, "out")
	if e != nil {
		t.Fatal(e)
	}
	in, e := os.CreateTemp(dir, "in")
	if e != nil {
		t.Fatal(e)
	}
	in.WriteString(input)
	in.Seek(0, 0)
	oldOut, oldIn := os.Stdout, os.Stdin
	os.Stdout, os.Stdin = out, in
	defer func() { os.Stdout, os.Stdin = oldOut, oldIn; out.Close(); in.Close() }()
	code, e := run(args)
	if e != nil && code == 0 {
		code = 2
	}
	out.Seek(0, 0)
	data, _ := io.ReadAll(out)
	return string(data), code, e
}
func TestCommands(t *testing.T) {
	root := t.TempDir()
	out := t.TempDir()
	t.Setenv("SECURITY_DIFF_HOME", t.TempDir())
	t.Setenv("CODEX_HOME", t.TempDir())
	if e := os.WriteFile(filepath.Join(root, "sample.ts"), []byte("el.innerHTML = value"), 0600); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"version"}, 0, "0.3.0"},
		{[]string{"help"}, 0, "--format"},
		{[]string{"unknown"}, 2, ""},
		{[]string{"doctor"}, 0, "TRIVY"},
		{[]string{"demo", "--format", "json"}, 0, "SD.AUTH.002"},
		{[]string{"scan", "--root", root, "--staged", "--all"}, 2, ""},
		{[]string{"scan", "--root", root, "--engines", "unknown"}, 2, ""},
		{[]string{"scan", "--root", root, "--format", "sarif"}, 0, "2.1.0"},
		{[]string{"scan", "--root", root, "--format", "spdx"}, 0, "SPDX-2.3"},
		{[]string{"scan", "--root", root, "--format", "html"}, 0, "Tiny432 · 小小 · 代码安全差异"},
		{[]string{"scan", "--root", root, "--format", "json", "--report", "auto", "--spdx", filepath.Join(out, "inventory.json"), "--sarif", filepath.Join(out, "findings.json")}, 0, "reportPath"},
		{[]string{"scan", "--root", root, "--fail-on", "medium"}, 1, "SD.CODE.002"},
		{[]string{"scan", "--root", root, "--report", filepath.Join(out, "result.html")}, 0, "result.html"},
		{[]string{"scan", "--root", root, "--fail-on", "high"}, 0, "SD.CODE.002"},
		{[]string{"prompt", "--root", root}, 0, "回归测试"},
		{[]string{"memory", "--root", root, "--path", "gallery.json", "--choice", "preview"}, 0, ""},
		{[]string{"memory", "--root", root}, 0, "gallery.json"},
		{[]string{"memory", "--root", root, "--path", "gallery.json", "--choice", "forget"}, 0, ""},
		{[]string{"recheck", "--root", root}, 0, "未再命中"},
		{[]string{"advise", "--root", root, "--endpoint", "https://example.invalid"}, 2, ""},
		{[]string{"hook", "--headless"}, 0, "systemMessage"},
		{[]string{"action"}, 0, "false"},
	} {
		b, c, e := invoke(t, "{}", tc.args...)
		if c != tc.code || !strings.Contains(b, tc.want) {
			t.Errorf("%v: %d %v", tc.args, c, e)
		}
	}
	file := filepath.Join(out, "old.json")
	if e := os.WriteFile(file, []byte(`{"results":[{"start":{"line":9},"path":"a.js","check_id":"sample","extra":{"severity":"ERROR"}}]}`), 0600); e != nil {
		t.Fatal(e)
	}
	b, c, e := invoke(t, "", "scan", "--root", root, "--import", "semgrep="+file, "--import", "semgrep="+file, "--format", "json")
	var result struct{ Findings []struct{ ID string } }
	if c != 0 || e != nil || json.Unmarshal([]byte(b), &result) != nil || len(result.Findings) != 2 || result.Findings[0].ID == result.Findings[1].ID {
		t.Fatal("dedup", c, e)
	}
}

func TestInboxHumanAndMachineReadable(t *testing.T) {
	t.Setenv("SECURITY_DIFF_HOME", t.TempDir())
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "access.json"), []byte("{\n  \"preview\":[\"member\",\"link\"],\n  \"download\":[\"member\",\"link\"]\n}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, code, e := invoke(t, "", "scan", "--root", root, "--report", "auto"); e != nil || code != 0 {
		t.Fatal(code, e)
	}
	out, code, e := invoke(t, "", "inbox", "--format", "json")
	var items []struct {
		Report string
		ID     string
		Line   int
	}
	if e != nil || code != 0 || json.Unmarshal([]byte(out), &items) != nil || len(items) != 1 || items[0].Line != 3 {
		t.Fatal(code, e, out)
	}
	text, code, e := invoke(t, "", "inbox")
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if code != 0 || e != nil || len(lines) != 2 || !strings.Contains(lines[0], "第 3 行") || strings.TrimSpace(lines[1]) != items[0].Report {
		t.Fatalf("%q", text)
	}
	for _, id := range []string{"", items[0].ID[:8], items[0].ID} {
		text, code, e = invoke(t, "", "where", "--root", root, "--id", id)
		if code != 0 || e != nil || !strings.Contains(text, "access.json:3") || !strings.Contains(text, items[0].Report) || !strings.Contains(text, items[0].ID[:8]) {
			t.Fatal(text, code, e)
		}
	}
	if _, code, _ = invoke(t, "", "where", "--id", "../bad"); code != 2 {
		t.Fatal("invalid id accepted")
	}
	for _, args := range [][]string{{"open", "--report", filepath.Join(root, "latest.html")}, {"open", "--report", items[0].Report, "--root", root}} {
		if _, code, _ = invoke(t, "", args...); code != 2 {
			t.Fatal("invalid report accepted")
		}
	}
}
