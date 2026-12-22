package gitdiff

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func repository(t testing.TB) (string, func(...string)) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git required")
	}
	p := t.TempDir()
	gitCmd := func(args ...string) {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = p
		c.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_AUTHOR_NAME=SD", "GIT_AUTHOR_EMAIL=tests@example.invalid", "GIT_COMMITTER_NAME=SD", "GIT_COMMITTER_EMAIL=tests@example.invalid")
		if b, e := c.CombinedOutput(); e != nil {
			t.Fatalf("%s: %v", b, e)
		}
	}
	gitCmd("init", "-q")
	return p, gitCmd
}
func writeFile(t testing.TB, dir, p, data string) {
	t.Helper()
	if e := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, p), []byte(data), 0600); e != nil {
		t.Fatal(e)
	}
}
func TestWorktreeIndexAndCommit(t *testing.T) {
	p, git := repository(t)
	ctx := context.Background()
	writeFile(t, p, "notes/中文 示例.ts", "one")
	writeFile(t, p, "gone.py", "hi")
	writeFile(t, p, ".gitignore", "ignored.js")
	snap, e := Collect(ctx, Options{Root: p})
	if e != nil || len(snap.Files) != 2 {
		t.Fatal(snap, e)
	}
	git("add", ".")
	git("commit", "-qm", "first")
	writeFile(t, p, "notes/中文 示例.ts", "index")
	git("add", "notes")
	writeFile(t, p, "notes/中文 示例.ts", "current")
	writeFile(t, p, "extra.js", "fresh")
	writeFile(t, p, "ignored.js", "not inspected")
	if e := os.Remove(filepath.Join(p, "gone.py")); e != nil {
		t.Fatal(e)
	}
	snap, e = Collect(ctx, Options{Root: p})
	if e != nil || len(snap.Files) != 3 || snap.Files[0].Path != "extra.js" || !snap.Files[1].Deleted || string(snap.Files[2].After) != "current" || string(snap.Files[2].Before) != "one" {
		t.Fatal(snap, e)
	}
	staged, e := Collect(ctx, Options{Root: p, Staged: true})
	if e != nil || len(staged.Files) != 1 || string(staged.Files[0].After) != "index" {
		t.Fatal(staged, e)
	}
	nested, e := Collect(ctx, Options{Root: filepath.Join(p, "notes")})
	if e != nil || len(nested.Files) != 1 || nested.Files[0].Path != "中文 示例.ts" {
		t.Fatal(nested, e)
	}
	git("add", "-A")
	git("commit", "-qm", "second")
	current, e := Collect(ctx, Options{Root: p})
	if e != nil || len(current.Files) != 0 {
		t.Fatal(current, e)
	}
	rng, e := Collect(ctx, Options{Root: p, Base: snap.Head})
	if e != nil || len(rng.Files) != 3 {
		t.Fatal(rng, e)
	}
	if _, e = Collect(ctx, Options{Root: p, Base: "--all"}); e == nil {
		t.Fatal("expected ref rejection")
	}
}
func TestNoGitAndBoundaries(t *testing.T) {
	p := t.TempDir()
	outside := t.TempDir()
	writeFile(t, p, "example.ts", "text")
	writeFile(t, p, "package.json", "{}")
	writeFile(t, p, "node_modules/dep.js", "ignore")
	writeFile(t, p, "binary.js", "\x00")
	writeFile(t, outside, "secret.py", "no")
	if e := os.Symlink(filepath.Join(outside, "secret.py"), filepath.Join(p, "out.py")); e != nil {
		t.Skip("no symlink support")
	}
	s, e := Collect(context.Background(), Options{Root: p})
	if e != nil || s.Scope != "project" || len(s.Files) != 2 || s.Skipped == 0 {
		t.Fatal(s, e)
	}
	if len(s.Gaps) != 1 || s.Gaps[0].Path != "binary.js" || !strings.Contains(s.Gaps[0].Reason, "UTF-8") {
		t.Fatal(s.Gaps)
	}
	if _, e = Collect(context.Background(), Options{Root: p, Staged: true}); e == nil {
		t.Fatal("expected missing git error")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = Collect(ctx, Options{Root: p}); e == nil {
		t.Fatal("expected cancellation")
	}
}
func TestNoGitFilters(t *testing.T) {
	p, git := repository(t)
	writeFile(t, p, "test.js", "before")
	git("add", ".")
	git("commit", "-qm", "first")
	// A project-defined clean driver must not run even when a file is dirty.
	git("config", "filter.marker.clean", "touch should-not-exist")
	writeFile(t, p, ".gitattributes", "*.js filter=marker\n")
	writeFile(t, p, "test.js", "after")
	s, e := Collect(context.Background(), Options{Root: p})
	if e != nil || len(s.Files) != 1 {
		t.Fatal(s, e)
	}
	if _, e := os.Stat(filepath.Join(p, "should-not-exist")); !os.IsNotExist(e) {
		t.Fatal("clean filter ran")
	}
}
func BenchmarkTree(b *testing.B) {
	p, git := repository(b)
	for i := 0; i < 500; i++ {
		writeFile(b, p, filepath.Join("src", string(rune('一'+i))+".ts"), "export const ok = true;\n")
	}
	git("add", ".")
	git("commit", "-qm", "initial")
	writeFile(b, p, "src/一.ts", "export const ok = false;\n")
	b.ResetTimer()
	for range b.N {
		s, e := Collect(context.Background(), Options{Root: p})
		if e != nil || len(s.Files) != 1 {
			b.Fatal(e, len(s.Files))
		}
	}
}
