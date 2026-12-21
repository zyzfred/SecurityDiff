package gitdiff

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func paths(s Snapshot) []string {
	names := make([]string, 0, len(s.Files))
	for _, f := range s.Files {
		names = append(names, f.Path)
	}
	return names
}

// Use hard links so the fixture can exceed both work limits while occupying
// just one source blob on disk. Names of interest sort after the clean files.
func largeIndex(t testing.TB, count, size int) string {
	t.Helper()
	p, git := repository(t)
	writeFile(t, p, "a-0.py", strings.Repeat(" ", size))
	first := filepath.Join(p, "a-0.py")
	for i := 1; i < count; i++ {
		if err := os.Link(first, filepath.Join(p, fmt.Sprintf("a-%d.py", i))); err != nil {
			t.Skip("hard links required", err)
		}
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(first, old, old); err != nil {
		t.Fatal(err)
	}
	writeFile(t, p, "zz-stage.ts", "original")
	writeFile(t, p, "zz-work.ts", "original")
	git("add", ".")
	git("commit", "-qm", "fixture")
	writeFile(t, p, "zz-stage.ts", "prepared")
	git("add", "zz-stage.ts")
	writeFile(t, p, "zz-work.ts", "modified")
	writeFile(t, p, "zzzz-new.ts", "fresh")
	return p
}

func checkBudget(t testing.TB, p string) {
	t.Helper()
	s, e := Collect(t.Context(), Options{Root: p})
	if e != nil || s.Skipped != 0 || !slices.Equal(paths(s), []string{"zz-stage.ts", "zz-work.ts", "zzzz-new.ts"}) {
		t.Fatal("worktree", len(s.Files), s.Skipped, e)
	}
	if string(s.Files[0].Before) != "original" || string(s.Files[0].After) != "prepared" ||
		string(s.Files[1].Before) != "original" || string(s.Files[1].After) != "modified" ||
		s.Files[2].Before != nil || string(s.Files[2].After) != "fresh" {
		t.Fatal(s.Files)
	}
	s, e = Collect(t.Context(), Options{Root: p, Staged: true})
	if e != nil || s.Skipped != 0 || !slices.Equal(paths(s), []string{"zz-stage.ts"}) {
		t.Fatal("index", len(s.Files), s.Skipped, e)
	}
}

func TestCleanFilesDoNotConsumeBytes(t *testing.T) {
	if testing.Short() {
		t.Skip("large file fixture")
	}
	checkBudget(t, largeIndex(t, MaxBytes/(1<<20)+1, 1<<20))
}

func TestLargeIndex(t *testing.T) {
	if os.Getenv("SECURITY_DIFF_TEST_LARGE") != "1" {
		t.Skip("set SECURITY_DIFF_TEST_LARGE=1 to create a 16k-file index")
	}
	p := largeIndex(t, MaxFiles+1, 8192)
	checkBudget(t, p)
	root, err := os.OpenRoot(p)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	s := Snapshot{Root: p}
	files := selection{}
	if err = s.plan(t.Context(), Options{Root: p}, root, files); err != nil || len(files) != 3 {
		t.Fatalf("expected only 3 files in the content-read plan, got %d, %v", len(files), err)
	}
}

func TestIncludeRestoredAndGone(t *testing.T) {
	p, git := repository(t)
	writeFile(t, p, "route.ts", "baseline")
	git("add", ".")
	git("commit", "-qm", "base")
	prior, err := Collect(t.Context(), Options{Root: p})
	if err != nil {
		t.Fatal(err)
	}
	// The user's earlier dirty and untracked files were both restored in
	// this turn. They must be compared with the turn snapshot, even though
	// neither would be listed by a fresh comparison to HEAD.
	got, err := Collect(t.Context(), Options{
		Root: p, Base: prior.Head,
		Include: map[string]bool{"route.ts": true, "unsaved.js": true},
	})
	if err != nil || len(got.Files) != 2 || string(got.Files[0].Before) != "baseline" ||
		string(got.Files[0].After) != "baseline" || !got.Files[1].Deleted {
		t.Fatal(got, err)
	}
	current, err := Collect(t.Context(), Options{Root: p})
	if err != nil || len(current.Files) != 0 {
		t.Fatal(current, err)
	}
}

func TestSubdirectoryStagingAndExplicitBase(t *testing.T) {
	p, git := repository(t)
	dir := filepath.Join(p, "nested folder")
	writeFile(t, p, "outside.ts", "a")
	writeFile(t, dir, "-名字.go", "v1")
	git("add", ".")
	git("commit", "-qm", "base")
	start, err := Collect(t.Context(), Options{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, p, "outside.ts", "b")
	writeFile(t, dir, "-名字.go", "v2")
	git("add", ".")
	writeFile(t, dir, "-名字.go", "v3")
	staged, err := Collect(t.Context(), Options{Root: dir, Staged: true})
	if err != nil || len(staged.Files) != 1 || staged.Files[0].Path != "-名字.go" || string(staged.Files[0].Before) != "v1" || string(staged.Files[0].After) != "v2" {
		t.Fatal(staged, err)
	}
	git("commit", "-qm", "staged")
	work, err := Collect(t.Context(), Options{Root: dir, Base: start.Head})
	if err != nil || len(work.Files) != 1 || work.Files[0].Path != "-名字.go" || string(work.Files[0].Before) != "v1" || string(work.Files[0].After) != "v3" {
		t.Fatal(work, err)
	}
}

func TestUnbornAndPartiallyRevertedStaging(t *testing.T) {
	p, git := repository(t)
	writeFile(t, p, "included.py", "first")
	git("add", "included.py")
	writeFile(t, p, "untracked.py", "not staged")
	s, err := Collect(t.Context(), Options{Root: p, Staged: true})
	if err != nil || len(s.Files) != 1 || s.Files[0].Before != nil || string(s.Files[0].After) != "first" {
		t.Fatal(s, err)
	}
	git("add", ".")
	git("commit", "-qm", "first")
	writeFile(t, p, "included.py", "second")
	git("add", "included.py")
	writeFile(t, p, "included.py", "first")
	s, err = Collect(t.Context(), Options{Root: p})
	if err != nil || len(s.Files) != 0 || s.Skipped != 0 {
		t.Fatal(s, err)
	}
	s, err = Collect(t.Context(), Options{Root: p, Staged: true})
	if err != nil || len(s.Files) != 1 || string(s.Files[0].Before) != "first" || string(s.Files[0].After) != "second" {
		t.Fatal(s, err)
	}
}

func TestRejectSymlinkedParentAliases(t *testing.T) {
	p, git := repository(t)
	writeFile(t, p, "local/main.py", "ordinary")
	git("add", ".")
	git("commit", "-qm", "initial")
	if err := os.Rename(filepath.Join(p, "local"), filepath.Join(p, "vendor")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, p, "vendor/main.py", "ignored")
	if err := os.Symlink("vendor", filepath.Join(p, "local")); err != nil {
		t.Skip("requires symlinks")
	}
	s, err := Collect(t.Context(), Options{Root: p})
	if err != nil || len(s.Files) != 0 || s.Skipped == 0 {
		t.Fatal(s, err)
	}
}

func TestSameSizeRestoredMtime(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("requires change-time support")
	}
	p, git := repository(t)
	writeFile(t, p, "small.js", "old")
	git("add", ".")
	git("commit", "-qm", "first")
	file := filepath.Join(p, "small.js")
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, p, "small.js", "new")
	if err = os.Chtimes(file, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	got, err := Collect(t.Context(), Options{Root: p})
	if err != nil || len(got.Files) != 1 || string(got.Files[0].After) != "new" {
		t.Fatal(got, err)
	}
}

func TestMalformedIndexMetadata(t *testing.T) {
	s := Snapshot{}
	reader := bufio.NewReader(strings.NewReader("H 100644 " + strings.Repeat("a", 40) + " 0\tx.go\x00  unsupported\n"))
	if err := s.selectEntries(t.Context(), Options{}, nil, selection{}, reader, true); err != errIndex {
		t.Fatal(err)
	}
}

func TestNoProjectPrograms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX marker")
	}
	p, runGit := repository(t)
	writeFile(t, p, "a.ts", "initial")
	runGit("add", ".")
	runGit("commit", "-qm", "base")
	writeFile(t, p, "a.ts", "changed")
	runGit("add", ".")
	writeFile(t, p, "a.ts", "current")
	writeFile(t, p, ".gitattributes", "*.ts filter=marker diff=marker\n")
	for _, key := range []string{"diff.external", "diff.marker.command", "diff.marker.textconv", "filter.marker.process", "filter.marker.clean", "filter.marker.smudge", "core.fsmonitor"} {
		runGit("config", key, "touch forbidden-marker")
	}
	for _, opts := range []Options{{Root: p}, {Root: p, Staged: true}, {Root: p, All: true}} {
		s, err := Collect(t.Context(), opts)
		if err != nil || len(s.Files) != 1 {
			t.Fatal(s, err)
		}
		if _, e := os.Stat(filepath.Join(p, "forbidden-marker")); !os.IsNotExist(e) {
			t.Fatal("unexpected project command")
		}
	}
	command := git(t.Context(), p, "ls-files").Env
	for _, required := range []string{"GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=", "GIT_TERMINAL_PROMPT=0"} {
		if !slices.Contains(command, required) {
			t.Fatal("missing", required)
		}
	}
}

func BenchmarkLargeIndex(b *testing.B) {
	p := largeIndex(b, MaxFiles+1, 8192)
	b.ReportAllocs()
	for b.Loop() {
		s, err := Collect(b.Context(), Options{Root: p})
		if err != nil || len(s.Files) != 3 || s.Skipped != 0 {
			b.Fatal(len(s.Files), s.Skipped, err)
		}
	}
}
