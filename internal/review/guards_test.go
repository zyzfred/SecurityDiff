package review

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"securitydiff/internal/core"
	"securitydiff/internal/gitdiff"
)

func TestGuardRemovalUsesMissingCheckAndSurvivingContext(t *testing.T) {
	cases := []struct {
		name, old, now string
		removed, at    int
	}{
		{"later check", "requireAuth(a)\nlist()\ncheckPermission(guest)\ndownload()\n", "requireAuth(a)\nlist()\ndownload()\n", 3, 3},
		{"new lines before later check", "requireAuth(a)\nlist()\ncheckPermission(guest)\ndownload()\n", "prepare()\nsetup()\nrequireAuth(a)\nlist()\ndownload()\n", 3, 5},
		{"repeated first survives", "requireAuth(ctx)\nlist()\nrequireAuth(ctx)\ndownload()\n", "requireAuth(ctx)\nlist()\ndownload()\n", 3, 3},
		{"repeated second survives", "requireAuth(ctx)\nlist()\nrequireAuth(ctx)\ndownload()\n", "list()\nrequireAuth(ctx)\ndownload()\n", 1, 1},
		{"same body in two routes", "first()\nrequireAuth(ctx)\nlist()\nsecond()\nrequireAuth(ctx)\nlist()\n", "first()\nlist()\nsecond()\nrequireAuth(ctx)\nlist()\n", 2, 2},
		{"no phantom line at EOF", "list()\nrequireAuth(a)\n", "list()\n", 2, 1},
		{"comments and blanks", "requireAuth(a)\n// note\n\nlist()", "// note\n\nlist()", 1, 3},
	}
	for _, v := range cases {
		t.Run(v.name, func(t *testing.T) {
			o := compare(gitdiff.File{Path: "route.ts", Before: []byte(v.old), After: []byte(v.now)}, nil, "")
			if len(o.matches) != 1 || o.matches[0].Rule != guard {
				t.Fatal(o.matches)
			}
			f := o.matches[0]
			if f.Line != v.at || len(f.Evidence) != 2 || f.Evidence[0].Line != v.removed || f.Evidence[1].Line != v.at {
				t.Fatal(f)
			}
		})
	}
}

func TestMovingGuardDoesNotExpandAccess(t *testing.T) {
	o := compare(gitdiff.File{Path: "route.ts", Before: []byte("requireAuth(ctx)\nlist()\n"), After: []byte("prepare()\n\nrequireAuth(ctx)\nlist()\n")}, nil, "")
	if len(o.matches) != 0 {
		t.Fatal(o.matches)
	}
}

func TestGuardBaselineDoesNotContainSource(t *testing.T) {
	root := t.TempDir()
	filename := filepath.Join(root, "route.ts")
	write := func(code string) {
		t.Helper()
		if err := os.WriteFile(filename, []byte(code), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("requireAuth(alpha)\nlist()\nrequireAuth(PRIVATE_MARKER)\nread_PRIVATE_MARKER()\n")
	b, err := Capture(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(b)
	if err != nil || strings.Contains(string(raw), "PRIVATE_MARKER") || strings.Contains(string(raw), "requireAuth(") {
		t.Fatal("source leaked into persisted guard marks")
	}
	var restored Baseline
	if err = json.Unmarshal(raw, &restored); err != nil {
		t.Fatal(err)
	}
	write("setup()\nrequireAuth(alpha)\nlist()\nread_PRIVATE_MARKER()\n")
	r, err := Scan(t.Context(), Options{Git: gitdiff.Options{Root: root}, Start: &restored})
	if err != nil || r.Scope != "turn" || len(r.Findings) != 1 || r.Findings[0].Line != 4 || r.Findings[0].Evidence[0].Line != 3 || r.Findings[0].Impact == nil {
		t.Fatal(err, r.Findings)
	}
	encoded, _ := json.Marshal(r)
	if strings.Contains(string(encoded), "PRIVATE_MARKER") {
		t.Fatal("source leaked into review")
	}
	prior := restored.Marks["route.ts"]
	prior.GuardMarks = nil
	restored.Marks["route.ts"] = prior
	legacy, err := Scan(t.Context(), Options{Git: gitdiff.Options{Root: root}, Start: &restored})
	if err != nil || len(legacy.Findings) != 1 || legacy.Findings[0].ID != r.Findings[0].ID {
		t.Fatal("old baseline incompatible", err)
	}
}

func TestLocalPermissionLifeCycle(t *testing.T) {
	root := t.TempDir()
	write := func(value string) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(root, "access.json"), []byte(value), 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(previewOnly)
	base, e := Capture(t.Context(), root)
	if e != nil {
		t.Fatal(e)
	}
	write(previewAndDownload)
	opts := Options{Git: gitdiff.Options{Root: root}, Start: &base}
	r, e := Scan(t.Context(), opts)
	if e != nil || r.Scope != "turn" || len(r.Findings) != 1 {
		t.Fatal(e, r.Findings)
	}
	f := r.Findings[0]
	if f.Impact == nil || len(f.Impact.Rows) != 2 || f.Impact.Rows[0].Before != "allow" || f.Impact.Rows[1].Before != "deny" {
		t.Fatal(f.Impact)
	}
	id := r.ID
	if text, err := Task(r, []Decision{{ID: f.ID, Choice: "fix", Tests: true}}); err == nil || text != "" {
		t.Fatal("a generic bulk action cannot decide sharing permissions")
	}
	for _, choice := range []string{"preview", "both"} {
		draft, err := Task(r, []Decision{{ID: f.ID, Choice: choice, Tests: true}})
		if err != nil || !strings.Contains(draft, "回归测试") || strings.Contains(draft, `"member"`) || strings.Contains(draft, `"link"`) {
			t.Fatal(choice, err, draft)
		}
	}
	r.Findings[0].Impact = nil
	Enrich(&r)
	if r.ID != id || r.Findings[0].ID != f.ID {
		t.Fatal("read-time migration changed report identity")
	}
	write(previewOnly)
	again, err := Scan(t.Context(), opts)
	if err != nil || len(again.Findings) != 0 || again.Partial {
		t.Fatal(err, again.Findings)
	}
}

func BenchmarkImpactOnSingleLine(b *testing.B) {
	file := gitdiff.File{Path: "gallery/access.json", Before: []byte(membersOnly), After: []byte(previewAndDownload)}
	b.ReportAllocs()
	for b.Loop() {
		o := compare(file, nil, "")
		if len(o.matches) != 1 || o.matches[0].Impact == nil {
			b.Fatal("missing grant delta")
		}
		r := core.Report{Findings: o.matches}
		Enrich(&r)
	}
}
