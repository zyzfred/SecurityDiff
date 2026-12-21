package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"securitydiff/internal/core"
	"securitydiff/internal/review"
)

const testThread = "00000000-0000-4000-8000-000000000000"
const before = `{"preview":["member"],"download":["member"]}`
const after = `{"preview":["member","link"],"download":["member","link"]}`

func project(t *testing.T) Store {
	t.Helper()
	t.Setenv("SECURITY_DIFF_HOME", t.TempDir())
	root := t.TempDir()
	s, e := Open(root, "codex", testThread)
	if e != nil {
		t.Fatal(e)
	}
	change(t, s, before)
	return s
}
func change(t *testing.T, s Store, content string) {
	t.Helper()
	if e := os.WriteFile(filepath.Join(s.Root, "access.json"), []byte(content), 0600); e != nil {
		t.Fatal(e)
	}
}
func event(t *testing.T, s Store, kind, turn string) map[string]string {
	t.Helper()
	data, _ := json.Marshal(map[string]any{"cwd": s.Root, "hook_event_name": kind, "session_id": s.Session, "turn_id": turn, "prompt": "sample input not for retention", "last_assistant_message": "sensitive field"})
	res, e := Hook(context.Background(), strings.NewReader(string(data)), s.Host, false)
	if e != nil || res["decision"] != "" || res["additionalContext"] != "" {
		t.Fatal(res, e)
	}
	return res
}
func ready(t *testing.T) (Store, Saved, Request) {
	t.Helper()
	s := project(t)
	event(t, s, "UserPromptSubmit", "1")
	change(t, s, after)
	if res := event(t, s, "Stop", "1"); !strings.Contains(res["systemMessage"], "1 项") {
		t.Fatal(res)
	}
	v, e := s.Load()
	if e != nil || len(v.Report.Findings) != 1 || v.Report.Scope != "turn" {
		t.Fatal(v, e)
	}
	return s, v, Request{"queue", v.Report.ID, []review.Decision{{ID: v.Report.Findings[0].ID, Choice: "preview", Tests: true}}}
}
func TestHookLifecycle(t *testing.T) {
	s, _, _ := ready(t)
	if res := event(t, s, "Stop", "1"); len(res) != 0 {
		t.Fatal("duplicate")
	}
	event(t, s, "UserPromptSubmit", "2")
	event(t, s, "UserPromptSubmit", "3")
	if res := event(t, s, "Stop", "2"); len(res) != 0 {
		t.Fatal("stale")
	}
	change(t, s, before)
	if res := event(t, s, "Stop", "3"); !strings.Contains(res["systemMessage"], "0 项") {
		t.Fatal(res)
	}
	data, _ := os.ReadDir(s.Dir)
	for _, file := range data {
		path := filepath.Join(s.Dir, file.Name())
		b, _ := os.ReadFile(path)
		if strings.Contains(string(b), "not for retention") || strings.Contains(string(b), "sensitive field") {
			t.Fatal(file.Name())
		}
		st, _ := file.Info()
		if st.Mode().Perm()&0077 != 0 {
			t.Fatalf("permissions %s", file.Name())
		}
	}
}
func TestChangedSessionAndMissingStart(t *testing.T) {
	s, v, _ := ready(t)
	alt, e := Open(s.Root, s.Host, "different")
	if e != nil {
		t.Fatal(e)
	}
	event(t, alt, "Stop", "123")
	a, e := alt.Load()
	if e != nil || a.Report.Scope != "project" || a.Report.ReportPath == v.Report.ReportPath {
		t.Fatal(e, a.Report.Scope)
	}
	if _, _, e = locate(t.TempDir(), alt.Path()); e == nil {
		t.Fatal("report from another project")
	}
}
func TestReviewAction(t *testing.T) {
	s, v, req := ready(t)
	var calls int
	mock := func(ctx context.Context, target Store, text string) error {
		calls++
		if target != s || !strings.Contains(text, "原件下载限制") || !strings.Contains(text, "无法下载原件") {
			t.Fatal("wrong selection or thread")
		}
		return nil
	}
	dispatch := func() Reply { return handle(context.Background(), s.Root, s.Path(), req, mock) }
	req.Items[0].Choice = "fix"
	if dispatch().OK || calls != 0 {
		t.Fatal("unconfirmed choice")
	}
	req.Items[0].Choice = "preview"
	if a := dispatch(); !a.OK || calls != 1 {
		t.Fatal(a, calls)
	}
	if a := dispatch(); a.OK || calls != 1 {
		t.Fatal("duplicate queue")
	}
	change(t, s, before)
	req.Items[0].Choice = "both"
	if a := dispatch(); a.OK || calls != 1 {
		t.Fatal("sent stale suggestion")
	}
	req.Action = "rescan"
	req.Items = nil
	if a := dispatch(); !a.OK || !a.Reload {
		t.Fatal(a)
	}
	next, e := s.Load()
	if e != nil || len(next.Report.Findings) != 0 || len(next.Report.Resolved) != len(v.Report.Findings) {
		t.Fatal(e, next)
	}
}
func TestQueueRetry(t *testing.T) {
	s, _, req := ready(t)
	calls := 0
	mock := func(context.Context, Store, string) error {
		calls++
		if calls == 1 {
			return errors.New("not started")
		}
		return errUnknownQueue
	}
	for i := 0; i < 3; i++ {
		if handle(context.Background(), s.Root, s.Path(), req, mock).OK {
			t.Fatal("unexpected success")
		}
	}
	if calls != 2 {
		t.Fatal(calls)
	}
}
func TestRememberAndForget(t *testing.T) {
	s, _, req := ready(t)
	req.Action = "memory"
	if a := Action(context.Background(), s.Root, s.Path(), req); !a.OK || s.Memory()["access.json"] != "preview" {
		t.Fatal(a)
	}
	v, _ := s.Load()
	if !strings.Contains(v.Report.Findings[0].Title, "约定") {
		t.Fatal("did not apply memory")
	}
	req.ReportID = v.Report.ID
	req.Action = "forget"
	if a := Action(context.Background(), s.Root, s.Path(), req); !a.OK || len(s.Memory()) != 0 {
		t.Fatal(a)
	}
}
func TestPartialRecheck(t *testing.T) {
	prev := core.Report{Findings: []core.Finding{{ID: "1", Tool: "security-diff"}}}
	now := core.Report{Partial: true, Statuses: []core.Status{{Tool: "security-diff", State: "ok"}}}
	reconcile(prev, &now)
	if len(now.Resolved) != 0 {
		t.Fatal("partial results do not prove resolution")
	}
}
func TestSymlinkCacheRefused(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	target := t.TempDir()
	t.Setenv("SECURITY_DIFF_HOME", home)
	if os.Symlink(target, filepath.Join(home, "projects")) != nil {
		t.Skip("no symlink")
	}
	s, _ := Open(root, "codex", "fixture")
	if e := s.Publish(&Saved{}); e == nil {
		t.Fatal("symlink should be refused")
	}
	if d, e := os.ReadDir(target); e != nil || len(d) > 0 {
		t.Fatal("wrote beyond cache")
	}
}

func TestCrossTurnRecheck(t *testing.T) {
	s, _, req := ready(t)
	if reply := handle(context.Background(), s.Root, s.Path(), req, func(context.Context, Store, string) error { return nil }); !reply.OK {
		t.Fatal(reply)
	}
	event(t, s, "UserPromptSubmit", "2")
	change(t, s, before)
	event(t, s, "Stop", "2")
	v, err := s.Load()
	if err != nil || len(v.Report.Resolved) != 1 || v.Report.Resolved[0].ID != req.Items[0].ID {
		t.Fatal(v.Report.Resolved, err)
	}
}
func TestDifferentFileDoesNotResolveOldFinding(t *testing.T) {
	s, _, req := ready(t)
	if reply := handle(context.Background(), s.Root, s.Path(), req, func(context.Context, Store, string) error { return nil }); !reply.OK {
		t.Fatal(reply)
	}
	event(t, s, "UserPromptSubmit", "2")
	if e := os.WriteFile(filepath.Join(s.Root, "other.go"), []byte("package sample"), 0600); e != nil {
		t.Fatal(e)
	}
	event(t, s, "Stop", "2")
	v, err := s.Load()
	if err != nil || len(v.Report.Resolved) != 0 {
		t.Fatal(v.Report.Resolved, err)
	}
}
