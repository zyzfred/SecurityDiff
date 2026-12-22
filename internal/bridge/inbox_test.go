package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"securitydiff/internal/core"
	"securitydiff/internal/review"
)

func TestInboxUpgradeKeepsEvidenceAndSession(t *testing.T) {
	s, v, _ := ready(t)
	// Simulate a v0.1 result without the impact field.
	v.Report.Findings[0].Impact = nil
	if err := save(filepath.Join(s.Dir, "latest.json"), v); err != nil {
		t.Fatal(err)
	}
	rawBefore, _ := os.ReadFile(filepath.Join(s.Dir, "latest.json"))
	if err := Write(s.Path(), []byte("legacy")); err != nil {
		t.Fatal(err)
	}
	list, err := Inbox("", true)
	if err != nil || len(list) != 1 || list[0].ID != v.Report.ID || list[0].Line != 3 && list[0].Line != 1 || !strings.Contains(list[0].Effect, "下载原件") {
		t.Fatalf("%v %v", list, err)
	}
	rawAfter, _ := os.ReadFile(filepath.Join(s.Dir, "latest.json"))
	out, err := os.ReadFile(s.Path())
	if !bytes.Equal(rawBefore, rawAfter) || err != nil || !bytes.Contains(out, []byte(`"rows":[`)) || bytes.Contains(out, []byte(testThread)) {
		t.Fatal("metadata changed or UI lost original baseline")
	}
}

func TestInboxLifecycleAndArchive(t *testing.T) {
	s, first, req := ready(t)
	if _, err := os.Stat(s.Path()); err != nil {
		t.Fatal(err)
	}
	message := noticeFor(s, first.Report)
	if !strings.Contains(message, "下载原件") || !strings.Contains(message, "access.json") || !strings.Contains(message, "latest.html") {
		t.Fatal("missing impact", message)
	}
	event(t, s, "UserPromptSubmit", "next")
	change(t, s, before)
	event(t, s, "Stop", "next")
	list, e := Inbox("", false)
	if e != nil || len(list) != 2 || list[0].Archived || list[0].Count != 0 || !list[1].Archived || list[1].Codex || list[1].ID != first.Report.ID {
		t.Fatal(list, e)
	}
	old := list[1]
	target, record, e := ReportAt(old.Report)
	if e != nil || target.Host != historyHost || target.Path() != old.Report || record.Report.ID != first.Report.ID {
		t.Fatal("opening a specific result must not follow the latest pointer", e)
	}
	for _, action := range []string{"rescan", "draft", "queue", "memory", "forget"} {
		req.Action = action
		if result := Action(t.Context(), s.Root, old.Report, req); result.OK || !strings.Contains(result.Message, "历史") {
			t.Fatal(action, result)
		}
	}
	for _, name := range []string{"latest.html", "latest.json"} {
		b, e := os.ReadFile(filepath.Join(filepath.Dir(old.Report), name))
		if e != nil || bytes.Contains(b, []byte(testThread)) || bytes.Contains(b, []byte("Marks")) {
			t.Fatal("archived session data", name)
		}
	}
	if _, v, e := Last(s.Root); e != nil || v.Report.ID != list[0].ID {
		t.Fatal("history must not become the active pointer")
	}
	for i := 0; i < 7; i++ {
		number := fmt.Sprint(i)
		event(t, s, "UserPromptSubmit", number)
		if i%2 == 0 {
			change(t, s, after)
		} else {
			change(t, s, before)
		}
		event(t, s, "Stop", number)
	}
	items, e := Inbox("", false)
	if e != nil || len(items) != 5 {
		t.Fatal("archive ring not bounded", len(items), e)
	}
}
func TestInboxBoundedListAndPath(t *testing.T) {
	s := project(t)
	t.Setenv("CODEX_THREAD_ID", testThread)
	for i := 0; i < 28; i++ {
		session := fmt.Sprint(i)
		if i == 0 {
			session = testThread
		}
		other, e := Open(s.Root, "codex", session)
		if e != nil {
			t.Fatal(e)
		}
		r := review.Demo()
		r.ID = core.Hash(fmt.Sprint(i))
		r.Root = s.Root
		if e = other.Publish(&Saved{Report: r}); e != nil {
			t.Fatal(e)
		}
		if i == 0 {
			s = other
		}
	}
	list, e := Inbox("", false)
	if e != nil || len(list) != 24 {
		t.Fatal(len(list), e)
	}
	found, e := Where(s.Root, "")
	if e != nil || len(found) != 24 || !found[0].Current || found[0].Report != s.Path() || found[1].Current {
		t.Fatal("current session hidden by newer sessions", len(found), e)
	}
	found, e = Where(s.Root, core.Hash("1")[:8])
	if e != nil || len(found) != 1 || found[0].ID != core.Hash("1") {
		t.Fatal("report hidden behind recent limit", found, e)
	}
	list, e = Inbox(s.Path(), false)
	if e != nil || len(list) != 1 || list[0].Report != s.Path() {
		t.Fatal(list, e)
	}
	for _, bad := range []string{filepath.Dir(s.Path()) + "/../" + filepath.Base(s.Dir) + "/latest.html", "/tmp/latest.html", s.Path() + ".html"} {
		if rows, e := Inbox(bad, false); e != nil || len(rows) != 0 {
			t.Fatal("untrusted target", bad)
		}
	}
}

func TestWhereRetainsLocationsAcrossSessions(t *testing.T) {
	s := project(t)
	t.Setenv("CODEX_THREAD_ID", s.Session)
	event(t, s, "UserPromptSubmit", "first")
	for _, dir := range []string{"甲", "乙"} {
		if err := os.Mkdir(filepath.Join(s.Root, dir), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s.Root, dir, "access.json"), []byte("\n"+after), 0600); err != nil {
			t.Fatal(err)
		}
	}
	msg := event(t, s, "Stop", "first")["systemMessage"]
	v, err := s.Load()
	if err != nil || !strings.Contains(msg, "乙/access.json:2") || !strings.Contains(msg, v.Report.ID[:8]) {
		t.Fatal(msg, err)
	}
	// A different session now owns the latest pointer. Its clean scan
	// must not displace either of the two original locations.
	other, err := Open(s.Root, "codex", "another-session")
	if err != nil {
		t.Fatal(err)
	}
	event(t, other, "UserPromptSubmit", "second")
	change(t, other, before+" ")
	event(t, other, "Stop", "second")
	if last, _, e := Last(s.Root); e != nil || last != other {
		t.Fatal("missing new pointer", e)
	}
	list, err := Where(s.Root, "")
	if err != nil || len(list) != 1 || !list[0].Current || list[0].Report != s.Path() || len(list[0].Lines) != 2 ||
		!strings.Contains(list[0].Lines[0], "乙/access.json:2") || !strings.Contains(list[0].Lines[1], "甲/access.json:2") {
		t.Fatal(list, err)
	}
	if foreign, e := Where(t.TempDir(), v.Report.ID); e != nil || len(foreign) != 0 {
		t.Fatal("cross-project location", foreign, e)
	}
	event(t, s, "UserPromptSubmit", "third")
	change(t, s, before+"  ")
	event(t, s, "Stop", "third")
	archive, e := Where(s.Root, v.Report.ID[:8])
	if e != nil || len(archive) != 1 || !archive[0].Current || !archive[0].Archived || archive[0].Report == s.Path() || len(archive[0].Lines) != 2 {
		t.Fatal(archive, e)
	}
	t.Setenv("CODEX_THREAD_ID", "")
	archive, e = Where(s.Root, v.Report.ID[:8])
	if e != nil || len(archive) != 1 || archive[0].Current {
		t.Fatal("misattributed report", archive, e)
	}
}

func TestWhereCoverageWarningHasNoLine(t *testing.T) {
	s := project(t)
	event(t, s, "UserPromptSubmit", "a")
	p := filepath.Join(s.Root, "项目·document.html")
	if err := os.WriteFile(p, make([]byte, 2<<20+1), 0600); err != nil {
		t.Fatal(err)
	}
	msg := event(t, s, "Stop", "a")["systemMessage"]
	if !strings.Contains(msg, "项目·document.html") || !strings.Contains(msg, "0 项命中") || !strings.Contains(msg, "2 MiB") || strings.Contains(msg, "document.html:") {
		t.Fatal(msg)
	}
	event(t, s, "UserPromptSubmit", "b")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	event(t, s, "Stop", "b")
	gaps, e := Where(s.Root, "")
	if e != nil || len(gaps) != 2 || gaps[0].Count != 0 || !gaps[0].Partial || gaps[0].Line != 0 ||
		!strings.Contains(gaps[0].Lines[0], "轮次开始时") || !gaps[1].Archived || gaps[1].Line != 0 {
		t.Fatal(gaps, e)
	}
	event(t, s, "UserPromptSubmit", "c")
	change(t, s, before+" ")
	event(t, s, "Stop", "c")
	gaps, e = Where(s.Root, "")
	if e != nil || len(gaps) != 1 || !gaps[0].Archived || !strings.Contains(gaps[0].Lines[0], "轮次开始时") {
		t.Fatal(gaps, e)
	}
}
func TestTicketAndTimeout(t *testing.T) {
	s, v, _ := ready(t)
	e := entry(s, v.Report, true)
	p, err := ticket(s.Home, e)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(p)
	var got Entry
	st, _ := os.Stat(p)
	if !requestKey.MatchString(filepath.Base(p)) || st.Mode().Perm() != 0600 || bytes.Contains(data, []byte(testThread)) || json.Unmarshal(data, &got) != nil || got != e {
		t.Fatal("bad ticket")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if acknowledged(ctx, p) == nil {
		t.Fatal("launch success without acknowledgement")
	}
	if !os.IsNotExist(fileError(p)) {
		t.Fatal("expired ticket not withdrawn")
	}
	if acknowledged(ctx, p) != nil {
		t.Fatal("missing acknowledgement")
	}
}
func fileError(p string) error { _, e := os.Lstat(p); return e }
func TestDraftOnlyRebuildsVisibleSelection(t *testing.T) {
	s, _, req := ready(t)
	req.Action = "draft"
	queue := func(context.Context, Store, string) error { t.Fatal("copy started a chat"); return nil }
	result := handle(t.Context(), s.Root, s.Path(), req, queue)
	if !result.OK || !strings.Contains(result.Text, "无法下载原件") {
		t.Fatal(result)
	}
	change(t, s, before)
	result = handle(t.Context(), s.Root, s.Path(), req, queue)
	if result.OK || result.Text != "" {
		t.Fatal("stale draft")
	}
}

func TestInboxDoesNotRequireProjectAccess(t *testing.T) {
	s, _, request := ready(t)
	moved := filepath.Join(t.TempDir(), "moved")
	if err := os.Rename(s.Root, moved); err != nil {
		t.Fatal(err)
	}
	list, e := Inbox(s.Path(), false)
	if e != nil || len(list) != 1 || list[0].Root != s.Root {
		t.Fatal("menu should work offline", e)
	}
	request.Action = "draft"
	if a := Action(t.Context(), s.Root, s.Path(), request); a.OK {
		t.Fatal("missing project allowed a privileged operation")
	}
}

func TestTurnActionsStayWithOriginalFiles(t *testing.T) {
	s, v, req := ready(t)
	if len(v.Git.Only) != 1 || !v.Git.Only["access.json"] {
		t.Fatal("original working set missing")
	}
	if e := os.WriteFile(filepath.Join(s.Root, "unrelated.py"), []byte("load(host, verify=False)"), 0600); e != nil {
		t.Fatal(e)
	}
	req.Action = "draft"
	for _, legacy := range []bool{false, true} {
		if legacy {
			v.Git.Only = nil
			if e := s.Publish(&v); e != nil {
				t.Fatal(e)
			}
		}
		reply := Action(t.Context(), s.Root, s.Path(), req)
		if !reply.OK || strings.Contains(reply.Text, "unrelated") {
			t.Fatal("changed scope", legacy, reply.Message)
		}
	}
	change(t, s, after+" ")
	if Action(t.Context(), s.Root, s.Path(), req).OK {
		t.Fatal("accepted stale changes to originally reviewed file")
	}
}

func TestDesktopBundleUsesExactInstallation(t *testing.T) {
	home := t.TempDir()
	standard := filepath.Join(home, "Applications", "Security Diff.app")
	market := filepath.Join(home, "plugins", "security-diff", "bin", "Security Diff.app")
	scanner := filepath.Join(market, "Contents", "MacOS", "security-diff")
	if got := desktopBundle(home, scanner); got != market {
		t.Fatal("marketplace did not find its own desktop entry", got)
	}
	for _, path := range []string{
		filepath.Join(home, ".security-diff", "bin", "security-diff"),
		filepath.Join(market, "Common", "MacOS", "security-diff"),
		filepath.Join(home, "different.app", "Contents", "MacOS", "security-diff"),
		filepath.Join("Security Diff.app", "Contents", "MacOS", "security-diff"),
	} {
		if got := desktopBundle(home, path); got != standard {
			t.Fatal("unexpected bundle", got)
		}
	}
}
