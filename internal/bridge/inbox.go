package bridge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"securitydiff/internal/core"
	"securitydiff/internal/render"
	"securitydiff/internal/review"
)

// Entry is the only content shared with the native status menu. The owning
// session identifier remains private to the Go process.
type Entry struct {
	Root     string `json:"root"`
	Report   string `json:"report"`
	Count    int    `json:"count"`
	Partial  bool   `json:"partial"`
	Codex    bool   `json:"codex"`
	Toast    bool   `json:"toast"`
	ID       string `json:"id"`
	Created  string `json:"created"`
	Effect   string `json:"effect"`
	Path     string `json:"path"`
	Line     int    `json:"line"`
	Severity string `json:"severity"`
	Archived bool   `json:"archived"`
}

const maxRecent = 24
const historyHost = "history"

var stateKey = regexp.MustCompile(`^[0-9a-f]{16}$`)
var reportID = regexp.MustCompile(`^[0-9a-f]{24}$`)
var requestKey = regexp.MustCompile(`^[0-9a-f]{32}\.sdreview$`)

func entry(s Store, r core.Report, toast bool) Entry {
	e := Entry{Root: s.Root, Report: s.Path(), ID: r.ID, Count: len(r.Findings), Partial: r.Partial, Toast: toast, Created: r.Created, Archived: s.Host == historyHost, Codex: s.Host == "codex" && threadID.MatchString(s.Session) && codexPath() != ""}
	e.Effect = "本轮未命中检查规则"
	if r.Partial {
		e.Effect = "部分内容未能完成检查"
	}
	if len(r.Findings) != 0 {
		f := r.Findings[0]
		e.Path = f.Path
		e.Line = f.Line
		e.Severity = f.Severity
		e.Effect = f.Title
		if f.Impact != nil && f.Impact.Effect != "" {
			e.Effect = f.Impact.Effect
		}
	}
	return e
}

func trustedDir(p string) bool {
	st, e := os.Lstat(p)
	return e == nil && st.IsDir() && st.Mode().Perm()&0022 == 0
}

func cached(home, key string) (Store, Saved, error) {
	var v Saved
	base := filepath.Join(home, "projects")
	dir := filepath.Join(base, key)
	invalid := errors.New("报告路径或来源无效")
	if !stateKey.MatchString(key) || !trustedDir(home) || !trustedDir(base) || !trustedDir(dir) {
		return Store{}, v, invalid
	}
	if err := read(filepath.Join(dir, "latest.json"), &v); err != nil {
		return Store{}, v, err
	}
	// The status item reads its private cache only, even for a project on
	// a removable volume or a protected Desktop. Action requests still call
	// locate and SafeRoot before reviving a specific project.
	root := v.Report.Root
	s := Store{Root: root, Home: home, Dir: dir, Host: v.Host, Session: v.Session}
	if !filepath.IsAbs(root) || root != filepath.Clean(root) || root == filepath.Dir(root) || Key(root, s.Host, s.Session) != key ||
		s.Path() != v.Report.ReportPath || !reportID.MatchString(v.Report.ID) || v.Report.Version != 1 {
		return Store{}, v, invalid
	}
	if _, err := time.Parse(time.RFC3339, v.Report.Created); err != nil {
		return Store{}, v, invalid
	}
	if len(v.Report.Findings) > 0 && !core.LocalPath(v.Report.Findings[0].Path) {
		return Store{}, v, invalid
	}
	return s, v, nil
}

// ReportAt accepts only a private generated path. In particular, the CLI
// never hands an arbitrary caller-supplied HTML file to the native bridge.
func ReportAt(path string) (Store, Saved, error) {
	home, err := Home()
	if err != nil {
		return Store{}, Saved{}, err
	}
	key := filepath.Base(filepath.Dir(path))
	if !stateKey.MatchString(key) || path != filepath.Join(home, "projects", key, "latest.html") {
		return Store{}, Saved{}, errors.New("请指定 inbox 列出的本机报告")
	}
	return viewFor(home, key, false)
}

func showEntry(home, key string, upgrade bool) (Entry, error) {
	s, v, err := viewFor(home, key, upgrade)
	if err != nil {
		return Entry{}, err
	}
	return entry(s, v.Report, false), nil
}

func viewFor(home, key string, upgrade bool) (Store, Saved, error) {
	s, v, err := cached(home, key)
	if err != nil {
		return Store{}, Saved{}, err
	}
	review.Enrich(&v.Report)
	if upgrade {
		// Explicit UI upgrade reuses the old evidence. It never re-scans the
		// checkout, reassigns a thread, changes decisions or changes the timestamp.
		err = s.locked(func() error {
			current, e := s.Load()
			if e != nil || current.Report.ID != v.Report.ID || current.Report.Created != v.Report.Created {
				return errors.New("报告在升级期间已更新")
			}
			data, e := render.Review(v.Report, s.Host == historyHost)
			if e != nil {
				return e
			}
			return Write(s.Path(), data)
		})
		if err != nil {
			return Store{}, Saved{}, err
		}
	}
	st, e := os.Lstat(s.Path())
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 {
		return Store{}, Saved{}, errors.New("历史报告文件不可用")
	}
	return s, v, nil
}

// Inbox selects the newest reports by write time without opening the rest of
// the cached baselines. An exact path must match the private store layout.
func Inbox(path string, upgrade bool) ([]Entry, error) {
	list := []Entry{}
	home, err := Home()
	if err != nil {
		return list, err
	}
	base := filepath.Join(home, "projects")
	if path != "" {
		key := filepath.Base(filepath.Dir(path))
		if !stateKey.MatchString(key) || path != filepath.Join(base, key, "latest.html") {
			return list, nil
		}
		item, e := showEntry(home, key, upgrade)
		if e == nil {
			list = append(list, item)
		} else if upgrade {
			return list, e
		}
		return list, nil
	}
	names, err := os.ReadDir(base)
	if os.IsNotExist(err) {
		return list, nil
	}
	if err != nil {
		return list, err
	}
	type record struct {
		key  string
		when time.Time
	}
	var recs []record
	for _, d := range names {
		if !d.IsDir() || !stateKey.MatchString(d.Name()) {
			continue
		}
		st, e := os.Lstat(filepath.Join(base, d.Name(), "latest.json"))
		if e == nil && st.Mode().IsRegular() {
			recs = append(recs, record{d.Name(), st.ModTime()})
		}
	}
	slices.SortStableFunc(recs, func(a, b record) int { return b.when.Compare(a.when) })
	for _, rec := range recs {
		if len(list) >= maxRecent {
			break
		}
		item, e := showEntry(home, rec.key, upgrade)
		if e == nil {
			list = append(list, item)
		}
	}
	slices.SortStableFunc(list, func(a, b Entry) int {
		x, _ := time.Parse(time.RFC3339, a.Created)
		y, _ := time.Parse(time.RFC3339, b.Created)
		if x.Equal(y) && a.Archived != b.Archived {
			if a.Archived {
				return 1
			}
			return -1
		}
		return y.Compare(x)
	})
	return list, nil
}

// Keep a small per-session ring of read-only findings for later review. The
// old baseline, tool settings, receipts, credentials and thread are not copied.
// No history is created on a user's explicit recheck, on clean scans or in CI.
func (s Store) archiveBefore(next core.Report) error {
	if s.Host != "codex" && s.Host != "claude" {
		return nil
	}
	old, e := s.Load()
	if e != nil || old.Report.ID == next.ID || len(old.Report.Findings) == 0 {
		return nil
	}
	slotFile := filepath.Join(s.Dir, "history-slot.json")
	var slot int
	if read(slotFile, &slot) != nil || slot < 0 || slot >= 4 {
		slot = 0
	}
	dst, e := Open(s.Root, historyHost, core.Hash(s.Host, s.Session, fmt.Sprint(slot)))
	if e != nil {
		return e
	}
	review.Enrich(&old.Report)
	old.Report.ReportPath = dst.Path()
	old.Report.Packages = nil
	snapshot := Saved{Report: old.Report, Host: historyHost, Session: dst.Session}
	html, e := render.Review(snapshot.Report, true)
	if e != nil {
		return e
	}
	if e = dst.locked(func() error {
		if err := save(filepath.Join(dst.Dir, "latest.json"), snapshot); err != nil {
			return err
		}
		return Write(dst.Path(), html)
	}); e != nil {
		return e
	}
	return save(slotFile, (slot+1)%4)
}

func ticket(home string, item Entry) (string, error) {
	dir := filepath.Join(home, "requests")
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return "", err
	}
	if !trustedDir(dir) {
		return "", errors.New("无法安全打开本地提示目录")
	}
	// Failed launches must not leave an unbounded log of project names.
	files, _ := os.ReadDir(dir)
	for _, f := range files {
		if !requestKey.MatchString(f.Name()) {
			continue
		}
		if st, e := f.Info(); e == nil && st.Mode().IsRegular() && time.Since(st.ModTime()) > 5*time.Minute {
			_ = os.Remove(filepath.Join(dir, f.Name()))
		}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	file := filepath.Join(dir, hex.EncodeToString(nonce[:])+".sdreview")
	if e := save(file, item); e != nil {
		return "", e
	}
	return file, nil
}

func noticeFor(s Store, r core.Report) string {
	x := entry(s, r, true)
	text := fmt.Sprintf("Security Diff · %d 个变更文件 · %d 项待确认", r.Files, x.Count)
	if x.Count > 0 {
		text += " · " + x.Effect
		name := filepath.Base(x.Path)
		if core.PromptPath(name) == name && !strings.ContainsAny(name, "[]()") {
			text += fmt.Sprintf("（%s 第 %d 行）", name, x.Line)
		}
	}
	if r.Partial {
		text += " · 部分覆盖"
	}
	return text + " · " + s.Path()
}

// The marketplace ships one signed bundle with its own scanner. Resolve
// an enclosing app only for the exact scanner inside it.
func desktopBundle(home, executable string) string {
	parent := filepath.Dir(filepath.Dir(filepath.Dir(executable)))
	if filepath.IsAbs(executable) && filepath.Base(parent) == "Security Diff.app" &&
		filepath.Join(parent, "Contents", "MacOS", "security-diff") == executable {
		return parent
	}
	return filepath.Join(home, "Applications", "Security Diff.app")
}

// LaunchServices owns the UI lifetime. Background app launches must not
// inherit the host hook's pipe or process group. Use an explicit path,
// never a handler chosen by file association.
func openBundle(s Store, r core.Report, toast bool) error {
	h, _ := os.UserHomeDir()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if real, e := filepath.EvalSymlinks(exe); e == nil {
		exe = real
	}
	bundle := desktopBundle(h, exe)
	if s.Home != filepath.Join(h, ".security-diff") || !trustedDir(s.Home) || !trustedDir(filepath.Dir(bundle)) || !trustedDir(bundle) {
		return errors.New("app unavailable")
	}
	binary := filepath.Join(bundle, "Contents", "MacOS", "security-diff-mac")
	if st, e := os.Lstat(binary); e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 {
		return errors.New("invalid app")
	}
	path, e := ticket(s.Home, entry(s, r, toast))
	if e != nil {
		return e
	}
	args := []string{"-a", bundle, path}
	if toast {
		args = append([]string{"-g"}, args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/open", args...)
	cmd.Dir = s.Home
	if err := cmd.Run(); err != nil {
		if os.IsNotExist(os.Remove(path)) {
			return nil
		}
		return err
	}
	return acknowledged(ctx, path)
}

// A successful launch request alone does not mean the application accepted
// the document. The validated reader consumes it exactly once.
func acknowledged(ctx context.Context, path string) error {
	tick := time.NewTicker(40 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			return nil
		}
		select {
		case <-ctx.Done():
			if os.IsNotExist(os.Remove(path)) {
				return nil
			}
			return errors.New("本地窗口未确认收到报告")
		case <-tick.C:
		}
	}
}
