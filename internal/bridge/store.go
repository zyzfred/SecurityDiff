// Package bridge owns local report publication and host lifecycle. No daemon,
// listening socket, cloud identity or repository-supplied hooks are required.
package bridge

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"securitydiff/internal/core"
	"securitydiff/internal/gitdiff"
	"securitydiff/internal/render"
	"securitydiff/internal/review"
)

type Store struct{ Home, Root, Dir, Host, Session string }
type Saved struct {
	Report        core.Report
	Host, Session string
	Git           gitdiff.Options
	Tools         []string
	Start         *review.Baseline `json:",omitempty"`
	Imported      bool
}

func Home() (string, error) {
	h := os.Getenv("SECURITY_DIFF_HOME")
	if h == "" {
		u, e := os.UserHomeDir()
		if e != nil {
			return "", e
		}
		h = filepath.Join(u, ".security-diff")
	}
	if !filepath.IsAbs(h) || filepath.Dir(h) == h {
		return "", errors.New("SECURITY_DIFF_HOME 必须为专用绝对路径")
	}
	return filepath.Clean(h), nil
}
func Key(root, host, thread string) string {
	if host == "" {
		return core.Hash(root)[:16]
	}
	return core.Hash(root, host, thread)[:16]
}
func Open(root, host, session string) (Store, error) {
	h, e := Home()
	if e != nil {
		return Store{}, e
	}
	p, e := gitdiff.SafeRoot(root)
	if e != nil {
		return Store{}, e
	}
	if real, e := filepath.EvalSymlinks(h); e == nil && filepath.Base(h) != ".security-diff" {
		if rel, err := filepath.Rel(p, real); err == nil && filepath.IsLocal(rel) {
			return Store{}, errors.New("请将 SECURITY_DIFF_HOME 放在项目目录外")
		}
	} else if rel, err := filepath.Rel(p, h); err == nil && filepath.IsLocal(rel) && filepath.Base(h) != ".security-diff" {
		return Store{}, errors.New("请将 SECURITY_DIFF_HOME 放在项目目录外")
	}
	return Store{h, p, filepath.Join(h, "projects", Key(p, host, session)), host, session}, nil
}
func (s Store) Path() string { return filepath.Join(s.Dir, "latest.html") }
func (s Store) policyPath() string {
	return filepath.Join(s.Home, "projects", Key(s.Root, "", ""), "choices.json")
}
func (s Store) private() error {
	for _, p := range []string{s.Home, filepath.Join(s.Home, "projects"), s.Dir} {
		if e := os.Mkdir(p, 0700); e != nil && !os.IsExist(e) {
			return e
		}
		st, e := os.Lstat(p)
		if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
			return errors.New("本地报告目录不安全，拒绝写入")
		}
	}
	return nil
}
func Write(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".sd-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if e := f.Close(); e != nil {
		return e
	}
	return os.Rename(tmp, path)
}
func save(file string, v any) error {
	buf, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return Write(file, buf)
}
func read(file string, v any) error {
	st, e := os.Lstat(file)
	if e != nil {
		return e
	}
	if !st.Mode().IsRegular() || st.Size() > 64<<20 {
		return errors.New("无效缓存")
	}
	b, e := os.ReadFile(file)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, v)
}

// A short per-project lock protects the compare-and-commit step, never scanning.
func (s Store) locked(fn func() error) error {
	if e := s.private(); e != nil {
		return e
	}
	lock := filepath.Join(s.Dir, ".commit")
	for i := 0; i < 100; i++ {
		e := os.Mkdir(lock, 0700)
		if e == nil {
			defer os.Remove(lock)
			return fn()
		}
		if !os.IsExist(e) {
			return e
		}
		if st, e := os.Lstat(lock); e == nil && st.IsDir() && time.Since(st.ModTime()) > 2*time.Minute {
			_ = os.Remove(lock)
		}
		time.Sleep(8 * time.Millisecond)
	}
	return errors.New("项目结果正在更新，请稍后重试")
}
func (s Store) Memory() map[string]string {
	m := map[string]string{}
	if read(s.policyPath(), &m) != nil || m == nil {
		return map[string]string{}
	}
	for p, c := range m {
		if !core.LocalPath(p) || c != "preview" && c != "both" {
			delete(m, p)
		}
	}
	return m
}
func (s Store) Remember(p, decision string) error {
	if !core.LocalPath(p) || decision != "preview" && decision != "both" && decision != "forget" {
		return errors.New("无效的路径或权限选择")
	}
	target, e := Open(s.Root, "", "")
	if e != nil {
		return e
	}
	return target.locked(func() error {
		m := s.Memory()
		if decision == "forget" {
			delete(m, p)
		} else {
			m[p] = decision
		}
		return save(s.policyPath(), m)
	})
}
func (s Store) Load() (Saved, error) {
	var v Saved
	err := read(filepath.Join(s.Dir, "latest.json"), &v)
	if err != nil {
		return v, err
	}
	if s.Root != v.Report.Root || s.Host != v.Host || s.Session != v.Session || v.Report.ReportPath != s.Path() {
		return v, errors.New("报告不属于当前工作区")
	}
	return v, nil
}
func (s Store) publish(v *Saved) error {
	v.Host = s.Host
	v.Session = s.Session
	v.Report.ReportPath = s.Path()
	html, err := render.HTML(v.Report)
	if err != nil {
		return err
	}
	if err = save(filepath.Join(s.Dir, "latest.json"), v); err != nil {
		return err
	}
	if err = Write(s.Path(), html); err != nil {
		return err
	}
	// A tiny per-root pointer locates the newest host report without exposing
	// the session id outside the private cache.
	return save(filepath.Join(s.Home, "projects", core.Hash(s.Root)[:16]+".ref"), filepath.Base(s.Dir))
}
func (s Store) Publish(v *Saved) error { return s.locked(func() error { return s.publish(v) }) }
func locate(root, report string) (Store, Saved, error) {
	s, e := Open(root, "", "")
	if e != nil {
		return s, Saved{}, e
	}
	if report == "" {
		var key string
		if read(filepath.Join(s.Home, "projects", core.Hash(s.Root)[:16]+".ref"), &key) == nil && len(key) == 16 && filepath.Base(key) == key {
			report = filepath.Join(s.Home, "projects", key, "latest.html")
		} else {
			report = s.Path()
		}
	}
	dir := filepath.Dir(report)
	if filepath.Dir(dir) != filepath.Join(s.Home, "projects") || filepath.Base(report) != "latest.html" || len(filepath.Base(dir)) != 16 {
		return s, Saved{}, errors.New("拒绝非本机生成的报告")
	}
	var v Saved
	if e = read(filepath.Join(dir, "latest.json"), &v); e != nil {
		return s, v, e
	}
	if s, e = Open(root, v.Host, v.Session); e != nil {
		return s, v, e
	}
	if s.Root != v.Report.Root || s.Path() != report || report != v.Report.ReportPath {
		return s, v, errors.New("报告归属不匹配")
	}
	return s, v, nil
}
func Last(root string) (Store, Saved, error) { return locate(root, "") }
func (v Saved) Options(s Store) review.Options {
	opts := review.Options{Git: v.Git, Start: v.Start, Tools: v.Tools, Memory: s.Memory()}
	// Legacy reports did not store the turn path set. Infer it only when
	// every changed file is accounted for by the findings themselves.
	if v.Start != nil && !v.Report.Partial && v.Report.Scope == "turn" && len(opts.Git.Only) == 0 && v.Report.Files > 0 {
		known := map[string]bool{}
		for _, f := range v.Report.Findings {
			if core.LocalPath(f.Path) {
				known[f.Path] = true
			}
		}
		if len(known) == v.Report.Files {
			opts.Git.Only = known
		}
	}
	return opts
}
func reconcile(old core.Report, now *core.Report) {
	if old.Root != now.Root || now.Partial || old.Scope != now.Scope {
		return
	}
	remaining := map[string]bool{}
	for _, f := range now.Findings {
		remaining[f.ID] = true
	}
	checked := map[string]bool{}
	for _, st := range now.Statuses {
		checked[st.Tool] = st.State == "ok"
	}
	for _, f := range old.Findings {
		if !remaining[f.ID] && checked[f.Tool] {
			now.Resolved = append(now.Resolved, core.Summary{ID: f.ID, Title: f.Title, Path: f.Path})
		}
	}
}

// ConfigureTools only uses explicit absolute paths discovered in a trusted,
// user-owned installation. It never downloads a database.
func ConfigureTools() {
	h, e := Home()
	if e != nil {
		return
	}
	for key, rel := range map[string]string{"SEMGREP": "tools/osemgrep", "TRIVY": "tools/trivy", "OPENSCA": "tools/opensca-cli", "TRIVY_CACHE": "cache/trivy", "OPENSCA_DB": "db/opensca.json"} {
		k := "SECURITY_DIFF_" + key
		path := filepath.Join(h, filepath.FromSlash(rel))
		if _, e := os.Lstat(path); e == nil && os.Getenv(k) == "" {
			os.Setenv(k, path)
		}
	}
}
func Brief(r core.Report) string {
	prefix := fmt.Sprintf("Tiny432 · %d 个文件 · %d 项待确认", r.Files, len(r.Findings))
	if r.Partial {
		prefix += " · 部分覆盖"
	}
	var b strings.Builder
	b.WriteString(prefix + "\n")
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "[%s] %q:%d  %s  (%s)\n", f.Severity, f.Path, f.Line, f.Title, f.Rule)
	}
	for _, gap := range r.Gaps {
		fmt.Fprintln(&b, gapLabel(gap))
	}
	for _, s := range r.Statuses {
		if s.State != "ok" {
			fmt.Fprintf(&b, "[%s] %s · %s\n", s.State, s.Tool, s.Detail)
		}
	}
	if r.ReportPath != "" {
		b.WriteString(r.ReportPath + "\n")
	}
	return b.String()
}
