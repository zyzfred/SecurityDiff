package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"securitydiff/internal/core"
	"securitydiff/internal/gitdiff"
	"securitydiff/internal/review"
)

type Event struct {
	Event   string `json:"hook_event_name"`
	Root    string `json:"cwd"`
	Session string `json:"session_id"`
	Turn    string `json:"turn_id"`
}
type lifecycle struct {
	Token, Turn, Phase string
	At                 time.Time
	Baseline           *review.Baseline `json:",omitempty"`
}

var errSuperseded = errors.New("newer scan in progress")

func (s Store) phase() string { return filepath.Join(s.Dir, "phase.json") }
func (s Store) transition(l *lifecycle, to string, fn func() error) error {
	return s.locked(func() error {
		var active lifecycle
		if read(s.phase(), &active) != nil || l.Token != active.Token || active.Phase != l.Phase {
			return errSuperseded
		}
		if fn != nil {
			if e := fn(); e != nil {
				return e
			}
		}
		l.Phase = to
		l.At = time.Now().UTC()
		return save(s.phase(), l)
	})
}

// No hook ever returns a decision, prompt or extra model context. The generation
// token fences asynchronous scans so late events cannot publish stale results.
func (s Store) capture(ctx context.Context, turn string) error {
	t := time.Now().UTC()
	l := lifecycle{Token: core.Hash(turn, t.String()), Turn: turn, Phase: "capturing", At: t}
	if e := s.locked(func() error { return save(s.phase(), l) }); e != nil {
		return e
	}
	b, e := review.Capture(ctx, s.Root)
	if e != nil {
		return s.transition(&l, "unavailable", nil)
	}
	l.Baseline = &b
	return s.transition(&l, "ready", nil)
}
func (s Store) complete(ctx context.Context, turn string) (*core.Report, error) {
	var l lifecycle
	var base *review.Baseline
	err := s.locked(func() error {
		if e := read(s.phase(), &l); e == nil && time.Since(l.At) < 24*time.Hour {
			if l.Turn != "" && turn != "" && turn != l.Turn && (l.Phase == "ready" || l.Phase == "capturing" || l.Phase == "scanning") {
				return errSuperseded
			}
			if turn == l.Turn {
				switch l.Phase {
				case "published", "partial":
					if turn != "" {
						return errSuperseded
					}
				case "scanning":
					if time.Since(l.At) < time.Minute {
						return errSuperseded
					}
				case "ready":
					base = l.Baseline
				}
			}
		}
		t := time.Now().UTC()
		l = lifecycle{Token: core.Hash(turn, t.String()), Turn: turn, Phase: "scanning", At: t}
		return save(s.phase(), l)
	})
	if err != nil {
		return nil, err
	}
	v := Saved{Git: gitdiff.Options{Root: s.Root}, Start: base}
	opts := v.Options(s)
	if base != nil {
		opts.Track = make(map[string]bool)
	}
	v.Report, err = review.Scan(ctx, opts)
	if err == nil && base != nil && !v.Report.Partial && len(opts.Track) == v.Report.Files {
		v.Git.Only = opts.Track
	}
	if err != nil && ctx.Err() == nil && base != nil {
		v.Start = nil
		v.Report, err = review.Scan(ctx, v.Options(s))
	}
	phase := "published"
	if err != nil {
		_ = s.transition(&l, "failed", nil)
		return nil, err
	}
	if v.Report.Partial {
		phase = "partial"
	}
	// A chat-only turn should not replace the last useful report.
	if v.Report.Files == 0 && !v.Report.Partial {
		return nil, s.transition(&l, phase, nil)
	}
	s.verifySelected(ctx, &v.Report)
	err = s.transition(&l, phase, func() error {
		// A failed archive must never block the fresh report.
		_ = s.archiveBefore(v.Report)
		if e := s.publish(&v); e != nil {
			return e
		}
		_ = os.Remove(filepath.Join(s.Dir, "verify.json"))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &v.Report, nil
}
func protectedRoot(root string) bool {
	home, _ := os.UserHomeDir()
	if p, e := filepath.EvalSymlinks(home); e == nil {
		home = p
	}
	if root == home || root == filepath.Dir(home) {
		return true
	}
	for _, p := range []string{".codex", ".ssh", ".security-diff", ".aws", ".gnupg", "Library", "AppData"} {
		dir := filepath.Join(home, p)
		if root == dir || strings.HasPrefix(root, dir+string(filepath.Separator)) {
			return true
		}
	}
	switch root {
	case "/", "/tmp", "/private/tmp", "/Users", "/etc", "/private/etc", "/usr", "/var", "/opt", "/Applications", "/System", "/Library":
		return true
	}
	return false
}

func Hook(ctx context.Context, in io.Reader, host string, show bool) (map[string]string, error) {
	silent := map[string]string{}
	var ev Event
	if host != "codex" && host != "claude" {
		return silent, errors.New("不支持的宿主")
	}
	// Only lifecycle metadata has fields. Prompt, prior messages and transcript
	// locations are neither logged nor passed to the scanners.
	if json.NewDecoder(io.LimitReader(in, 8<<20)).Decode(&ev) != nil || !filepath.IsAbs(ev.Root) || ev.Session == "" || len(ev.Session) > 160 || len(ev.Turn) > 160 {
		return silent, errors.New("无效生命周期事件")
	}
	s, e := Open(ev.Root, host, ev.Session)
	if e != nil {
		return silent, e
	}
	if protectedRoot(s.Root) {
		return silent, nil
	}
	switch ev.Event {
	case "UserPromptSubmit":
		e = s.capture(ctx, ev.Turn)
	case "Stop", "Interrupt":
		var r *core.Report
		r, e = s.complete(ctx, ev.Turn)
		if e == nil && r != nil {
			// On risk, leave a recoverable one-line receipt in the host as
			// well as the non-activating native entry. No background model turn.
			attention := r.Partial || len(r.Findings) > 0
			if show && attention && runtime.GOOS == "darwin" {
				_ = Present(s, *r, true)
			}
			if ev.Event != "Interrupt" && (attention || !show) {
				silent["systemMessage"] = noticeFor(s, *r)
			}
		}
	default:
		return silent, nil
	}
	if errors.Is(e, errSuperseded) {
		return silent, nil
	}
	return silent, e
}

// Present tries the menu application, followed by the one-off viewer. No arbitrary handler or
// browser is launched automatically on systems without the companion.
func Present(s Store, r core.Report, toast bool) error {
	if r.ReportPath != s.Path() {
		return errors.New("报告路径不匹配")
	}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	if real, e := filepath.EvalSymlinks(exe); e == nil {
		exe = real
	}
	if runtime.GOOS == "darwin" {
		if e := openBundle(s, r, toast); e == nil {
			return nil
		}
	}
	helper := filepath.Join(filepath.Dir(exe), "security-diff-mac")
	var cmd *exec.Cmd
	if st, e := os.Lstat(helper); runtime.GOOS == "darwin" && e == nil && st.Mode().IsRegular() && st.Mode().Perm()&0022 == 0 {
		args := []string{"--root", s.Root, "--report", s.Path(), "--count", strconv.Itoa(len(r.Findings))}
		if toast {
			args = append(args, "--toast")
		}
		if r.Partial {
			args = append(args, "--partial")
		}
		if s.Host == "codex" && threadID.MatchString(s.Session) && codexPath() != "" {
			args = append(args, "--codex")
		}
		cmd = exec.Command(helper, args...)
	} else if !toast && runtime.GOOS == "darwin" {
		cmd = exec.Command("/usr/bin/open", s.Path())
	} else if !toast && runtime.GOOS == "linux" {
		cmd = exec.Command("xdg-open", s.Path())
	} else {
		return errors.New("无可用本地窗口")
	}
	cmd.Dir = s.Home
	if e = cmd.Start(); e != nil {
		return e
	}
	return cmd.Process.Release()
}

type verify struct {
	ReportID string
	IDs      map[string]bool
}

// A new turn starts from a different baseline. Never infer a successful
// repair from its new findings alone: evaluate the originally submitted set
// against the previous baseline once, and report only "not seen again".
func (s Store) verifySelected(ctx context.Context, dst *core.Report) {
	if dst.Partial {
		return
	}
	var w verify
	if read(filepath.Join(s.Dir, "verify.json"), &w) != nil || len(w.IDs) == 0 {
		return
	}
	old, e := s.Load()
	if e != nil || len(old.Tools) > 0 || old.Imported || old.Report.ID != w.ReportID || old.Report.Partial {
		return
	}
	rerun, e := s.refresh(ctx, old)
	if e != nil || rerun.Partial {
		return
	}
	reconcile(old.Report, &rerun)
	for _, f := range rerun.Resolved {
		if w.IDs[f.ID] {
			dst.Resolved = append(dst.Resolved, f)
		}
	}
}
