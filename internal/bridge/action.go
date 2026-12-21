package bridge

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"

	"securitydiff/internal/core"
	"securitydiff/internal/review"
)

type Request struct {
	Action   string            `json:"action"`
	ReportID string            `json:"reportId"`
	Items    []review.Decision `json:"items"`
}
type Reply struct {
	Text    string `json:"text,omitempty"`
	OK      bool   `json:"ok"`
	Message string `json:"message"`
	Reload  bool   `json:"reload,omitempty"`
}

var threadID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func codexPath() string {
	for _, p := range []string{"/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex", "/opt/homebrew/bin/codex", "/usr/local/bin/codex", "/usr/bin/codex"} {
		if info, e := os.Stat(p); e == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			return p
		}
	}
	return ""
}

var errUnknownQueue = errors.New("queue status uncertain")

func enqueue(ctx context.Context, s Store, text string) error {
	exe := codexPath()
	if exe == "" || s.Host != "codex" || !threadID.MatchString(s.Session) {
		return errors.New("当前宿主无法确认目标会话，请复制草稿")
	}
	c, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	// No shell, no '--resume', no user-supplied executable or target. Only the
	// verified, deterministic task goes to the session identified by the hook.
	cmd := exec.CommandContext(c, exe, "queue", "--thread", s.Session, "--message", text)
	cmd.Dir = s.Home
	if e := cmd.Start(); e != nil {
		return e
	}
	if e := cmd.Wait(); e != nil {
		if c.Err() != nil {
			return errUnknownQueue
		}
		return errors.New("Codex 队列不可用，请手动复制草稿")
	}
	return nil
}
func (s Store) refresh(ctx context.Context, v Saved) (core.Report, error) {
	if v.Imported {
		return core.Report{}, errors.New("请先更新外部报告，再重新导入")
	}
	if v.Git.Root != s.Root {
		return core.Report{}, errors.New("项目目录不匹配")
	}
	if len(v.Tools) > 0 {
		ConfigureTools()
	}
	r, e := review.Scan(ctx, v.Options(s))
	if e != nil {
		return r, e
	}
	r.ReportPath = s.Path()
	return r, nil
}
func Recheck(ctx context.Context, s Store, v Saved) (core.Report, error) {
	r, e := s.refresh(ctx, v)
	if e != nil {
		return r, e
	}
	reconcile(v.Report, &r)
	e = s.locked(func() error {
		active, e := s.Load()
		if e != nil || active.Report.ID != v.Report.ID {
			return errors.New("已有更新的报告，请重新打开")
		}
		v.Report = r
		return s.publish(&v)
	})
	return r, e
}
func Action(ctx context.Context, root, reportPath string, request Request) Reply {
	return handle(ctx, root, reportPath, request, enqueue)
}
func handle(ctx context.Context, root, reportPath string, request Request, queue func(context.Context, Store, string) error) Reply {
	fail := func(s string) Reply { return Reply{Message: s} }
	s, v, e := locate(root, reportPath)
	if e != nil || v.Report.ID != request.ReportID {
		return fail("报告已过期，请重新打开最新版本")
	}
	if s.Host == historyHost {
		return fail("历史快照只供查看，请从项目重新检查")
	}
	if request.Action == "rescan" {
		if _, e = Recheck(ctx, s, v); e != nil {
			return fail(e.Error())
		}
		return Reply{OK: true, Message: "复查完成", Reload: true}
	}
	if len(request.Items) < 1 || len(request.Items) > 1000 {
		return fail("请先选择要处理的项目")
	}
	now, e := s.refresh(ctx, v)
	if e != nil || now.ID != v.Report.ID {
		return fail("文件或检测范围已改变。请先重新检查。")
	}
	switch request.Action {
	case "memory", "forget":
		if len(request.Items) != 1 {
			return fail("请单独确认权限范围")
		}
		sel := request.Items[0]
		for _, f := range now.Findings {
			if f.ID == sel.ID && f.Preview {
				choice := sel.Choice
				if request.Action == "forget" {
					choice = "forget"
				} else if choice != "both" && choice != "preview" {
					return fail("请选择权限范围")
				}
				if e = s.Remember(f.Path, choice); e != nil {
					return fail("本地记忆保存失败")
				}
				if _, e = Recheck(ctx, s, v); e != nil {
					return fail("本地选择已保存，需重新检查")
				}
				return Reply{OK: true, Message: "已更新本地约定", Reload: true}
			}
		}
		return fail("该项无法记忆")
	case "draft", "queue":
		if request.Action == "queue" && (s.Host != "codex" || !threadID.MatchString(s.Session)) {
			return fail("当前报告未绑定 Codex 会话")
		}
		text, e := review.Task(now, request.Items)
		if e != nil {
			return fail(e.Error())
		}
		old, e := review.Task(v.Report, request.Items)
		if e != nil || text != old {
			return fail("草稿未通过内容校验，请刷新")
		}
		if request.Action == "draft" {
			return Reply{OK: true, Text: text, Message: "已核对文件版本"}
		}
		// A short reservation makes a double click or reopened report idempotent.
		receipt := filepath.Join(s.Dir, "queued.json")
		key := core.Hash(now.ID, v.Report.Created, text)
		e = s.locked(func() error {
			active, e := s.Load()
			if e != nil || active.Report.ID != now.ID || active.Report.Created != v.Report.Created {
				return errors.New("报告已更新")
			}
			var keys map[string]string
			_ = read(receipt, &keys)
			if keys == nil {
				keys = map[string]string{}
			}
			switch keys[key] {
			case "sent":
				return errors.New("此草稿已交接，请在会话里核实")
			case "pending", "unknown":
				return errors.New("请先核实原会话的入队状态，系统不会重复发送")
			}
			if len(keys) >= 200 {
				keys = map[string]string{}
			}
			keys[key] = "pending"
			return save(receipt, keys)
		})
		if e != nil {
			return fail(e.Error())
		}
		e = queue(ctx, s, text)
		result := "sent"
		if errors.Is(e, errUnknownQueue) {
			result = "unknown"
		} else if e != nil {
			result = "failed"
		}
		commitErr := s.locked(func() error {
			var keys map[string]string
			if read(receipt, &keys) != nil || keys[key] != "pending" {
				return errors.New("入队状态待核实")
			}
			keys[key] = result
			return save(receipt, keys)
		})
		if commitErr != nil || result == "unknown" {
			return fail("未能确认入队，请检查会话，系统不会自动重试")
		}
		if result == "failed" {
			return fail("未能提交，请检查原会话后重试或复制草稿")
		}
		// A later turn can check the original evidence only for the selected items.
		_ = s.locked(func() error {
			active, err := s.Load()
			if err != nil || active.Report.ID != now.ID {
				return nil
			}
			path := filepath.Join(s.Dir, "verify.json")
			var watch verify
			if read(path, &watch) != nil || watch.ReportID != now.ID {
				watch = verify{ReportID: now.ID, IDs: map[string]bool{}}
			}
			if watch.IDs == nil {
				watch.IDs = map[string]bool{}
			}
			for _, d := range request.Items {
				if d.Choice != "both" && d.Choice != "skip" {
					watch.IDs[d.ID] = true
				}
			}
			return save(path, watch)
		})
		return Reply{OK: true, Message: "已提交至原 Codex 会话，等待处理"}
	}
	return fail("不支持此操作")
}
