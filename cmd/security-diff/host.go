package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"securitydiff/internal/advice"
	"securitydiff/internal/bridge"
	"securitydiff/internal/review"
)

func init() {
	commands["hook"] = hook
	commands["inbox"] = inbox
	commands["where"] = where
	commands["action"] = action
	commands["doctor"] = doctor
	for _, name := range []string{"open", "recheck", "memory", "prompt", "advise"} {
		commands[name] = func(args []string) (int, error) { return local(name, args) }
	}
}
func hook(args []string) (int, error) {
	f := flag.NewFlagSet("hook", flag.ContinueOnError)
	host := f.String("host", "codex", "codex/claude")
	headless := f.Bool("headless", false, "只写报告")
	if e := f.Parse(args); e != nil {
		return 2, e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	reply, e := bridge.Hook(ctx, os.Stdin, *host, !*headless)
	if e != nil {
		reply = map[string]string{"systemMessage": "Tiny432 · 检查未完成，可手动运行 security-diff scan。"}
	}
	// Always fail open; do not block the agent or cause an extra turn.
	if e = json.NewEncoder(os.Stdout).Encode(reply); e != nil {
		return 0, nil
	}
	return 0, nil
}
func action(args []string) (int, error) {
	f := flag.NewFlagSet("action", flag.ContinueOnError)
	root := f.String("root", "", "项目目录")
	report := f.String("report", "", "本地报告路径")
	if e := f.Parse(args); e != nil {
		return 2, e
	}
	var req bridge.Request
	dec := json.NewDecoder(io.LimitReader(os.Stdin, 256<<10))
	dec.DisallowUnknownFields()
	reply := bridge.Reply{Message: "本地请求无效"}
	if dec.Decode(&req) == nil && *root != "" && *report != "" && f.NArg() == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		reply = bridge.Action(ctx, *root, *report, req)
	}
	return 0, json.NewEncoder(os.Stdout).Encode(reply)
}
func local(op string, args []string) (int, error) {
	f := flag.NewFlagSet(op, flag.ContinueOnError)
	root := f.String("root", ".", "项目目录")
	var report string
	if op == "open" {
		f.StringVar(&report, "report", "", "打开收件箱中指定的本机报告")
	}
	path := f.String("path", "", "权限文件相对路径")
	choice := f.String("choice", "", "preview/both/forget/fix")
	id := f.String("id", "", "告警 ID")
	noTests := f.Bool("no-tests", false, "省略测试要求")
	model := f.String("model", "", "模型名称")
	api := f.String("endpoint", "http://127.0.0.1:11434/v1/chat/completions", "Chat Completions 地址")
	online := f.Bool("online", false, "允许将脱敏元数据发送给指定远程端点")
	if e := f.Parse(args); e != nil || f.NArg() > 0 {
		return 2, errors.New("命令参数无效")
	}
	if op == "open" && report != "" {
		if *root != "." {
			return 2, errors.New("请单独指定 --report 或 --root")
		}
		s, v, err := bridge.ReportAt(report)
		if err != nil {
			return 2, err
		}
		fmt.Println(s.Path())
		return 0, bridge.Present(s, v.Report, false)
	}
	if op == "memory" {
		s, e := bridge.Open(*root, "", "")
		if e != nil {
			return 2, e
		}
		if *path == "" && *choice == "" {
			return 0, json.NewEncoder(os.Stdout).Encode(s.Memory())
		}
		return 0, s.Remember(*path, *choice)
	}
	s, v, e := bridge.Last(*root)
	if e != nil {
		return 2, errors.New("没有此项目的缓存，先运行 security-diff scan --report auto")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	switch op {
	case "open":
		fmt.Println(s.Path())
		return 0, bridge.Present(s, v.Report, false)
	case "recheck":
		r, e := bridge.Recheck(ctx, s, v)
		if e != nil {
			return 2, e
		}
		fmt.Print(bridge.Brief(r))
		fmt.Printf("未再命中 %d 项（不代表业务验收通过）\n", len(r.Resolved))
	case "prompt":
		var items []review.Decision
		for _, m := range v.Report.Findings {
			if *id != "" && m.ID != *id {
				continue
			}
			opt := *choice
			if opt == "" {
				opt = "fix"
			}
			if m.Preview && opt == "fix" {
				return 2, errors.New("请先为分享权限指定 --choice preview 或 both")
			}
			if !m.Preview {
				opt = "fix"
			}
			items = append(items, review.Decision{ID: m.ID, Choice: opt, Tests: !*noTests})
		}
		text, e := review.Task(v.Report, items)
		if e != nil {
			return 2, e
		}
		fmt.Println(text)
	case "advise":
		text, e := advice.Ask(ctx, v.Report, advice.Options{Endpoint: *api, Model: *model, ID: *id, Online: *online})
		if e != nil {
			return 2, e
		}
		fmt.Println("模型建议，仅供复核。未修改文件或检测结果。")
		fmt.Println(text)
	}
	return 0, nil
}
func doctor(args []string) (int, error) {
	if len(args) > 0 {
		return 2, errors.New("doctor 不接受参数")
	}
	home, e := bridge.Home()
	if e != nil {
		return 2, e
	}
	bridge.ConfigureTools()
	fmt.Println("Tiny432 · 内置离线检测可用")
	fmt.Println("私有数据目录", home)
	for _, key := range []string{"SEMGREP", "TRIVY", "TRIVY_CACHE", "OPENSCA", "OPENSCA_DB"} {
		p := os.Getenv("SECURITY_DIFF_" + key)
		if _, e := os.Stat(p); e == nil && filepath.IsAbs(p) {
			fmt.Println(key, "· 路径存在")
		} else {
			fmt.Println(key, "· 未指定专用路径")
		}
	}
	cfg := os.Getenv("CODEX_HOME")
	if cfg == "" {
		u, _ := os.UserHomeDir()
		cfg = filepath.Join(u, ".codex")
	}
	var d struct {
		Hooks map[string][]struct {
			Hooks []struct {
				Command string `json:"command"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	if b, e := os.ReadFile(filepath.Join(cfg, "hooks.json")); e == nil && json.Unmarshal(b, &d) == nil {
		for _, ev := range []string{"UserPromptSubmit", "Stop", "Interrupt"} {
			found := false
			for _, g := range d.Hooks[ev] {
				for _, c := range g.Hooks {
					if len(c.Command) > 0 && containsHost(c.Command, home) {
						found = true
					}
				}
			}
			fmt.Printf("Codex %s · 已配置 %t，执行信任请在 /hooks 核实\n", ev, found)
		}
	} else {
		fmt.Println("未读取到用户级 hooks.json")
	}
	return 0, nil
}
func containsHost(cmd, home string) bool {
	return cmd == "'"+filepath.Join(home, "bin", "security-diff")+"' hook --host codex" || cmd == filepath.Join(home, "bin", "security-diff")+" hook --host codex"
}

func where(args []string) (int, error) {
	f := flag.NewFlagSet("where", flag.ContinueOnError)
	root := f.String("root", ".", "检查时的项目目录")
	id := f.String("id", "", "报告编号或前 8 位")
	if err := f.Parse(args); err != nil || f.NArg() != 0 {
		return 2, errors.New("无效的位置查询")
	}
	items, err := bridge.Where(*root, *id)
	if err != nil {
		return 2, err
	}
	if len(items) == 0 {
		fmt.Println("此项目没有匹配的留存告警。可用 inbox 核对项目和时间。")
		return 0, nil
	}
	fmt.Printf("项目 %q · 以下是检查时的位置，当前文件可能已变化。\n", items[0].Root)
	for _, m := range items {
		kind := "检查记录"
		if m.Archived {
			kind = "历史快照"
		}
		if m.Current {
			kind = "当前会话 · " + kind
		}
		created, _ := time.Parse(time.RFC3339, m.Created)
		fmt.Printf("\n%s · %s · #%s · %d 项命中", created.Local().Format("2006-01-02 15:04:05"), kind, m.ID[:8], m.Count)
		if m.Partial {
			fmt.Print(" · 检查不完整")
		}
		fmt.Println()
		for _, line := range m.Lines {
			fmt.Println(" ", line)
		}
		fmt.Println("  报告", m.Report)
	}
	return 0, nil
}

func inbox(args []string) (int, error) {
	f := flag.NewFlagSet("inbox", flag.ContinueOnError)
	format := f.String("format", "text", "text/json")
	path := f.String("report", "", "指定报告的绝对路径")
	upgrade := f.Bool("refresh-view", false, "用本地最新模板重绘，不重新扫描")
	if err := f.Parse(args); err != nil || f.NArg() != 0 || (*format != "text" && *format != "json") {
		return 2, errors.New("无效的历史查询")
	}
	items, err := bridge.Inbox(*path, *upgrade)
	if err != nil {
		return 2, err
	}
	if *format == "json" {
		return 0, json.NewEncoder(os.Stdout).Encode(items)
	}
	if len(items) == 0 {
		fmt.Println("没有可用的本地记录。")
	}
	for _, m := range items {
		kind := "最近检查"
		if m.Archived {
			kind = "历史快照"
		}
		fmt.Printf("%s · %s · #%s · %q · %d 项 · %s", m.Created, kind, m.ID[:8], filepath.Base(m.Root), m.Count, m.Effect)
		if m.Path != "" {
			fmt.Print(" · ", m.Path)
			if m.Line > 0 {
				fmt.Printf(" 第 %d 行", m.Line)
			}
		}
		fmt.Println()
		fmt.Println(" ", m.Report)
	}
	return 0, nil
}
