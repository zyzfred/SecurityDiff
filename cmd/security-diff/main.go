// Command security-diff is an offline change reviewer for editors and CI.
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
	"slices"
	"strings"
	"time"

	"securitydiff/internal/bridge"
	"securitydiff/internal/core"
	"securitydiff/internal/engines"
	"securitydiff/internal/formats"
	"securitydiff/internal/gitdiff"
	"securitydiff/internal/render"
	"securitydiff/internal/review"
)

const help = `Tiny432 · 小小 · 本地安全变更审查

  scan     [--root DIR] [--base REF | --all | --staged] [--format text|json|sarif|spdx|html]
           [--report auto|FILE] [--engines semgrep,trivy,opensca] [--import TOOL=FILE]
           [--sarif FILE] [--spdx FILE] [--fail-on high|medium|low] [--strict]
  demo     [--report FILE]                    生成交互原型
  inbox    [--format json] [--report PATH]   查看近期记录，可选 --refresh-view 重建界面
  where    [--root DIR] [--id 报告编号]       跨会话找回项目告警的文件和行号
  open     [--root DIR | --report PATH]       打开最近或指定的本地检查
  recheck  [--root DIR]                       同一基线复查
  prompt   [--root DIR] [--id ID] [--choice preview|both|fix] [--no-tests]
  memory   [--root DIR] [--path PATH --choice preview|both|forget]
  advise   --model NAME [--endpoint URL] [--online] [--root DIR]
  doctor                                      检查集成与离线工具
  hook     --host codex|claude                 由编程助手调用
  version                                     显示版本

默认扫描未提交改动和新文件。无 Git 时检查项目。除非指定门槛，否则发现问题不会中止流水线。`

type handler func([]string) (int, error)

var commands = map[string]handler{}

func main() {
	code, e := run(os.Args[1:])
	if e != nil {
		fmt.Fprintln(os.Stderr, "security-diff:", e)
		if code == 0 {
			code = 2
		}
	}
	os.Exit(code)
}
func run(args []string) (int, error) {
	if len(args) == 0 {
		fmt.Println(help)
		return 0, nil
	}
	switch args[0] {
	case "help", "--help", "-h":
		fmt.Println(help)
		return 0, nil
	case "version", "--version":
		fmt.Println(core.Version)
		return 0, nil
	case "scan", "demo":
		return scan(args[1:], args[0] == "demo")
	}
	if op := commands[args[0]]; op != nil {
		return op(args[1:])
	}
	return 2, errors.New("未知命令，请运行 security-diff help")
}

type imports []string

func (i *imports) String() string     { return strings.Join(*i, ",") }
func (i *imports) Set(s string) error { *i = append(*i, s); return nil }
func output(r core.Report, format string) ([]byte, error) {
	switch format {
	case "json":
		return json.Marshal(r)
	case "sarif":
		return formats.SARIF(r)
	case "spdx":
		return formats.SPDX(r)
	case "html":
		return render.HTML(r)
	case "text":
		return []byte(bridge.Brief(r)), nil
	}
	return nil, errors.New("未知输出格式")
}
func scan(args []string, demo bool) (int, error) {
	f := flag.NewFlagSet("scan", flag.ContinueOnError)
	root := f.String("root", ".", "项目目录")
	base := f.String("base", "", "基线提交或引用")
	staged := f.Bool("staged", false, "只看暂存区")
	all := f.Bool("all", false, "扫描项目内全部支持文件")
	out := f.String("format", "text", "text/json/html/sarif/spdx")
	tools := f.String("engines", "", "按需加载外部工具（逗号分隔）")
	report := f.String("report", "", "输出自包含 HTML 文件，auto 使用私有缓存")
	sarif := f.String("sarif", "", "另存 SARIF 2.1.0")
	spdx := f.String("spdx", "", "另存 SPDX 2.3 JSON")
	threshold := f.String("fail-on", "", "CI 门槛 high/medium/low")
	strict := f.Bool("strict", false, "不完整时退出 2")
	timeout := f.Duration("timeout", 90*time.Second, "最大扫描时间")
	var files imports
	f.Var(&files, "import", "离线报告 TOOL=FILE，可重复")
	if e := f.Parse(args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return 0, nil
		}
		return 2, e
	}
	if f.NArg() != 0 || *timeout <= 0 || (*all && (*staged || *base != "")) || *staged && *base != "" {
		return 2, errors.New("扫描参数冲突或无效")
	}
	levels := []string{"", "low", "medium", "high"}
	if !slices.Contains(levels, *threshold) {
		return 2, errors.New("无效 CI 门槛")
	}
	var v bridge.Saved
	if demo {
		if *report == "" && *out == "text" {
			*report = "security-diff.html"
		}
		if *report == "auto" {
			return 2, errors.New("演示文件需要显式输出路径")
		}
		v.Report = review.Demo()
	} else {
		st, e := bridge.Open(*root, "", "")
		if e != nil {
			return 2, e
		}
		v.Git = gitdiff.Options{Root: st.Root, Base: *base, Staged: *staged, All: *all}
		if *tools != "" {
			bridge.ConfigureTools()
			for _, name := range strings.Split(*tools, ",") {
				if !slices.Contains([]string{"semgrep", "trivy", "opensca"}, name) {
					return 2, errors.New("不支持的引擎")
				}
				if !slices.Contains(v.Tools, name) {
					v.Tools = append(v.Tools, name)
				}
			}
		}
		opt := v.Options(st)
		for _, spec := range files {
			name, path, ok := strings.Cut(spec, "=")
			if !ok {
				return 2, errors.New("导入格式为 工具名=文件")
			}
			file, e := os.Open(path)
			if e != nil {
				return 2, e
			}
			data, e := io.ReadAll(io.LimitReader(file, (32<<20)+1))
			file.Close()
			if e != nil || len(data) > 32<<20 {
				return 2, errors.New("离线报告过大或不可读")
			}
			result, e := engines.Parse(name, data)
			if e != nil {
				return 2, errors.New("无法解析离线检测报告")
			}
			opt.Imports = append(opt.Imports, result)
			v.Imported = true
		}
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		defer cancel()
		v.Report, e = review.Scan(ctx, opt)
		if e != nil {
			return 2, e
		}
		if *report == "auto" {
			if e = st.Publish(&v); e != nil {
				return 2, e
			}
		}
	}
	if *report != "" && *report != "auto" {
		p, e := filepath.Abs(*report)
		if e != nil {
			return 2, e
		}
		v.Report.ReportPath = p
		data, e := render.HTML(v.Report)
		if e != nil {
			return 2, e
		}
		if e = bridge.Write(p, data); e != nil {
			return 2, e
		}
	}
	for format, p := range map[string]string{"sarif": *sarif, "spdx": *spdx} {
		if p != "" {
			data, e := output(v.Report, format)
			if e != nil {
				return 2, e
			}
			if e = bridge.Write(p, data); e != nil {
				return 2, e
			}
		}
	}
	data, e := output(v.Report, *out)
	if e != nil {
		return 2, e
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	if _, e = os.Stdout.Write(data); e != nil {
		return 2, e
	}
	if *strict && v.Report.Partial {
		return 2, nil
	}
	if *threshold != "" {
		for _, m := range v.Report.Findings {
			if slices.Index(levels, m.Severity) >= slices.Index(levels, *threshold) {
				return 1, nil
			}
		}
	}
	return 0, nil
}
