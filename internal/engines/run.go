package engines

import (
	"bytes"
	"context"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Run scans only the requested files, once per selected engine. A missing
// executable, unsupported input or failed scan never produces a clean result.
// Merge in caller order, independently of subprocess completion order.
func Run(ctx context.Context, root string, files []string, tools []string) Result {
	return run(ctx, root, files, nil, tools)
}

// RunSnapshot gives every engine the exact input already checked by the
// caller, including index-only changes. Keep the map and its bytes immutable
// until this call returns. Paths in the map are never read from disk.
func RunSnapshot(ctx context.Context, root string, files map[string][]byte, tools []string) Result {
	return run(ctx, root, slices.Sorted(maps.Keys(files)), files, tools)
}

func run(ctx context.Context, root string, files []string, frozen map[string][]byte, tools []string) Result {
	var out Result
	if len(tools) == 0 {
		return out
	}
	canonical, err := filepath.EvalSymlinks(root)
	if err != nil || !filepath.IsAbs(canonical) {
		return state("engines", "error", "无法定位扫描目录")
	}
	read := func(p string) ([]byte, bool) {
		data, ok := frozen[p]
		return data, ok
	}
	if frozen == nil {
		src, err := os.OpenRoot(canonical)
		if err != nil {
			return state("engines", "error", "无法读取扫描目录")
		}
		defer src.Close()
		read = func(p string) ([]byte, bool) { return readInput(src, p) }
	}
	var wg sync.WaitGroup
	var results []*Result
	seen := make(map[string]bool)
	for _, name := range tools {
		tool := strings.ToLower(strings.TrimSpace(name))
		if binaries[tool] == nil {
			tool = "unknown"
		}
		if seen[tool] {
			continue
		}
		seen[tool] = true
		res := new(Result)
		results = append(results, res)
		wg.Go(func() { *res = scan(ctx, canonical, read, files, tool) })
	}
	wg.Wait()
	for _, r := range results {
		out.append(*r)
	}
	return out
}

func scan(parent context.Context, root string, read inputReader, files []string, tool string) Result {
	if tool == "unknown" {
		return state(tool, "unavailable", "不支持此引擎")
	}
	ctx, cancel := context.WithTimeout(parent, 45*time.Second)
	defer cancel()
	fail := func() Result {
		if ctx.Err() != nil {
			return state(tool, "error", "扫描已取消或超时")
		}
		return state(tool, "error", "本地引擎未完成，请核对受支持的版本、文件及离线库")
	}
	if ctx.Err() != nil {
		return fail()
	}
	bin := findBinary(root, tool)
	if bin == "" {
		return state(tool, "unavailable", "未找到仓库外的可信可执行文件")
	}
	dir, err := os.MkdirTemp("", "security-diff-"+tool+"-")
	if err != nil {
		return fail()
	}
	defer os.RemoveAll(dir)
	selected, partial, err := snapshot(ctx, read, dir, tool, files)
	if err != nil {
		return fail()
	}
	if len(selected) == 0 {
		if partial {
			return state(tool, "partial", "扫描范围内没有可安全读取的支持文件")
		}
		return state(tool, "ok", "当前范围没有适用于该引擎的文件")
	}
	env := isolatedEnv(tool, dir, bin)
	run := func(args []string, w io.Writer) error {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Dir = dir
		cmd.Env = env
		cmd.WaitDelay = time.Second
		// Hide bytes.Buffer.ReadFrom so io.Copy can't bypass the byte limit.
		cmd.Stdout = struct{ io.Writer }{w}
		// stderr can contain raw source lines and secrets. Keep it discarded.
		return cmd.Run()
	}
	var buf limitedOutput
	var args []string
	var detail string
	switch tool {
	case "semgrep":
		args, err = semgrepArgs(dir)
	case "trivy":
		args, detail = trivyArgs(root, dir)
	case "opensca":
		if !cleanOpenSCACache(bin) {
			return state(tool, "unavailable", "请使用旁边没有既有缓存的独立 OpenSCA 安装目录，或导入 JSON")
		}
		// OpenSCA has no single offline switch. Only run the version whose
		// config loading, repository defaults and dynamic gate were checked.
		if run([]string{"-version"}, &buf) != nil {
			return fail()
		}
		if !strings.HasSuffix(strings.TrimSpace(buf.String()), "Current version: v3.0.12") {
			return state(tool, "unavailable", "仅支持已核对离线行为的 OpenSCA 3.0.12，其他版本可导入 JSON")
		}
		buf.Reset()
		args, detail, err = openSCAArgs(root, dir)
	}
	if err != nil || run(args, &buf) != nil {
		return fail()
	}
	data := buf.Bytes()
	if tool == "opensca" {
		data, err = limitedRead(filepath.Join(dir, "report.json"))
		if err != nil {
			return fail()
		}
		if detail == "" {
			log, logErr := limitedRead(filepath.Join(dir, "engine.log"))
			if logErr != nil || openSCAIncomplete(log) {
				detail = "OpenSCA 离线解析不完整或未加载有效的本地公告"
			}
		}
	}
	result, err := Parse(tool, data)
	if err != nil {
		return fail()
	}
	result.restrict(tool, selected)
	if detail != "" {
		result.degraded(detail)
	}
	if partial {
		result.degraded("已跳过不可读取、超限、非文本或不适用于离线模式的文件")
	}
	if result.Statuses[0].State == "ok" {
		result.Statuses[0].Detail = "已完成本地检查"
	}
	if tool == "opensca" && os.Getenv("SECURITY_DIFF_OPENSCA_DB") != "" {
		db := os.Getenv("SECURITY_DIFF_OPENSCA_DB")
		// External database content is never copied to the UI. Advertise only
		// the scope of a recognized, locally generated subset.
		meta := external(root, strings.TrimSuffix(db, filepath.Ext(db))+".meta.json", false)
		if data, err := limitedRead(meta); err == nil && bytes.Contains(data, []byte(`"security-diff/opensca-ghsa-exact-v1"`)) {
			result.Statuses[0].Detail += " · 本机 GHSA 子集，仅核对选定的精确版本。"
		}
	}
	return result
}

type limitedOutput struct{ bytes.Buffer }

func (w *limitedOutput) Write(p []byte) (int, error) {
	if len(p) > maxReportBytes-w.Len() {
		return 0, errReport
	}
	return w.Buffer.Write(p)
}

func limitedRead(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxReportBytes+1))
	if len(data) > maxReportBytes {
		return nil, errReport
	}
	return data, err
}
