package review

import (
	"securitydiff/internal/core"
	"securitydiff/internal/gitdiff"
)

// Demo exercises the same rules used in production and never reads a project.
func Demo() core.Report {
	x := gitdiff.File{Path: "gallery/access.json",
		Before: []byte("{\n  \"preview\": [\"member\"],\n  \"download\": [\"member\"]\n}"),
		After:  []byte("{\n  \"preview\": [\"member\", \"link\"],\n  \"download\": [\"member\", \"link\"]\n}")}
	output := compare(x, nil, "")
	r := core.Report{Version: 1, Scope: "demo", Created: "2026-12-20T00:00:00Z", Root: "Gallery", Files: 1, Findings: output.matches, Packages: []core.Package{}, Statuses: []core.Status{{Tool: builtin, State: "ok", Detail: "由演示配置运行本地检测，未读取你的项目。"}}}
	finalize(&r, []string{output.hash})
	return r
}
