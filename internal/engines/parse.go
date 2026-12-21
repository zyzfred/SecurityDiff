package engines

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

var errReport = errors.New("无法识别离线报告，或报告超过支持的范围")

// Parse accepts the native JSON of Semgrep, Trivy and OpenSCA. Importing a
// report never runs an engine or contacts its publisher. The original report
// may be sensitive. Unmarshal only the fields needed to build safe summaries.
func Parse(tool string, data []byte) (Result, error) {
	// Bound the number of tokens too. A short array of hundreds of thousands of
	// empty records can otherwise expand to hundreds of MB of Go structs.
	if len(data) == 0 || len(data) > maxReportBytes || bytes.Count(data, []byte(",")) > 500000 {
		return Result{}, errReport
	}
	out := state(tool, "ok", "已读取本地 JSON 报告")
	var ok bool
	switch tool {
	case "semgrep":
		ok = out.semgrep(data)
	case "trivy":
		ok = out.trivy(data)
	case "opensca":
		ok = out.opensca(data)
	}
	if !ok {
		return Result{}, errReport
	}
	if len(out.Packages) >= maxItems || len(out.Findings) >= maxItems {
		out.degraded("结果数量已达显示上限")
	}
	// Several native scanners return results in worker completion order. Sort
	// before the caller assigns per-rule occurrence IDs for the review UI.
	slices.SortFunc(out.Findings, func(a, b Finding) int {
		return cmp.Or(strings.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line), strings.Compare(a.Rule, b.Rule), strings.Compare(a.Detail, b.Detail), strings.Compare(a.Severity, b.Severity))
	})
	slices.SortFunc(out.Packages, func(a, b Package) int {
		return cmp.Or(strings.Compare(a.Path, b.Path), strings.Compare(a.PURL, b.PURL), strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version))
	})
	out.Findings = slices.Compact(out.Findings)
	out.Packages = slices.Compact(out.Packages)
	return out, nil
}

func (out *Result) semgrep(data []byte) bool {
	var report struct {
		Results []struct {
			ID    string `json:"check_id"`
			Path  string
			Start struct{ Line int }
			Extra struct{ Severity string }
		}
		Errors []json.RawMessage
	}
	if !bytes.Contains(data, []byte(`"results"`)) || json.Unmarshal(data, &report) != nil || report.Results == nil {
		return false
	}
	if len(report.Errors) != 0 {
		out.degraded("Semgrep 报告包含解析或规则错误")
	}
	out.Findings = make([]Finding, 0, min(maxItems, len(report.Results)))
	for _, r := range report.Results {
		if r.ID == "" {
			return false
		}
		id := label(r.ID, "finding")
		title, detail, fix := "代码触发静态检查规则", "Semgrep 报告提示此处可能存在风险。", "结合规则编号核对触发条件，保留合法行为并补充回归测试。"
		switch id {
		case "tls-python", "tls-node", "tls-go":
			title, detail, fix = "连接可能跳过证书校验", "此处显式关闭了 TLS 对端校验。", "恢复证书与主机名校验。如需自签证书，配置可信证书链，验证有效连接通过且无效证书被拒。"
		case "html-write":
			title, detail, fix = "动态内容被写入 HTML", "写入内容若来自不可信数据，可能导致脚本执行。", "核对来源，纯文本使用安全文本接口，富文本采用允许列表净化，保留正常排版。"
		case "shell-python":
			title, detail, fix = "子进程启用了 Shell 解释", "参数若包含不可信数据，可能改变执行行为。", "确认命令和参数来源，使用固定的可执行文件与独立参数，并验证参数边界。"
		case "sql-python":
			title, detail, fix = "查询字符串拼入动态值", "直接插入的数据可能改变 SQL 语义。", "用驱动的参数绑定传值，动态标识符采用允许列表，验证原有查询行为。"
		}
		out.add(id, level(r.Extra.Severity), reportPath(r.Path), r.Start.Line, title, detail, fix)
	}
	return true
}

type trivyPkg struct {
	Name, Version, Relationship string
	Locations                   []struct{ StartLine int }
}

func (out *Result) trivy(data []byte) bool {
	var report struct {
		SchemaVersion int
		ArtifactType  string
		Results       []struct {
			Target, Type string
			Packages     []trivyPkg
			Secrets      []struct {
				RuleID, Severity string
				StartLine        int
			}
			Vulnerabilities   []struct{ VulnerabilityID, PkgName, InstalledVersion, Severity string }
			Misconfigurations []struct {
				ID, Severity, Status string
				CauseMetadata        struct{ StartLine int }
			}
		}
	}
	if json.Unmarshal(data, &report) != nil || (report.SchemaVersion != 0 && report.SchemaVersion != 2) ||
		(report.Results == nil && (report.SchemaVersion != 2 || report.ArtifactType != "filesystem")) ||
		(report.Results != nil && !bytes.Contains(data, []byte(`"Results"`))) {
		return false
	}
	for _, r := range report.Results {
		path := reportPath(r.Target)
		if path == "" {
			out.degraded("已跳过无法定位的 Trivy 检查项")
			continue
		}
		lines := make(map[Package]int)
		for _, p := range r.Packages {
			if p.Relationship == "root" && p.Version == "" {
				continue
			}
			pkg := component(r.Type, "", p.Name, p.Version, path)
			out.addPackage(pkg)
			lines[pkg] = 0
			if len(p.Locations) > 0 {
				lines[pkg] = p.Locations[0].StartLine
			}
		}
		for _, v := range r.Vulnerabilities {
			pkg := component(r.Type, "", v.PkgName, v.InstalledVersion, path)
			if _, exists := lines[pkg]; !exists {
				out.addPackage(pkg)
				lines[pkg] = 0
			}
			out.vulnerability(pkg, path, v.VulnerabilityID, level(v.Severity), lines[pkg])
		}
		for _, s := range r.Secrets {
			out.add("secret."+label(s.RuleID, "candidate"), level(s.Severity), path, s.StartLine,
				"可能包含硬编码凭据", "Trivy 报告该处疑似包含密钥，原值未导入。", "核实凭据类型，将敏感值移到受控存储。若已暴露，安排撤销或轮换，验证应用仍能读取正确配置。")
		}
		for _, m := range r.Misconfigurations {
			if m.Status != "" && !strings.EqualFold(m.Status, "FAIL") {
				continue
			}
			out.add("config."+label(m.ID, "check"), level(m.Severity), path, m.CauseMetadata.StartLine,
				"配置触发安全检查", "Trivy 报告该配置需要复核。", "核对当前部署范围，收紧多余权限，验证合法请求与受限请求。")
		}
	}
	return true
}

type scaNode struct {
	Name, Version, Vendor, Language string
	Paths                           []string
	Children                        []scaNode
	Vulnerabilities                 []struct {
		ID    string
		CVE   string `json:"cve_id"`
		Level int    `json:"security_level_id"`
	}
}

func (out *Result) opensca(data []byte) bool {
	var report struct {
		scaNode
		Task *struct{ Error string } `json:"task_info"`
	}
	if json.Unmarshal(data, &report) != nil || (report.Task == nil && report.Children == nil && report.Paths == nil) {
		return false
	}
	if report.Task != nil && report.Task.Error != "" {
		if strings.Contains(report.Task.Error, "not config vuln database origin") {
			out.degraded("OpenSCA 未提供离线公告库，仅分析组件清单")
		} else {
			out.degraded("OpenSCA 报告包含任务错误")
		}
	}
	// OpenSCA paths contain virtual graph segments such as /[pkg:version].
	// A deduplicated node can belong to several manifests. Preserve each
	// distinct location and bound expansion of paths × advisories.
	var visit func(*scaNode, string, string)
	visit = func(n *scaNode, parent, lang string) {
		if len(out.Packages) >= maxItems || len(out.Findings) >= maxItems {
			return
		}
		paths := n.Paths
		if len(paths) == 0 {
			paths = []string{parent}
		} else {
			for i, loc := range paths {
				raw, _, _ := strings.Cut(strings.ReplaceAll(loc, `\`, "/"), "/[")
				paths[i] = reportPath(raw)
			}
			slices.Sort(paths)
			paths = slices.Compact(paths)
		}
		if n.Language != "" {
			lang = n.Language
		}
		for _, path := range paths {
			if (n.Name == "" || n.Version == "") && len(n.Vulnerabilities) == 0 {
				break
			}
			if path == "" {
				out.degraded("OpenSCA 报告中的组件路径无法安全定位")
				continue
			}
			if len(out.Packages) >= maxItems {
				break
			}
			p := component(lang, n.Vendor, n.Name, n.Version, path)
			out.addPackage(p)
			for _, v := range n.Vulnerabilities {
				if len(out.Findings) >= maxItems {
					return
				}
				id := v.CVE
				if id == "" {
					id = v.ID
				}
				severity := "medium"
				switch v.Level {
				case 1, 2:
					severity = "high"
				case 4:
					severity = "low"
				}
				out.vulnerability(p, path, id, severity, 1)
			}
		}
		for i := range n.Children {
			visit(&n.Children[i], paths[0], lang)
		}
	}
	visit(&report.scaNode, "", "")
	return true
}
