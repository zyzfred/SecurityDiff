package engines

import (
	"regexp"
	"strings"

	"securitydiff/internal/core"
)

var (
	ruleName     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,119}$`)
	advisoryName = regexp.MustCompile(`(?i)^(?:CVE|GHSA|CNVD|CNNVD|XMIRROR|GO|OSV|RUSTSEC|PYSEC|GMS|RHSA|DSA|ALAS|SNYK)-[a-z0-9-]{3,60}$`)
)

func reportPath(p string) string {
	p = strings.TrimPrefix(strings.ReplaceAll(p, `\`, "/"), "./")
	if !core.LocalPath(p) {
		return ""
	}
	return p
}

func label(s, fallback string) string {
	if ruleName.MatchString(s) && core.LocalPath(s) {
		return s
	}
	return fallback
}

func level(s string) string {
	switch strings.ToLower(s) {
	case "critical", "high", "error":
		return "high"
	case "low", "info", "informational", "inventory", "experiment", "note":
		return "low"
	default:
		return "medium"
	}
}

func ecosystem(raw string) string {
	switch strings.ToLower(raw) {
	case "javascript", "node-pkg", "node", "npm", "yarn", "pnpm", "bun":
		return "npm"
	case "pip", "pipenv", "python", "python-pkg", "pypi", "poetry", "uv":
		return "pypi"
	case "java", "java-pkg", "pom", "maven", "gradle", "jar":
		return "maven"
	case "go", "gomod", "gobinary", "golang":
		return "golang"
	case "cargo", "rust", "rustbinary":
		return "cargo"
	case "ruby", "gem", "gemspec", "bundler":
		return "gem"
	case "composer", "php":
		return "composer"
	case ".net", "dotnet", "nuget":
		return "nuget"
	}
	return ""
}

// Build a minimal PURL from validated fields. Upstream qualifiers can contain
// repository URLs or embedded credentials and must never enter exports.
func component(lang, vendor, name, version, path string) Package {
	kind := ecosystem(lang)
	if kind == "maven" {
		if vendor != "" {
			name = vendor + "/" + name
		}
		name = strings.Replace(name, ":", "/", 1)
	}
	if kind == "pypi" {
		name = strings.ToLower(strings.ReplaceAll(name, "_", "-"))
	}
	if path == "" || !core.ValidPackage(name, version) {
		return Package{}
	}
	p := Package{Name: name, Version: version, Path: path}
	if kind != "maven" || strings.Contains(name, "/") {
		p.PURL = core.PackageURL(kind, name, version)
	}
	return p
}

func (out *Result) addPackage(p Package) {
	if p.Path == "" {
		out.degraded("有组件缺少可安全展示的名称、版本或路径")
		return
	}
	if len(out.Packages) < maxItems {
		out.Packages = append(out.Packages, p)
	}
}

func (out *Result) add(rule, severity, path string, line int, title, detail, fix string) {
	if path == "" || line > 10_000_000 {
		out.degraded("已忽略无法安全定位的检测结果")
		return
	}
	if line < 1 {
		line = 1
	}
	tool := out.Statuses[0].Tool
	f := Finding{Tool: tool, Rule: tool + "." + rule, Severity: severity, Path: path, Line: line, Title: title, Detail: detail, Fix: fix}
	if len(out.Findings) < maxItems {
		out.Findings = append(out.Findings, f)
	}
}

func (out *Result) vulnerability(p Package, path, id, severity string, line int) {
	ref := "advisory"
	if advisoryName.MatchString(id) {
		ref = label(id, ref)
	}
	target := "该依赖"
	if p.Name != "" {
		target = p.Name + "@" + p.Version
	}
	description := target + " 的版本命中漏洞公告"
	if ref != "advisory" {
		description += " " + ref
	}
	out.add("dependency."+ref, severity, path, line, "依赖版本命中已知漏洞", description+"。需确认实际使用路径及当前版本是否受影响。", "核对公告和锁定版本，采用上游已修复的兼容版本，更新锁文件并复查依赖和回归测试。")
}
