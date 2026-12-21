// Package engines runs explicitly selected, offline CLI scanners and normalizes
// their reports. Never pass through source snippets, log messages or matches.
package engines

import "securitydiff/internal/core"

type Finding struct {
	Tool, Rule, Severity, Path, Title, Detail, Fix string
	Line                                           int
}

type Package = core.Package
type Status = core.Status

type Result struct {
	Findings []Finding
	Packages []Package
	Statuses []Status
}

const (
	maxReportBytes = 32 << 20
	maxItems       = 25000
)

func state(tool, status, detail string) Result {
	return Result{Statuses: []Status{{Tool: tool, State: status, Detail: detail}}}
}

func (r *Result) degraded(detail string) {
	if r.Statuses[0].State == "ok" {
		r.Statuses[0].State = "partial"
		r.Statuses[0].Detail = detail
	}
}

func (r *Result) append(r2 Result) {
	r.Statuses = append(r.Statuses, r2.Statuses...)
	r.Findings = append(r.Findings, r2.Findings...)
	r.Packages = append(r.Packages, r2.Packages...)
}
