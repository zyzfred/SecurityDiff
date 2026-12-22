// Package core holds the portable, sanitized report contract for Tiny432.
package core

const Version = "0.3.0"

type Report struct {
	Version    int       `json:"version"`
	ID         string    `json:"id"`
	Root       string    `json:"root"`
	Scope      string    `json:"scope"`
	Created    string    `json:"created"` // UTC RFC3339
	ReportPath string    `json:"reportPath,omitempty"`
	Files      int       `json:"files"`
	Skipped    int       `json:"skipped"`
	Gaps       Gaps      `json:"gaps,omitempty"`
	Findings   []Finding `json:"findings"`
	Packages   []Package `json:"packages"`
	Statuses   []Status  `json:"statuses"`
	Partial    bool      `json:"partial"`
	Resolved   []Summary `json:"resolved,omitempty"`
	ElapsedMS  int64     `json:"elapsedMs"`
}

// Gaps are bounded, file-level explanations of incomplete coverage, never
// findings. Reasons are fixed labels, not operating system errors or source.
type Gap struct {
	Path   string `json:"path,omitempty"`
	Reason string `json:"reason"`
}

type Gaps []Gap

func (g *Gaps) Add(path, reason string) {
	if len(*g) >= 20 {
		return
	}
	if !LocalPath(path) {
		path = ""
	}
	item := Gap{path, reason}
	for _, prev := range *g {
		if prev == item {
			return
		}
	}
	*g = append(*g, item)
}

func (g *Gaps) Merge(other Gaps) {
	for _, item := range other {
		g.Add(item.Path, item.Reason)
	}
}

type Summary struct {
	ID    string `json:"id"`
	Path  string `json:"path"`
	Title string `json:"title"`
}
type Finding struct {
	ID         string     `json:"id"`
	Rule       string     `json:"rule"`
	Tool       string     `json:"tool"`
	Path       string     `json:"path"`
	Line       int        `json:"line"`
	Severity   string     `json:"severity"` // high, medium, low
	Title      string     `json:"title"`
	Detail     string     `json:"detail"`
	Fix        string     `json:"fix"`
	Prompt     string     `json:"prompt"`
	Preview    bool       `json:"preview,omitempty"`
	Confidence string     `json:"confidence"`
	Change     string     `json:"change,omitempty"`
	Check      string     `json:"check"`
	Evidence   []Evidence `json:"evidence,omitempty"`
	Decision   string     `json:"decision,omitempty"`
	Impact     *Impact    `json:"impact,omitempty"`
}

// Impact describes the observable effect and the limits of the evidence.
type Impact struct {
	Actor  string      `json:"actor"`
	Effect string      `json:"effect"`
	Hint   string      `json:"hint"`
	Rows   []AccessRow `json:"rows,omitempty"`
}

// AccessRow describes one explicit grant in a supported access list. Unknown
// means the corresponding field or baseline could not be established.
type AccessRow struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	Before string `json:"before"`
	After  string `json:"after"`
	Line   int    `json:"line"`
}
type Evidence struct {
	Kind string `json:"kind"`
	Line int    `json:"line"`
	Text string `json:"text"`
}
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl,omitempty"`
	Path    string `json:"path"`
}
type Status struct {
	Tool   string `json:"tool"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}
