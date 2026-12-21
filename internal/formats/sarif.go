// Package formats projects sanitized reports onto interoperable, offline JSON
// formats. Neither exporter opens a repository file or invokes an external tool.
package formats

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"securitydiff/internal/core"
)

const sarifSchema = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

type object = map[string]any

// Keep hot objects strongly typed. A report can contain thousands of results,
// each with a single physical location but no copy of the source file.
type message struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string  `json:"id"`
	ShortDescription message `json:"shortDescription"`
}

type sarifResult struct {
	RuleID    string  `json:"ruleId"`
	RuleIndex int     `json:"ruleIndex"`
	Level     string  `json:"level"`
	Message   message `json:"message"`
	Locations [1]struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int `json:"startLine"`
			} `json:"region"`
		} `json:"physicalLocation"`
	} `json:"locations"`
	Fingerprints struct {
		ID string `json:"securityDiff/v1"`
	} `json:"fingerprints"`
	PartialFingerprints struct {
		RuleFile string `json:"securityDiffRuleFile/v1"`
	} `json:"partialFingerprints"`
	Properties struct {
		Engine     string `json:"engine"`
		Confidence string `json:"confidence,omitempty"`
		Change     string `json:"change,omitempty"`
	} `json:"properties"`
}

var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,191}$`)

func label(s, fallback string) string {
	if !identifier.MatchString(s) || !core.LocalPath(s) {
		return fallback
	}
	return s
}

func scope(r core.Report) string {
	switch r.Scope {
	case "workspace", "staged", "project", "turn", "demo", "range":
		return r.Scope
	}
	return "unspecified"
}

// Details include diagnostic output in some importers. Export only the
// normalized status, even when a scanner failed to start.
func coverage(r core.Report) []string {
	var gaps []string
	for _, status := range r.Statuses {
		state := status.State
		switch state {
		case "ok":
			continue
		case "partial", "unavailable", "error":
		default:
			state = "unknown"
		}
		gaps = append(gaps, label(status.Tool, "scanner")+" "+state)
	}
	if r.Skipped > 0 {
		gaps = append(gaps, fmt.Sprintf("%d skipped", r.Skipped))
	}
	if r.Partial && len(gaps) == 0 {
		gaps = append(gaps, "partial analysis")
	}
	slices.Sort(gaps)
	return slices.Compact(gaps)
}

func level(severity string) string {
	switch severity {
	case "critical", "high":
		return "error"
	case "low", "info":
		return "note"
	default:
		return "warning"
	}
}

// Title and Fix are trusted templates from core, not arbitrary scanner messages.
// Exclude path-like, credential-like and multiline values as defense in depth.
func prose(s string) string {
	s = strings.TrimSpace(s)
	if strings.ContainsAny(s, "/\\{}") || !core.LocalPath(strings.ReplaceAll(s, ":", " ")) {
		return ""
	}
	return s
}

// SARIF exports the current findings only. A successful invocation refers to
// the aggregator, not to the completeness of individual analysis engines.
func SARIF(r core.Report) ([]byte, error) {
	findings := make([]*core.Finding, len(r.Findings))
	for i := range r.Findings {
		findings[i] = &r.Findings[i]
	}
	slices.SortFunc(findings, func(a, b *core.Finding) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.Tool, b.Tool), cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.ID, b.ID),
			cmp.Compare(a.Severity, b.Severity), cmp.Compare(a.Title, b.Title), cmp.Compare(a.Fix, b.Fix))
	})

	rules := []sarifRule{}
	indices := make(map[string]int)
	results := make([]sarifResult, len(findings))
	for i, f := range findings {
		// Do not guess a file or anchor an issue to an unrelated line on import.
		if !core.LocalPath(f.Path) || f.Line < 1 {
			return nil, fmt.Errorf("SARIF finding %d has no safe relative location", i+1)
		}
		tool := label(f.Tool, "security-diff")
		rule := label(f.Rule, tool+".unclassified")
		title := prose(f.Title)
		if title == "" {
			title = "Review security finding " + rule
		}
		index, exists := indices[rule]
		if !exists {
			index = len(rules)
			indices[rule] = index
			rules = append(rules, sarifRule{ID: rule, ShortDescription: message{title}})
		} else if rules[index].ShortDescription.Text != title {
			// A remembered policy can give the same rule a different title.
			rules[index].ShortDescription.Text = rule
		}
		result := &results[i]
		result.RuleID, result.RuleIndex, result.Level = rule, index, level(f.Severity)
		result.Message.Text = title
		if fix := prose(f.Fix); fix != "" {
			result.Message.Text += " · " + fix
		}
		identity := f.ID
		if identity == "" {
			identity = "line:" + strconv.Itoa(f.Line)
		}
		location := &result.Locations[0].PhysicalLocation
		location.ArtifactLocation.URI = (&url.URL{Path: f.Path}).EscapedPath()
		location.Region.StartLine = f.Line
		result.Fingerprints.ID = core.Hash(tool, rule, f.Path, identity)
		result.PartialFingerprints.RuleFile = core.Hash(tool, rule, f.Path)
		result.Properties.Engine = tool
		switch f.Confidence {
		case "config", "review", "pattern", "engine", "version":
			result.Properties.Confidence = f.Confidence
		}
		switch f.Change {
		case "added", "removed", "expanded", "changed", "observed":
			result.Properties.Change = f.Change
		}
	}

	gaps := coverage(r)
	invocation := object{"executionSuccessful": true}
	if len(gaps) > 0 {
		invocation["toolExecutionNotifications"] = []object{{
			"level":   "warning",
			"message": object{"text": "Incomplete coverage · " + strings.Join(gaps, ", ")},
		}}
	}
	return json.Marshal(object{
		"$schema": sarifSchema, "version": "2.1.0",
		"runs": []object{{
			"tool":        object{"driver": object{"name": "Security Diff", "fullName": "Tiny432 · 代码安全差异", "semanticVersion": core.Version, "rules": rules}},
			"invocations": []object{invocation},
			"results":     results,
			"properties":  object{"scope": scope(r), "files": r.Files, "skipped": r.Skipped, "partial": len(gaps) > 0},
		}},
	})
}
