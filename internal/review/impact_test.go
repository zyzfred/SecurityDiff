package review

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"securitydiff/internal/core"
	"securitydiff/internal/engines"
	"securitydiff/internal/gitdiff"
)

const (
	membersOnly        = `{"preview":["member"],"download":["member"]}`
	previewOnly        = `{"preview":["member","link"],"download":["member"]}`
	previewAndDownload = `{"preview":["member","link"],"download":["member","link"]}`
)

func accessResult(t *testing.T, before, after string, memory string) core.Finding {
	t.Helper()
	x := gitdiff.File{Path: "gallery/access.json", After: []byte(after)}
	if before != "" {
		x.Before = []byte(before)
	}
	o := compare(x, nil, memory)
	if len(o.matches) != 1 || o.matches[0].Rule != sharing || o.matches[0].Impact == nil {
		t.Fatalf("expected one access finding, got %+v", o.matches)
	}
	return o.matches[0]
}

func TestAccessImpactContract(t *testing.T) {
	r := Demo()
	f := r.Findings[0]
	if core.Version != "0.3.0" || f.ID != core.Hash("gallery/access.json", sharing, "link") {
		t.Fatal(core.Version, f.ID)
	}
	if f.Impact == nil || f.Impact.Actor != "持链接的非成员" || f.Impact.Effect != "持链接的非成员可下载原件" || !strings.Contains(f.Impact.Hint, "服务端") {
		t.Fatal(f.Impact)
	}
	rows := []core.AccessRow{
		{Key: "preview", Label: "预览样片", Before: "deny", After: "allow", Line: 2},
		{Key: "download", Label: "下载原件", Before: "deny", After: "allow", Line: 3},
	}
	if !reflect.DeepEqual(f.Impact.Rows, rows) {
		t.Fatal(f.Impact.Rows)
	}
	encoded, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"impact", "actor", "effect", "hint", "rows", "key", "label", "before", "after", "line"} {
		if !strings.Contains(string(encoded), `"`+field+`":`) {
			t.Fatal("missing JSON property", field)
		}
	}
	var round core.Finding
	if json.Unmarshal(encoded, &round) != nil || !reflect.DeepEqual(f, round) {
		t.Fatal("impact roundtrip")
	}
}

func TestAccessGrantTransitions(t *testing.T) {
	cases := []struct {
		name, before, after, previewWas, downloadWas string
		previewLine, downloadLine                    int
	}{
		{"one line", membersOnly, previewAndDownload, "deny", "deny", 1, 1},
		{"first exposure", previewOnly, previewAndDownload, "allow", "deny", 1, 1},
		{"new file", "", previewAndDownload, "unknown", "unknown", 1, 1},
		{"missing field", `{"preview":["member"]}`, previewAndDownload, "deny", "unknown", 1, 1},
		{"empty list", `{"preview":[],"download":[]}`, previewAndDownload, "deny", "deny", 1, 1},
		{"unknown role", `{"preview":["member"],"download":["PRIVATE_MARKER"]}`, previewAndDownload, "deny", "unknown", 1, 1},
		{"escaped keys", membersOnly, `{"pre\u0076iew":["link"],"down\u006coad":["member","link"]}`, "deny", "deny", 1, 1},
		{"unrelated nested key", previewOnly, "{\n\"nested\":{\"download\":[\"member\"],\"preview\":[]},\n\"download\":[\"member\",\"link\"],\n\"preview\":[\"member\",\"link\"]\n}", "allow", "deny", 4, 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := accessResult(t, tc.before, tc.after, "")
			r := f.Impact.Rows
			if !f.Preview || len(r) != 2 || r[0].Before != tc.previewWas || r[1].Before != tc.downloadWas ||
				r[0].After != "allow" || r[1].After != "allow" || r[0].Line != tc.previewLine || r[1].Line != tc.downloadLine || f.Line != tc.downloadLine {
				t.Fatal(f, r)
			}
			if tc.downloadWas == "unknown" && f.Change == "expanded" {
				t.Fatal("claimed an expansion without a known prior state")
			}
			data, _ := json.Marshal(f)
			if strings.Contains(string(data), "PRIVATE_MARKER") {
				t.Fatal("unknown role exposed")
			}
		})
	}
	f := accessResult(t, membersOnly, `{"download":["member","link"]}`, "")
	if f.Preview || len(f.Impact.Rows) != 1 || f.Impact.Rows[0].Key != "download" || strings.Contains(f.Detail, "同时允许预览") {
		t.Fatal("invented preview permission", f)
	}
}

func TestNoAddedDownloadRight(t *testing.T) {
	for _, sample := range [][2]string{
		{membersOnly, previewOnly},
		{previewAndDownload, previewOnly},
		{previewAndDownload, membersOnly},
		{previewAndDownload, `{"download":["link","member"],"preview":["link","member"]}`},
		{membersOnly, `{"preview":["link","member"],"download":["member"],"other":{"download":["link"]}}`},
		{membersOnly, `{"preview":["member"],"download":["link"],"download":["member"]}`},
		{membersOnly, `{"preview":["link"],"download":null}`},
		{membersOnly, `{"preview":true,"download":false}`},
	} {
		out := compare(gitdiff.File{Path: "gallery/access.json", Before: []byte(sample[0]), After: []byte(sample[1])}, nil, "")
		if len(out.matches) > 0 {
			t.Fatal(sample, out.matches)
		}
	}
}

func TestAccessMemoryAppliesToCurrentStateOnly(t *testing.T) {
	f := accessResult(t, previewOnly, previewAndDownload, "both")
	if f.Severity != "low" || f.Decision != "both" {
		t.Fatal(f)
	}
	f = accessResult(t, previewAndDownload, "\n"+previewAndDownload, "preview")
	if f.Impact.Rows[1].Before != "allow" || f.Impact.Rows[1].After != "allow" || f.Change != "observed" {
		t.Fatal(f)
	}
	x := gitdiff.File{Path: "gallery/access.json", Before: []byte(previewAndDownload), After: []byte(previewOnly)}
	if o := compare(x, nil, "preview"); len(o.matches) != 0 {
		t.Fatal("download already withdrawn", o)
	}
}

func TestLegacyEnrichment(t *testing.T) {
	orig := Demo()
	old := Demo()
	old.Findings[0].Impact = nil
	Enrich(&old)
	Enrich(&old)
	if !reflect.DeepEqual(orig, old) {
		t.Fatal("upgrading an old report changed facts or ID", old)
	}
	for _, mode := range []string{"short", "bad", "empty", "twice"} {
		r := Demo()
		f := &r.Findings[0]
		f.Impact = nil
		switch mode {
		case "short":
			f.Evidence = f.Evidence[:3]
		case "bad":
			f.Evidence[1].Text = "PRIVATE_MARKER"
		case "empty":
			f.Evidence[0].Text = `"preview": []`
		case "twice":
			f.Evidence[1] = f.Evidence[0]
		}
		Enrich(&r)
		if f.Impact == nil || len(f.Impact.Rows) != 0 || strings.Contains(f.Impact.Effect, "可下载") || strings.Contains(f.Impact.Hint, "PRIVATE_MARKER") {
			t.Fatal(mode, f.Impact)
		}
	}
	Enrich(nil)
}

func TestImpactCoverage(t *testing.T) {
	var r core.Report
	for key := range catalog {
		r.Findings = append(r.Findings, core.Finding{Rule: key})
	}
	merge(&r, engines.Result{Findings: []engines.Finding{
		{Rule: "trivy.secret.test", Tool: "trivy", Path: "sample.ts", Line: 2, Severity: "high"},
		{Rule: "semgrep.sql-python", Tool: "semgrep", Path: "sample.py", Line: 3, Severity: "high"},
		{Rule: "opensca.dependency.CVE-2099-0001", Tool: "opensca", Path: "pom.xml", Line: 1, Severity: "medium"},
		{Rule: "trivy.config.example", Tool: "trivy", Path: "file.yml", Line: 1, Severity: "low"},
		{Rule: "semgrep.unknown.check", Tool: "semgrep", Path: "source.ts", Line: 1, Severity: "low"},
	}})
	Enrich(&r)
	if len(r.Findings) != len(catalog)+5 {
		t.Fatal("missing external results")
	}
	for _, f := range r.Findings {
		i := f.Impact
		if i == nil || i.Actor == "" || i.Effect == "" || i.Hint == "" || utf8.RuneCountInString(i.Effect) > 32 || len(i.Rows) > 0 {
			t.Fatal(f.Rule, i)
		}
		if strings.Contains(i.Effect, "已泄露") || strings.Contains(i.Effect, "已下载") || strings.Contains(i.Effect, "付费") {
			t.Fatal(f.Rule, i)
		}
	}
}

func TestDecisionPromptsNeverEchoUntrustedFields(t *testing.T) {
	f := Demo().Findings[0]
	f.Title, f.Detail, f.Fix, f.Check = "PRIVATE_MARKER", "PRIVATE_MARKER", "PRIVATE_MARKER", "PRIVATE_MARKER"
	f.Evidence[0].Text = "PRIVATE_MARKER"
	f.Impact.Hint = "PRIVATE_MARKER"
	preview := Draft(f, "preview", true)
	for _, fragment := range []string{"仅预览", "保留分享链接预览", "原件下载限制", "服务端", "无法下载原件", "回归测试"} {
		if !strings.Contains(preview, fragment) {
			t.Fatal(fragment, preview)
		}
	}
	both := Draft(f, "both", true)
	if !strings.Contains(both, "预览和下载") || !strings.Contains(both, "失效链接") || strings.Contains(both, "无法下载原件") {
		t.Fatal(both)
	}
	if strings.Contains(Draft(f, "preview", false), "回归测试") || Draft(f, "both", false) != "" || Draft(f, "skip", true) != "" {
		t.Fatal("unexpected follow-up")
	}
	f.Preview = false
	f.Rule = "unknown.PRIVATE_MARKER"
	f.ID = "PRIVATE_MARKER"
	if strings.Contains(preview+both+Draft(f, "fix", true), "PRIVATE_MARKER") {
		t.Fatal("cached text entered prompt")
	}
}
