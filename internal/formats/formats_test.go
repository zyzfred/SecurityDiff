package formats

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"

	"securitydiff/internal/core"
)

const (
	created   = "2026-01-02T07:04:05.123+04:00"
	purl      = "pkg:npm/%40sample/library@1.2.3%2Btest"
	sensitive = "PRIVATE_FIXTURE_MUST_NOT_EXPORT"
)

func fixture() core.Report {
	return core.Report{
		Created: created, Scope: "turn", Files: 3, Skipped: 1, Partial: true,
		ID: sensitive, Root: "/tmp/" + sensitive, ReportPath: "/tmp/report.json",
		Statuses: []core.Status{
			{Tool: "trivy", State: "unavailable", Detail: sensitive},
			{Tool: "opensca", State: "partial", Detail: sensitive},
			{Tool: "semgrep", State: "ok"},
		},
		Findings: []core.Finding{
			{ID: "a", Tool: "security-diff", Rule: "SD.AUTH.001", Severity: "high", Confidence: "review", Change: "removed",
				Title: "权限检查减少", Fix: "确认权限边界", Path: "src/预览 50%#?.ts", Line: 5,
				Prompt: sensitive, Detail: sensitive, Check: sensitive, Decision: sensitive,
				Evidence: []core.Evidence{{Kind: "source", Text: sensitive}}},
			{ID: "b", Rule: "SD.AUTH.001", Severity: "medium", Title: "权限检查需确认", Path: "src/预览 50%#?.ts", Line: 9},
			{ID: "c", Tool: "semgrep", Rule: "semgrep.test", Severity: "low", Title: "建议复查", Path: "a.py", Line: 1},
		},
		Resolved: []core.Summary{{Title: sensitive}},
		Packages: []core.Package{
			{Name: "@sample/library", Version: "1.2.3+test", Path: "z/package-lock.json", PURL: purl},
			{Name: "simple", Path: "requirements.txt"},
			{Name: "@sample/library", Version: "1.2.3+test", Path: "a/package-lock.json", PURL: purl},
			{Name: "@sample/library", Version: "1.2.3+test", Path: "a/package-lock.json", PURL: purl},
		},
	}
}

type exportFunc func(core.Report) ([]byte, error)

func exported(t *testing.T, export exportFunc, r core.Report) []byte {
	t.Helper()
	raw, err := export(r)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(raw) || bytes.Contains(raw, []byte(sensitive)) || bytes.Contains(raw, []byte("/tmp/")) {
		t.Fatal("malformed JSON or sensitive content in exported metadata")
	}
	return raw
}

type reportRun struct {
	Tool struct {
		Driver struct{ Rules []struct{ ID string } }
	}
	Results []struct {
		RuleID, Level string
		RuleIndex     int
		Message       struct{ Text string }
		Locations     []struct {
			PhysicalLocation struct {
				ArtifactLocation struct{ URI string }
				Region           struct{ StartLine int }
			}
		}
		Fingerprints map[string]string
	}
	Invocations []struct {
		ToolExecutionNotifications []struct{ Message struct{ Text string } }
	}
	Properties struct {
		Scope   string
		Partial bool
	}
}

func readSARIF(t *testing.T, r core.Report) reportRun {
	t.Helper()
	var d struct {
		Version string
		Runs    []reportRun
	}
	if err := json.Unmarshal(exported(t, SARIF, r), &d); err != nil || d.Version != "2.1.0" || len(d.Runs) != 1 {
		t.Fatal("invalid SARIF structure")
	}
	return d.Runs[0]
}

func TestSARIF(t *testing.T) {
	r := fixture()
	run := readSARIF(t, r)
	if len(run.Results) != 3 || len(run.Tool.Driver.Rules) != 2 || run.Properties.Scope != "turn" || !run.Properties.Partial {
		t.Fatal("incorrect result, rule or coverage data")
	}
	gaps := run.Invocations[0].ToolExecutionNotifications[0].Message.Text
	if !strings.Contains(gaps, "trivy unavailable") || !strings.Contains(gaps, "opensca partial") || !strings.Contains(gaps, "1 skipped") || strings.Contains(gaps, "semgrep") {
		t.Fatal("unexpected coverage notice")
	}
	seen := map[string]bool{}
	for i, finding := range run.Results {
		if run.Tool.Driver.Rules[finding.RuleIndex].ID != finding.RuleID || finding.Level != []string{"note", "error", "warning"}[i] {
			t.Fatal("inconsistent rule reference or severity")
		}
		loc := finding.Locations[0].PhysicalLocation
		parsed, err := url.Parse(loc.ArtifactLocation.URI)
		want := r.Findings[[]int{2, 0, 1}[i]]
		if err != nil || parsed.IsAbs() || parsed.Path != want.Path || loc.Region.StartLine != want.Line {
			t.Fatal("unexpected SARIF artifact or region")
		}
		key := finding.Fingerprints["securityDiff/v1"]
		if key == "" || seen[key] || !strings.Contains(finding.Message.Text, want.Title) {
			t.Fatal("missing message or unstable identity")
		}
		seen[key] = true
	}
	r.Findings[0].Line++
	moved := readSARIF(t, r)
	if moved.Results[1].Fingerprints["securityDiff/v1"] != run.Results[1].Fingerprints["securityDiff/v1"] {
		t.Error("moving a finding with a stable ID changed its fingerprint")
	}
}

func TestSPDX(t *testing.T) {
	var d struct {
		SPDXVersion, SPDXID, DataLicense, DocumentNamespace, Comment string
		CreationInfo                                                 struct{ Created string }
		Packages                                                     []struct {
			Name, SourceInfo, SPDXID, VersionInfo, DownloadLocation, LicenseConcluded string
			FilesAnalyzed                                                             *bool
			ExternalRefs                                                              []struct{ ReferenceCategory, ReferenceType, ReferenceLocator string }
		}
		Relationships []struct{ SPDXElementID, RelationshipType, RelatedSPDXElement string }
	}
	if err := json.Unmarshal(exported(t, SPDX, fixture()), &d); err != nil {
		t.Fatal(err)
	}
	if d.SPDXVersion != "SPDX-2.3" || d.DataLicense != "CC0-1.0" || d.SPDXID != "SPDXRef-DOCUMENT" ||
		!strings.HasPrefix(d.DocumentNamespace, "urn:uuid:") || d.CreationInfo.Created != "2026-01-02T03:04:05Z" ||
		!strings.Contains(d.Comment, "turn") || !strings.Contains(d.Comment, "trivy unavailable") {
		t.Fatal("incomplete SPDX document metadata")
	}
	if len(d.Packages) != 2 || len(d.Relationships) != 2 || d.Packages[0].SPDXID == d.Packages[1].SPDXID {
		t.Fatal("package grouping or identities are incorrect")
	}
	for i, p := range d.Packages {
		rel := d.Relationships[i]
		if rel.RelationshipType != "DESCRIBES" || rel.SPDXElementID != d.SPDXID || rel.RelatedSPDXElement != p.SPDXID {
			t.Fatal("missing or fabricated package link")
		}
		if p.FilesAnalyzed == nil || *p.FilesAnalyzed || p.DownloadLocation != "NOASSERTION" || p.LicenseConcluded != "NOASSERTION" {
			t.Fatal("unsupported package assertion")
		}
	}
	p := d.Packages[0]
	ref := p.ExternalRefs[0]
	if ref.ReferenceType != "purl" || ref.ReferenceLocator != purl || ref.ReferenceCategory != "PACKAGE-MANAGER" ||
		p.SourceInfo != "Observed in a/package-lock.json, z/package-lock.json" || p.VersionInfo != "1.2.3+test" ||
		len(d.Packages[1].ExternalRefs) != 0 || d.Packages[1].VersionInfo != "" {
		t.Fatal("incorrect package metadata")
	}
	r := fixture()
	r.Packages[1].Version = "2.0.0"
	if bytes.Contains(exported(t, SPDX, r), []byte(d.DocumentNamespace)) {
		t.Fatal("different document reused the namespace")
	}
}

func TestDeterministicAndPrivate(t *testing.T) {
	for _, export := range []exportFunc{SARIF, SPDX} {
		r := fixture()
		raw := exported(t, export, r)
		slices.Reverse(r.Findings)
		slices.Reverse(r.Packages)
		slices.Reverse(r.Statuses)
		r.ElapsedMS, r.Root = 9001, "/somewhere/else"
		if !bytes.Equal(raw, exported(t, export, r)) {
			t.Fatal("report order or local metadata changed the export")
		}
	}
	for _, path := range []string{"", "../secret.go", "/tmp/secret.go", "C:\\secret.go", "x/../a.py", "file:///secret.py", "x\n.py"} {
		r := fixture()
		r.Findings[0].Path = path
		if raw, err := SARIF(r); err == nil || raw != nil {
			t.Error("invalid finding location accepted")
		}
	}
	r := fixture()
	r.Findings[0].Line = 0
	if _, err := SARIF(r); err == nil {
		t.Error("invalid line accepted")
	}
	r.Created = sensitive
	if _, err := SPDX(r); err == nil || strings.Contains(err.Error(), sensitive) {
		t.Error("invalid timestamp not rejected safely")
	}
	r = fixture()
	r.Packages = []core.Package{
		{Name: "/tmp/" + sensitive},
		{Name: "demo", Version: "/tmp/" + sensitive, PURL: "pkg:npm/demo?token=" + sensitive, Path: "/tmp/" + sensitive},
	}
	if !bytes.Contains(exported(t, SPDX, r), []byte("Omitted 4")) {
		t.Fatal("unsafe package metadata omission went unreported")
	}
}

func TestReportBoundary(t *testing.T) {
	r := core.Report{Created: created, Scope: "/tmp/" + sensitive, Statuses: []core.Status{{Tool: "/tmp/" + sensitive, State: sensitive}}}
	r.Findings = []core.Finding{{Title: "/tmp/" + sensitive, Path: "main.py", Rule: "/tmp/" + sensitive, Line: 1}}
	run := readSARIF(t, r)
	if run.Properties.Scope != "unspecified" || !run.Properties.Partial || run.Results[0].RuleID != "security-diff.unclassified" {
		t.Fatal("unsafe labels not filtered")
	}
	for _, v := range []string{"pkg:npm/lib@0.0.1?registry=local", "pkg:golang/lib@0.0.1#src", "pkg:npm/%2Ftmp@0.0.1", "pkg:nuget/lib@0.0.2", "pkg:npm/other@0.0.1"} {
		if validPURL(v, "lib", "0.0.1") {
			t.Error("invalid or unsupported PURL accepted")
		}
	}
	if !validPURL("pkg:pypi/lib@1%212.3", "lib", "1!2.3") {
		t.Error("valid epoch version rejected")
	}
}

// Optional integration check, so normal builds and tests stay network-free.
func TestOfficialSchemas(t *testing.T) {
	dir := os.Getenv("SECURITY_DIFF_SCHEMA_DIR")
	if dir == "" {
		t.Skip("set SECURITY_DIFF_SCHEMA_DIR to a local copy of the pinned schemas")
	}
	var samples []json.RawMessage
	for _, r := range []core.Report{fixture(), {Created: created}, {Created: created, Partial: true}} {
		samples = append(samples, exported(t, SARIF, r), exported(t, SPDX, r))
	}
	raw, err := json.Marshal(samples)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "python3", "testdata/validate.py", dir)
	cmd.Stdin = bytes.NewReader(raw)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("schema validation failed (%v): %s", err, out)
	}
}

// Measure the export cost independently of the Git and scanner backends.
func BenchmarkExport(b *testing.B) {
	r := core.Report{Scope: "workspace", Created: created, Files: 1000}
	for i := range r.Files {
		id := strconv.Itoa(i)
		r.Findings = append(r.Findings, core.Finding{
			Tool: "security-diff", Rule: "SD.AUTH.001", ID: id, Path: "src/file" + id + ".py",
			Title: "权限检查减少", Fix: "确认权限边界", Severity: "high", Line: 1,
		})
		r.Packages = append(r.Packages, core.Package{
			Name: "library-" + id, Version: "1.0", PURL: "pkg:pypi/library-" + id + "@1.0", Path: "requirements.txt",
		})
	}
	for _, export := range []struct {
		name string
		fn   exportFunc
	}{{"SARIF", SARIF}, {"SPDX", SPDX}} {
		b.Run(export.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := export.fn(r); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
