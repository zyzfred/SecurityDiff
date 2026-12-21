package engines

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// A medium-size synthetic report keeps parser performance measurable without
// copying private tool output into the repository.
func BenchmarkParseSemgrep(b *testing.B) {
	var s strings.Builder
	s.WriteString(`{"results":[`)
	for n := 1; n <= 1000; n++ {
		if n > 1 {
			s.WriteByte(',')
		}
		fmt.Fprintf(&s, `{"check_id":"sample.rule","path":"src/main.py","start":{"line":%d},"extra":{"severity":"WARNING"}}`, n)
	}
	s.WriteString(`]}`)
	data := []byte(s.String())
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		r, err := Parse("semgrep", data)
		if err != nil || len(r.Findings) != 1000 {
			b.Fatal("invalid result")
		}
	}
}

func parseSample(t *testing.T, tool, input string) Result {
	t.Helper()
	r, err := Parse(tool, []byte(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Statuses) != 1 || r.Statuses[0].Tool != tool {
		t.Fatal("missing scanner status")
	}
	encoded, err := json.Marshal(r)
	if err != nil || strings.Contains(string(encoded), "PRIVATE_MARKER") {
		t.Fatal("raw engine output or sensitive location leaked")
	}
	return r
}

func TestSemgrepNormalized(t *testing.T) {
	r := parseSample(t, "semgrep", `{
        "results":[
            {"check_id":"sample.rule","path":"./src/service.py","start":{"line":8},"extra":{"severity":"ERROR","message":"PRIVATE_MARKER","lines":"PRIVATE_MARKER"}},
            {"check_id":"tls-python","path":"src/service.py","start":{"line":3},"extra":{"severity":"WARNING"}},
            {"check_id":"sample.rule","path":"./src/service.py","start":{"line":8},"extra":{"severity":"ERROR"}},
            {"check_id":"bad PRIVATE_MARKER","path":"src/other.py","start":{"line":1},"extra":{"severity":"INFO"}}
        ],
        "errors":[{"message":"PRIVATE_MARKER"}]
    }`)
	if len(r.Findings) != 3 || r.Statuses[0].State != "partial" {
		t.Fatal(r)
	}
	if r.Findings[0].Rule != "semgrep.finding" || r.Findings[0].Severity != "low" ||
		r.Findings[1].Rule != "semgrep.tls-python" || r.Findings[1].Severity != "medium" ||
		r.Findings[2].Severity != "high" || r.Findings[2].Path != "src/service.py" || r.Findings[2].Line != 8 {
		t.Fatal(r.Findings)
	}
	if a := parseSample(t, "semgrep", `{"results":[],"errors":[]}`); a.Statuses[0].State != "ok" {
		t.Fatal(a)
	}
}

func TestTrivyNormalized(t *testing.T) {
	r := parseSample(t, "trivy", `{
        "SchemaVersion":2,"ArtifactType":"filesystem","Results":[
            {"Target":"go.mod","Type":"gomod","Packages":[{"Name":"sample","Relationship":"root"}]},
            {"Target":"package-lock.json","Type":"npm","Packages":[
                {"Name":"@demo/sample","Version":"2.1.1+dev","Locations":[{"StartLine":45}],"Identifier":{"PURL":"pkg:npm/PRIVATE_MARKER@2.1.1"}}
            ], "Vulnerabilities":[{"VulnerabilityID":"CVE-2099-0020","PkgName":"@demo/sample","InstalledVersion":"2.1.1+dev","Severity":"HIGH","Title":"PRIVATE_MARKER","Description":"PRIVATE_MARKER"}]},
            {"Target":"server.ts","Class":"secret","Secrets":[{"RuleID":"test-id","Match":"PRIVATE_MARKER","Severity":"CRITICAL","Code":{"Lines":[{"Content":"PRIVATE_MARKER"}]},"StartLine":4}]},
            {"Target":"settings.yaml","Misconfigurations":[{"Status":"PASS","ID":"skipped"},{"Status":"FAIL","ID":"sample-1","Severity":"MEDIUM","CauseMetadata":{"StartLine":23}}]}
        ]
    }`)
	if r.Statuses[0].State != "ok" || len(r.Packages) != 1 || r.Packages[0].PURL != "pkg:npm/%40demo/sample@2.1.1%2Bdev" {
		t.Fatal(r)
	}
	if len(r.Findings) != 3 || r.Findings[0].Rule != "trivy.dependency.CVE-2099-0020" || r.Findings[0].Line != 45 ||
		r.Findings[1].Rule != "trivy.secret.test-id" || r.Findings[1].Severity != "high" || r.Findings[2].Line != 23 {
		t.Fatal(r.Findings)
	}
	if a := parseSample(t, "trivy", `{"SchemaVersion":2,"ArtifactType":"filesystem"}`); a.Statuses[0].State != "ok" {
		t.Fatal(a)
	}
}

func TestOpenSCAGraph(t *testing.T) {
	one := `{"language":"Java","vendor":"org.example","name":"library","version":"1.0.1","paths":["service/pom.xml/[sample:1]/[org.example:library:1.0.1]"],"vulnerabilities":[{"cve_id":"CVE-2099-0007","name":"PRIVATE_MARKER","security_level_id":4,"suggestion":"PRIVATE_MARKER"}]}`
	two := `{"language":"Python","paths":["web/requirements.txt"],"children":[{"name":"DEMO_pkg","version":"2!1.0","vulnerabilities":[{"id":"XMIRROR-2026-12345","description":"PRIVATE_MARKER","security_level_id":1}]}]}`
	build := func(a, b string) Result {
		return parseSample(t, "opensca", `{"task_info":{"tool_version":"v3.0.12"},"children":[`+a+","+b+`]}`)
	}
	r := build(one, two)
	if !reflect.DeepEqual(r, build(two, one)) {
		t.Fatal("nondeterministic graph order")
	}
	if len(r.Packages) != 2 || r.Packages[0].PURL != "pkg:maven/org.example/library@1.0.1" || r.Packages[1].PURL != "pkg:pypi/demo-pkg@2%211.0" {
		t.Fatal(r)
	}
	if r.Statuses[0].State != "ok" || len(r.Findings) != 2 || r.Findings[0].Path != "service/pom.xml" || r.Findings[0].Severity != "low" || r.Findings[1].Severity != "high" {
		t.Fatal(r.Findings)
	}
	if a := parseSample(t, "opensca", `{"task_info":{"error":"PRIVATE_MARKER"}}`); a.Statuses[0].State != "partial" {
		t.Fatal(a)
	}
}

func TestOpenSCADedupedManifests(t *testing.T) {
	r := parseSample(t, "opensca", `{"children":[{"name":"sample","version":"1.0.0","language":"JavaScript",
		"paths":["b/package.json/[sample:1.0.0]","a/package.json/[sample:1.0.0]","b/package.json/[app:1]/[sample:1.0.0]"],
		"vulnerabilities":[{"id":"CVE-2099-0007","security_level_id":2}]}]}`)
	if len(r.Packages) != 2 || len(r.Findings) != 2 || r.Findings[0].Path != "a/package.json" || r.Findings[1].Path != "b/package.json" {
		t.Fatal(r)
	}
}

func TestReportsFailClosed(t *testing.T) {
	for _, tt := range [][2]string{
		{"trivy", `{"results":[]}`}, {"semgrep", `{"Results":[]}`},
		{"trivy", `{"SchemaVersion":99,"Results":[]}`},
		{"opensca", `{}`}, {"opensca", `<html>PRIVATE_MARKER`}, {"opensca", `{"children":{}}`},
		{"semgrep", `{"results":[{}]}`}, {"semgrep", `{"results":"unexpected"}`},
		{"unknown", `{"results":[]}`},
	} {
		if _, err := Parse(tt[0], []byte(tt[1])); err == nil || strings.Contains(err.Error(), "PRIVATE_MARKER") {
			t.Fatalf("invalid report accepted for %s", tt[0])
		}
	}
	r := parseSample(t, "trivy", `{"Results":[
        {"Target":"../PRIVATE_MARKER","Secrets":[{}]},
        {"Target":"C:\\PRIVATE_MARKER","Secrets":[{}]},
        {"Target":"./src/library.go","Secrets":[{"RuleID":"PRIVATE_MARKER with spaces"}]},
        {"Target":"valid/package.json","Packages":[{"Name":"bad/../PRIVATE_MARKER","Version":"2.0.0"},{"Name":"ok","Version":"https://PRIVATE_MARKER"}]}
    ]}`)
	if r.Statuses[0].State != "partial" || len(r.Findings) != 1 || r.Findings[0].Rule != "trivy.secret.candidate" || len(r.Packages) != 0 {
		t.Fatal(r)
	}
}

func TestRejectLocationsOutsideSnapshot(t *testing.T) {
	r := parseSample(t, "semgrep", `{"results":[{"check_id":"test","path":"input/outside.py"},{"check_id":"test","path":"input/selected.py"}]}`)
	r.restrict("semgrep", map[string]bool{"selected.py": true})
	if r.Statuses[0].State != "partial" || len(r.Findings) != 1 || r.Findings[0].Path != "selected.py" {
		t.Fatal(r)
	}
}
