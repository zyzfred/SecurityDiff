package render

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"securitydiff/internal/core"
	"securitydiff/internal/review"
)

func TestCSPAndEscaping(t *testing.T) {
	r := review.Demo()
	r.Root = "/private/sensitive/name"
	r.ReportPath = "/private/sensitive/path"
	r.Packages = []core.Package{{Name: "sample-package-private"}}
	r.Findings[0].Title = "</script><b>not markup</b>"
	page, e := HTML(r)
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{"private/sensitive", "sample-package-private", "<b>not markup", "@STYLE@", "@DATA@", "@JSHASH@", "@SCRIPT@"} {
		if bytes.Contains(page, []byte(s)) {
			t.Error(s)
		}
	}
	for _, tag := range []string{"script", "style"} {
		m := regexp.MustCompile("(?s)<" + tag + ">(.*?)</" + tag + ">").FindSubmatch(page)
		if len(m) < 2 || !strings.Contains(string(page), "sha256-"+hash(string(m[1]))) {
			t.Fatal("missing content policy", tag)
		}
	}
	if !bytes.Contains(page, []byte("connect-src 'none'")) || bytes.Contains(page, []byte("<script src=")) {
		t.Fatal("external resources")
	}
}
