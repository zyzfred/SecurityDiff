package core

import (
	"fmt"
	"strings"
	"testing"
)

func TestGapsAreBoundedAndPrivate(t *testing.T) {
	var list Gaps
	list.Add("../file", "路径受限")
	list.Add("sk-"+strings.Repeat("x", 27)+".ts", "路径受限")
	if len(list) != 1 || list[0].Path != "" {
		t.Fatal("untrusted path retained")
	}
	for i := range 40 {
		list.Add(fmt.Sprintf("files/%d.js", i), "大小受限")
	}
	if len(list) != 20 {
		t.Fatal("missing limit", len(list))
	}
}

func TestPortablePaths(t *testing.T) {
	for _, p := range []string{"app/文件.tsx", "src/user [x].ts", "@pkg/name", "src/components/a.b"} {
		if !LocalPath(p) {
			t.Error(p)
		}
	}
	for _, p := range []string{"../foo", "app/../file", "/abs", "./secret", "C:/Users/a", "bad\nfile", "bad\u202efile", "a\\file", "file\u2066.txt", strings.Repeat("x", 500), "xoxb-" + strings.Repeat("x", 23)} {
		if LocalPath(p) {
			t.Errorf("not rejected: %q", p)
		}
	}
	if PromptPath("app/b.tsx") != "app/b.tsx" || PromptPath("unsafe;run.go") == "unsafe;run.go" {
		t.Fatal("prompt locator")
	}
	if Hash("a", "bc") == Hash("ab", "c") || len(Hash("item")) != 24 {
		t.Fatal("hash framing")
	}
}
func TestCoordinates(t *testing.T) {
	if PackageURL("npm", "@org/pkg", "1.0.0+build") != "pkg:npm/%40org/pkg@1.0.0%2Bbuild" {
		t.Fatal("wrong purl")
	}
	for _, p := range []string{"git://host/repo", "../app", "https://user:pass@example.invalid/pkg", "name?x=1", ""} {
		if ValidPackage(p, "1.0") || PackageURL("generic", p, "1.0") != "" {
			t.Fatal(p)
		}
	}
}
