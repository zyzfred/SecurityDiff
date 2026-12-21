package core

import (
	"strings"
	"testing"
)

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
