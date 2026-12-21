package engines

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func sample(t *testing.T, root, name, content string) string {
	t.Helper()
	file := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestTrustedPathsAndIsolation(t *testing.T) {
	root := t.TempDir()
	repo, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.OpenRoot(repo)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	p := sample(t, root, "internal/test.py", "pass")
	sample(t, root, ".semgrepignore", "internal")
	sample(t, root, "pom.xml", "<project><repositories/></project>")
	sample(t, root, "bad.py", string([]byte{'a', 0, 'b'}))
	t.Setenv("SECURITY_DIFF_SEMGREP", p)
	if findBinary(repo, "semgrep") != "" {
		t.Fatal("accepted workspace executable")
	}
	paths := []string{"internal/test.py", "internal/test.py", ".semgrepignore", "../file.py", "bad.py"}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(p, filepath.Join(root, "link.py")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Dir(p), filepath.Join(root, "s")); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, "link.py", "s/test.py")
	}
	read := func(p string) ([]byte, bool) { return readInput(src, p) }
	sel, partial, err := snapshot(t.Context(), read, t.TempDir(), "semgrep", paths)
	if err != nil || !partial || len(sel) != 1 || !sel["internal/test.py"] {
		t.Fatalf("snapshot %v %t %v", sel, partial, err)
	}
	sel, partial, err = snapshot(t.Context(), read, t.TempDir(), "opensca", []string{"pom.xml"})
	if err != nil || !partial || len(sel) != 0 {
		t.Fatal("project repositories were not excluded")
	}
	t.Setenv("SEMGREP_APP_TOKEN", "PRIVATE_MARKER")
	t.Setenv("TRIVY_SERVER", "PRIVATE_MARKER")
	if strings.Contains(strings.Join(isolatedEnv("trivy", root, "/usr/local/bin/trivy"), "|"), "PRIVATE_MARKER") {
		t.Fatal("unsafe inherited environment")
	}
}

func TestMissingAndCancelled(t *testing.T) {
	root := t.TempDir()
	for _, key := range []string{"SEMGREP", "TRIVY", "OPENSCA"} {
		t.Setenv("SECURITY_DIFF_"+key, "")
	}
	r := Run(t.Context(), root, nil, []string{"Opensca", "trivy", "semgrep", "semgrep", "invalid"})
	if len(r.Statuses) != 4 || r.Statuses[0].Tool != "opensca" || r.Statuses[3].Tool != "unknown" {
		t.Fatal(r)
	}
	for _, s := range r.Statuses {
		if s.State != "unavailable" {
			t.Fatal(s)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if r := Run(ctx, root, nil, []string{"trivy"}); r.Statuses[0].State != "error" {
		t.Fatal(r)
	}
}

func TestOfflineArguments(t *testing.T) {
	root, tmp := t.TempDir(), t.TempDir()
	t.Setenv("SECURITY_DIFF_TRIVY_CACHE", "")
	args, note := trivyArgs(root, tmp)
	if note == "" || !slices.Contains(args, "secret") {
		t.Fatal(args)
	}
	for _, flag := range []string{"--offline-scan", "--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--skip-version-check", "--disable-telemetry", "--config=", "--secret-config=", "--ignorefile="} {
		if !slices.Contains(args, flag) {
			t.Fatal(flag)
		}
	}
	t.Setenv("SECURITY_DIFF_OPENSCA_DB", "")
	_, note, err := openSCAArgs(root, tmp)
	if err != nil || note == "" {
		t.Fatal(err)
	}
	config, err := os.ReadFile(filepath.Join(tmp, "offline.json"))
	if err != nil || strings.Count(string(config), "offline://disabled") != 3 || !strings.Contains(string(config), `"dynamic":false`) {
		t.Fatal("invalid offline configuration")
	}
	args, err = semgrepArgs(tmp)
	if err != nil || !slices.Contains(args, "--metrics=off") || !slices.Contains(args, "--disable-version-check") || !slices.Contains(args, "rules.yaml") {
		t.Fatal(args, err)
	}
}

func TestRealOfflineTools(t *testing.T) {
	if os.Getenv("SECURITY_DIFF_TEST_ENGINES") != "1" {
		t.Skip("set SECURITY_DIFF_TEST_ENGINES=1 with pre-provisioned binaries and Trivy cache")
	}
	root := t.TempDir()
	t.Setenv("SECURITY_DIFF_OPENSCA_DB", sample(t, t.TempDir(), "db.json", `[
        {"language":"python","product":"sd-example-library","version":"[1.0.0,1.1.0)","name":"SYNTHETIC","id":"TEST-0001","cve_id":"CVE-2099-0001","security_level_id":1}
    ]`))
	sample(t, root, "app/network.py", "import requests\nrequests.get(endpoint,verify=False)\n")
	sample(t, root, "requirements.txt", "sd-example-library==1.0.1\n")
	sample(t, root, "fake.pem", "-----BEGIN "+"PRIVATE KEY-----\n"+strings.Repeat("SYNTHETIC", 9)+"\n-----END "+"PRIVATE KEY-----\n")
	sample(t, root, ".semgrepignore", "app/")
	sample(t, root, "trivy.yaml", "scanners: []")
	sample(t, root, "config.json", `{"optional":{"dynamic":true}}`)
	files := []string{".semgrepignore", "app/network.py", "requirements.txt", "config.json", "trivy.yaml", "fake.pem"}
	r := Run(t.Context(), root, files, []string{"semgrep", "trivy", "opensca"})
	t.Logf("statuses: %+v", r.Statuses)
	if len(r.Statuses) != 3 {
		t.Fatal(r)
	}
	for _, s := range r.Statuses {
		if s.State != "ok" && !(s.Tool == "trivy" && s.State == "partial" && strings.Contains(s.Detail, "更新")) {
			t.Fatal(s)
		}
	}
	if len(r.Findings) != 3 || r.Findings[0].Rule != "semgrep.tls-python" || r.Findings[0].Line != 2 ||
		r.Findings[1].Rule != "trivy.secret.private-key" || r.Findings[1].Path != "fake.pem" ||
		r.Findings[2].Rule != "opensca.dependency.CVE-2099-0001" {
		t.Fatal(r)
	}
	if len(r.Packages) != 2 || r.Packages[0].PURL != "pkg:pypi/sd-example-library@1.0.1" || r.Packages[0] != r.Packages[1] {
		t.Fatal(r.Packages)
	}
	t.Setenv("SECURITY_DIFF_TRIVY_CACHE", "")
	t.Setenv("SECURITY_DIFF_OPENSCA_DB", "")
	r = Run(t.Context(), root, files, []string{"trivy", "opensca"})
	if len(r.Findings) != 1 || r.Findings[0].Rule != "trivy.secret.private-key" || len(r.Statuses) != 2 || r.Statuses[0].State != "partial" || r.Statuses[1].State != "partial" {
		t.Fatal(r)
	}
}
