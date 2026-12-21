package engines

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// OpenSCA may look up dependency metadata in a cache next to the executable.
// Refuse caches that could supply packages not present in the snapshot.
func cleanOpenSCACache(bin string) bool {
	name := filepath.Join(filepath.Dir(bin), ".opensca-cache")
	fi, err := os.Lstat(name)
	if os.IsNotExist(err) {
		return true
	}
	if err != nil || !fi.IsDir() {
		return false
	}
	d, err := os.Open(name)
	if err != nil {
		return false
	}
	defer d.Close()
	_, err = d.ReadDir(1)
	return err == io.EOF
}

//go:embed semgrep.yaml
var localRules []byte

var binaries = map[string][]string{
	"semgrep": {"semgrep", "osemgrep"},
	"trivy":   {"trivy"},
	"opensca": {"opensca-cli", "OpenSCA-cli"},
}

// Trusted tools and data must live outside the repository. Never search the
// inherited PATH, which may contain project virtualenvs or wrappers.
func external(root, file string, directory bool) string {
	if !filepath.IsAbs(file) {
		return ""
	}
	real, err := filepath.EvalSymlinks(file)
	if err != nil {
		return ""
	}
	rel, err := filepath.Rel(strings.ToLower(root), strings.ToLower(real))
	if err == nil && filepath.IsLocal(rel) {
		return ""
	}
	info, err := os.Stat(real)
	if err != nil || (directory && !info.IsDir()) || (!directory && !info.Mode().IsRegular()) {
		return ""
	}
	return real
}

func findBinary(root, tool string) string {
	if bin, ok := os.LookupEnv("SECURITY_DIFF_" + strings.ToUpper(tool)); ok {
		return external(root, bin, false)
	}
	home, _ := os.UserHomeDir()
	for _, dir := range []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", filepath.Join(home, ".local", "bin")} {
		for _, name := range binaries[tool] {
			if runtime.GOOS == "windows" {
				name += ".exe"
			}
			if b := external(root, filepath.Join(dir, name), false); b != "" {
				return b
			}
		}
	}
	return ""
}

func isolatedEnv(tool, dir, bin string) []string {
	system := []string{"/usr/bin", "/bin"}
	var env []string
	if runtime.GOOS == "windows" {
		sys := os.Getenv("SystemRoot")
		system = []string{filepath.Join(sys, "System32"), sys}
		env = append(env, "SystemRoot="+sys)
	}
	if tool == "semgrep" {
		system = append(system, filepath.Dir(bin))
	}
	env = append(env,
		"PATH="+strings.Join(system, string(os.PathListSeparator)),
		"HOME="+dir, "USERPROFILE="+dir, "XDG_CACHE_HOME="+dir, "XDG_CONFIG_HOME="+dir,
		"TMPDIR="+dir, "TMP="+dir, "TEMP="+dir, "LANG=C.UTF-8", "GIT_CONFIG_NOSYSTEM=1",
		"SEMGREP_SEND_METRICS=off", "SEMGREP_ENABLE_VERSION_CHECK=0", "SEMGREP_SETTINGS_FILE="+filepath.Join(dir, "settings.yml"),
		"PYTHONNOUSERSITE=1", "PYTHONUTF8=1", "TRIVY_DISABLE_TELEMETRY=true", "GOPROXY=off", "GOSUMDB=off",
		"GOTOOLCHAIN=local", "HTTP_PROXY=http://127.0.0.1:0", "HTTPS_PROXY=http://127.0.0.1:0")
	if runtime.GOOS == "darwin" {
		env = append(env, "SSL_CERT_FILE=/etc/ssl/cert.pem")
	}
	return env
}

func semgrepArgs(dir string) ([]string, error) {
	if err := os.WriteFile(filepath.Join(dir, "rules.yaml"), localRules, 0600); err != nil {
		return nil, err
	}
	return []string{
		"scan", "--experimental", "--project-root", ".", "--no-git-ignore", "--disable-nosem",
		"--disable-version-check", "--metrics=off", "--oss-only", "--no-rewrite-rule-ids",
		"--jobs=1", "--timeout=4", "--max-target-bytes=2097152", "--quiet", "--json", "--config", "rules.yaml", "input",
	}, nil
}

func trivyArgs(root, dir string) ([]string, string) {
	cache, ok := os.LookupEnv("SECURITY_DIFF_TRIVY_CACHE")
	if !ok {
		if d, err := os.UserCacheDir(); err == nil {
			cache = filepath.Join(d, "trivy")
		}
	}
	cache = external(root, cache, true)
	mode := "secret"
	detail := "未找到可用的 Trivy 本地库，仅检查密钥和列出可识别组件"
	if cache != "" {
		db := external(root, filepath.Join(cache, "db", "trivy.db"), false)
		meta := external(root, filepath.Join(cache, "db", "metadata.json"), false)
		if db != "" && meta != "" {
			var stamp struct {
				Version    int
				NextUpdate time.Time
			}
			if data, err := limitedRead(meta); err == nil && json.Unmarshal(data, &stamp) == nil && stamp.Version == 2 {
				mode = "vuln,secret"
				detail = ""
				if time.Now().After(stamp.NextUpdate) {
					detail = "Trivy 仍使用本地库，已超过建议更新时间或缺少更新日期"
				}
			}
		}
	}
	if mode == "secret" {
		cache = filepath.Join(dir, "cache")
	}
	return []string{
		"fs", "--format", "json", "--scanners", mode, "--list-all-pkgs", "--cache-dir", cache,
		"--offline-scan", "--skip-db-update", "--skip-java-db-update", "--skip-check-update",
		"--skip-version-check", "--skip-vex-repo-update", "--disable-telemetry", "--parallel", "1",
		"--config=", "--ignorefile=", "--secret-config=", "--quiet", "input",
	}, detail
}

// Empty registries mean "use defaults" in OpenSCA 3.0.12. A non-empty URI
// with a deliberately unsupported scheme replaces all three HTTP origins.
// Configuration and logs live outside the snapshot and never enter reports.
func openSCAArgs(root, dir string) ([]string, string, error) {
	db := external(root, os.Getenv("SECURITY_DIFF_OPENSCA_DB"), false)
	detail := ""
	if db == "" {
		detail = "未配置可用的 OpenSCA 本地 JSON 库，仅生成组件清单"
	}
	registry := []map[string]string{{"url": "offline://disabled"}}
	data, err := json.Marshal(map[string]any{
		"optional": map[string]any{"dir": true, "dev": true, "dynamic": false, "tls": true, "progress": false, "ui": false, "proxy": "http://127.0.0.1:0"},
		"repo":     map[string]any{"maven": registry, "npm": registry, "composer": registry},
		"origin":   map[string]string{"url": "", "token": "", "json": db},
	})
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, "offline.json"), data, 0600)
	}
	return []string{"-config", "offline.json", "-path", "input", "-out", "report.json", "-log", "engine.log"}, detail, err
}

func openSCAIncomplete(log []byte) bool {
	return !bytes.Contains(log, []byte(" vulnerability")) || bytes.Contains(log, []byte("load 0 vulnerability")) ||
		bytes.Contains(log, []byte("[WARN]")) || bytes.Contains(log, []byte("[ERROR]"))
}
