package engines

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"securitydiff/internal/core"
)

const (
	maxFileBytes = 2 << 20
	maxScanBytes = 32 << 20
	maxScanFiles = 1000
)

func applicable(tool, p string) bool {
	name := strings.ToLower(path.Base(p))
	for part := range strings.SplitSeq(strings.ToLower(p), "/") {
		if part == ".git" || part == ".security-diff" || part == "node_modules" {
			return false
		}
	}
	switch tool {
	case "semgrep":
		switch path.Ext(name) {
		case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".py", ".pyi":
			return true
		}
	case "opensca":
		// No archives, build scripts, project configuration or settings.xml.
		switch name {
		case "package.json", "package-lock.json", "yarn.lock", "pom.xml", "go.mod", "go.sum",
			"requirements.txt", "requirements.in", "pipfile", "pipfile.lock", "cargo.toml", "cargo.lock",
			"gemfile.lock", "composer.json", "composer.lock":
			return true
		}
	case "trivy":
		switch name {
		case ".trivyignore", ".trivyignore.yaml", "trivy.yaml", "trivy-secret.yaml", ".trivyignore.yml", "trivy.yml":
			return false
		}
		return true
	}
	return false
}

// Read through os.Root to enforce path containment even if a symlink is
// swapped during a scan. Reject links within the root as well.
func readInput(root *os.Root, p string) ([]byte, bool) {
	name := filepath.FromSlash(p)
	for dir := filepath.Dir(name); dir != "."; dir = filepath.Dir(dir) {
		fi, err := root.Lstat(dir)
		if err != nil || !fi.IsDir() {
			return nil, false
		}
	}
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Size() > maxFileBytes {
		return nil, false
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, false
	}
	return data, true
}

type inputReader func(path string) ([]byte, bool)

// Test actual XML element names, not text, comments or package coordinates.
// Don't special-case loopback, matching domains or mirrors. Local analysis
// must never let an untrusted POM specify a network destination.
func offlinePom(data []byte) bool {
	dec := xml.NewDecoder(bytes.NewReader(data))
	seen := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return seen
		}
		if err != nil {
			return false
		}
		switch part := tok.(type) {
		case xml.Directive:
			return false
		case xml.StartElement:
			if !seen && part.Name.Local != "project" {
				return false
			}
			seen = true
			switch strings.ToLower(part.Name.Local) {
			case "repositories", "repository", "mirrors", "mirror", "pluginrepositories", "pluginrepository":
				return false
			}
		}
	}
}

func snapshot(ctx context.Context, read inputReader, dir, tool string, files []string) (map[string]bool, bool, error) {
	selected := make(map[string]bool)
	partial := false
	total := 0
	for _, p := range files {
		if err := ctx.Err(); err != nil {
			return nil, true, err
		}
		if !core.LocalPath(p) || !filepath.IsLocal(filepath.FromSlash(p)) {
			partial = true
			continue
		}
		if selected[p] || !applicable(tool, p) {
			continue
		}
		if len(selected) >= maxScanFiles {
			partial = true
			break
		}
		data, ok := read(p)
		if !ok || len(data) > maxFileBytes || total+len(data) > maxScanBytes || bytes.IndexByte(data, 0) >= 0 {
			partial = true
			continue
		}
		// Project-controlled Maven repositories are appended by OpenSCA.
		// Omit these manifests instead of letting them override offline mode.
		if tool == "opensca" && strings.EqualFold(path.Base(p), "pom.xml") && !offlinePom(data) {
			partial = true
			continue
		}
		dest := filepath.Join(dir, "input", filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
			return nil, true, err
		}
		if err := os.WriteFile(dest, data, 0600); err != nil {
			return nil, true, err
		}
		selected[p] = true
		total += len(data)
	}
	return selected, partial, nil
}

// A subprocess may report paths outside the requested list. Preserve findings
// only when the location resolves to an exact file in the frozen snapshot.
func (r *Result) restrict(tool string, files map[string]bool) {
	allow := func(p *string) bool {
		if tool != "trivy" {
			*p = strings.TrimPrefix(*p, "input/")
		}
		if files[*p] {
			return true
		}
		r.degraded("已丢弃不在扫描范围内的结果")
		return false
	}
	fs := r.Findings[:0]
	for _, f := range r.Findings {
		if allow(&f.Path) {
			fs = append(fs, f)
		}
	}
	r.Findings = fs
	ps := r.Packages[:0]
	for _, p := range r.Packages {
		if allow(&p.Path) {
			ps = append(ps, p)
		}
	}
	r.Packages = ps
}
