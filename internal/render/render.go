// Package render embeds the entire review surface in one offline HTML document.
package render

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"

	"securitydiff/internal/core"
	"securitydiff/internal/review"
)

//go:embed view.html
var page string

//go:embed style.css
var style string

//go:embed view.js
var script string

func hash(s string) string {
	b := sha256.Sum256([]byte(s))
	return base64.StdEncoding.EncodeToString(b[:])
}

func HTML(r core.Report) ([]byte, error) { return Review(r, false) }
func Review(r core.Report, archived bool) ([]byte, error) {
	// Do not expose the user's home, session identifier, or the SBOM in HTML.
	project := filepath.Base(r.Root)
	r.Root = ""
	r.ReportPath = ""
	count := len(r.Packages)
	r.Packages = nil
	tasks := map[string]map[string][2]string{}
	for _, f := range r.Findings {

		list := []string{"fix"}
		if f.Preview {
			list = append(list, "preview", "both")
		}
		m := map[string][2]string{}
		for _, choice := range list {
			m[choice] = [2]string{review.Draft(f, choice, false), review.Draft(f, choice, true)}
		}
		tasks[f.ID] = m
	}
	// encoding/json escapes the angle brackets needed to terminate a script tag.
	b, e := json.Marshal(map[string]any{"r": r, "archived": archived, "version": core.Version, "project": project, "packages": count, "tasks": tasks, "header": review.Header})
	if e != nil {
		return nil, e
	}
	repl := strings.NewReplacer("@CSSHASH@", hash(style), "@JSHASH@", hash(script), "@STYLE@", style, "@DATA@", string(b), "@SCRIPT@", script)
	return []byte(repl.Replace(page)), nil
}
