package formats

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"securitydiff/internal/core"
)

type component struct{ name, version, purl string }

type spdxPackage struct {
	ID               string        `json:"SPDXID"`
	Name             string        `json:"name"`
	VersionInfo      string        `json:"versionInfo,omitempty"`
	SourceInfo       string        `json:"sourceInfo,omitempty"`
	FilesAnalyzed    bool          `json:"filesAnalyzed"`
	DownloadLocation string        `json:"downloadLocation"`
	CopyrightText    string        `json:"copyrightText"`
	LicenseConcluded string        `json:"licenseConcluded"`
	LicenseDeclared  string        `json:"licenseDeclared"`
	ExternalRefs     []externalRef `json:"externalRefs,omitempty"`
}

type externalRef struct {
	Category string `json:"referenceCategory"`
	Type     string `json:"referenceType"`
	Locator  string `json:"referenceLocator"`
}

type relationship struct {
	Element string `json:"spdxElementId"`
	Type    string `json:"relationshipType"`
	Related string `json:"relatedSpdxElement"`
}

var (
	packageName = regexp.MustCompile(`^[a-zA-Z0-9@_.][a-zA-Z0-9@_.+/:~-]{0,511}$`)
	versionInfo = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.!+:~-]{0,255}$`)
	packageType = regexp.MustCompile(`^[a-z][a-z0-9.+-]{0,31}$`)
)

func validName(s string) bool {
	return packageName.MatchString(s) && !strings.Contains(s, ":/") && core.LocalPath(strings.ReplaceAll(s, ":", "."))
}

func validVersion(s string) bool {
	return versionInfo.MatchString(s) && core.LocalPath(strings.ReplaceAll(s, ":", "."))
}

// Accept the conservative PURL subset emitted by the local adapters. In
// particular, do not carry registry URLs, query parameters or subpaths through.
func validPURL(purl, name, version string) bool {
	body, scheme := strings.CutPrefix(purl, "pkg:")
	kind, _, slash := strings.Cut(body, "/")
	return scheme && slash && packageType.MatchString(kind) && purl == core.PackageURL(kind, name, version)
}

// SPDX exports only observed package metadata, never an inferred application,
// dependency graph, download URL or license.
func SPDX(r core.Report) ([]byte, error) {
	when, err := time.Parse(time.RFC3339, r.Created)
	if err != nil || when.UTC().Year() < 0 || when.UTC().Year() > 9999 {
		return nil, errors.New("SPDX requires an RFC3339 report creation time")
	}
	sources := make(map[component][]string, len(r.Packages))
	components := make([]component, 0, len(r.Packages))
	var omitted int
	for _, p := range r.Packages {
		if !validName(p.Name) {
			omitted++
			continue
		}
		c := component{p.Name, p.Version, p.PURL}
		if c.version != "" && !validVersion(c.version) {
			c.version = ""
			omitted++
		}
		if c.purl != "" && !validPURL(c.purl, c.name, c.version) {
			c.purl = ""
			omitted++
		}
		if _, exists := sources[c]; !exists {
			components = append(components, c)
			sources[c] = nil
		}
		if core.LocalPath(p.Path) {
			sources[c] = append(sources[c], p.Path)
		} else if p.Path != "" {
			omitted++
		}
	}
	slices.SortFunc(components, func(a, b component) int {
		return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.version, b.version), cmp.Compare(a.purl, b.purl))
	})

	const document = "SPDXRef-DOCUMENT"
	packages := make([]spdxPackage, 0, len(components))
	relations := make([]relationship, 0, len(components))
	for _, c := range components {
		id := "SPDXRef-Package-" + core.Hash(c.name, c.version, c.purl)
		pkg := spdxPackage{
			ID: id, Name: c.name, VersionInfo: c.version,
			DownloadLocation: "NOASSERTION", CopyrightText: "NOASSERTION",
			LicenseConcluded: "NOASSERTION", LicenseDeclared: "NOASSERTION",
		}
		if c.purl != "" {
			pkg.ExternalRefs = []externalRef{{Category: "PACKAGE-MANAGER", Type: "purl", Locator: c.purl}}
		}
		if paths := sources[c]; len(paths) != 0 {
			slices.Sort(paths)
			pkg.SourceInfo = "Observed in " + strings.Join(slices.Compact(paths), ", ")
		}
		packages = append(packages, pkg)
		relations = append(relations, relationship{Element: document, Type: "DESCRIBES", Related: id})
	}
	comment := fmt.Sprintf("Scope %s (%d files). Observed packages only. No assertion of complete inventory or dependency edges.", scope(r), r.Files)
	if gaps := coverage(r); len(gaps) > 0 {
		comment += " Incomplete coverage · " + strings.Join(gaps, ", ") + "."
	}
	if omitted > 0 {
		comment += fmt.Sprintf(" Omitted %d unsupported or unsafe package records or fields.", omitted)
	}
	doc := object{
		"spdxVersion": "SPDX-2.3", "SPDXID": document, "dataLicense": "CC0-1.0",
		"name": "Security Diff package inventory", "comment": comment,
		"creationInfo": object{
			"created":  when.UTC().Format(time.RFC3339),
			"creators": []string{"Tool: Security Diff-" + core.Version},
		},
		"packages": packages, "relationships": relations,
	}
	// A content-derived UUIDv8 namespace keeps repeated exports identical while
	// changing whenever the represented document changes. No local root needed.
	h := sha256.New()
	if err := json.NewEncoder(h).Encode(doc); err != nil {
		return nil, err
	}
	b := h.Sum(nil)
	b[6] = b[6]&0x0f | 0x80
	b[8] = b[8]&0x3f | 0x80
	doc["documentNamespace"] = fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:16])
	return json.Marshal(doc)
}
