package review

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"

	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"securitydiff/internal/core"
)

// Extract only explicit versions. We do not resolve ranges, request registries,
// run package managers or mistake an integrity hash for a package version.
var fixedVersion = regexp.MustCompile(`^v?[0-9][0-9A-Za-z.!_+\-]{0,90}$`)
var pinnedPython = regexp.MustCompile(`^([a-zA-Z0-9._-]+)(?:\[[^\]]*\])?\s*==\s*([0-9A-Za-z.!_+\-]+)(?:\s|$|;)`)
var semver = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)\.([0-9]+)$`)

func vulnerable(eco, name, ver string) string {
	v := semver.FindStringSubmatch(ver)
	if v == nil {
		return ""
	}
	a, _ := strconv.Atoi(v[1])
	b, _ := strconv.Atoi(v[2])
	c, _ := strconv.Atoi(v[3])
	if eco == "npm" && name == "lodash" && (a < 4 || a == 4 && (b < 17 || b == 17 && c < 21)) {
		return lodash
	}
	if eco == "maven" && name == "org.apache.logging.log4j/log4j-core" && a == 2 &&
		(b < 3 || b == 3 && c == 0 || b >= 4 && b < 12 || b == 12 && c < 2 || b == 13 || b == 14) {
		return log4j
	}
	return ""
}

type npmItem struct {
	Name         string             `json:"name"`
	Version      string             `json:"version"`
	Dependencies map[string]npmItem `json:"dependencies"`
}

func inventory(file string, data []byte, f *features) []core.Package {
	var out []core.Package
	if data == nil {
		return out
	}
	seen := map[string]bool{}
	add := func(eco, name, ver string, line int) {
		if !fixedVersion.MatchString(ver) || !core.ValidPackage(name, ver) {
			return
		}
		id := core.PackageURL(eco, name, ver)
		if seen[id] {
			return
		}
		if len(seen) >= 10000 {
			f.Incomplete = true
			return
		}
		seen[id] = true
		out = append(out, core.Package{Name: name, Version: ver, PURL: id, Path: file})
		if r := vulnerable(eco, name, ver); r != "" {
			if line == 0 {
				line = indexLine(data, ver)
			}
			f.add(r, line, id)
		}
	}
	n := strings.ToLower(path.Base(file))
	switch {
	case n == "package.json":
		var manifest struct{ Dependencies, DevDependencies, OptionalDependencies map[string]string }
		if json.Unmarshal(data, &manifest) != nil {
			f.Incomplete = true
			return out
		}
		for _, g := range []map[string]string{manifest.Dependencies, manifest.DevDependencies, manifest.OptionalDependencies} {
			for name, version := range g {
				add("npm", name, version, 0)
			}
		}
	case n == "package-lock.json" || n == "npm-shrinkwrap.json":
		var lock struct {
			Packages     map[string]struct{ Name, Version string }
			Dependencies map[string]npmItem
		}
		if json.Unmarshal(data, &lock) != nil {
			f.Incomplete = true
			return out
		}
		for key, item := range lock.Packages {
			if key == "" {
				continue
			}
			name := item.Name
			if name == "" {
				if i := strings.LastIndex(key, "node_modules/"); i >= 0 {
					name = key[i+len("node_modules/"):]
				}
			}
			add("npm", name, item.Version, 0)
		}
		if len(lock.Packages) == 0 {
			var walk func(map[string]npmItem, int)
			walk = func(deps map[string]npmItem, d int) {
				if d > 32 {
					f.Incomplete = true
					return
				}
				for name, item := range deps {
					add("npm", name, item.Version, 0)
					if len(item.Dependencies) > 0 {
						walk(item.Dependencies, d+1)
					}
				}
			}
			walk(lock.Dependencies, 0)
		}
	case strings.HasPrefix(n, "requirements") && strings.HasSuffix(n, ".txt"):
		for i, s := range strings.Split(string(data), "\n") {
			if m := pinnedPython.FindStringSubmatch(strings.TrimSpace(s)); m != nil {
				add("pypi", strings.ToLower(strings.ReplaceAll(m[1], "_", "-")), m[2], i+1)
			}
		}
	case n == "go.mod":
		block := false
		for i, s := range strings.Split(string(data), "\n") {
			fields := strings.Fields(s)
			if len(fields) == 0 {
				continue
			}
			if fields[0] == ")" {
				block = false
				continue
			}
			if fields[0] == "require" && len(fields) > 1 {
				if fields[1] == "(" {
					block = true
					continue
				}
				fields = fields[1:]
			} else if !block {
				continue
			}
			if len(fields) >= 2 {
				add("golang", fields[0], fields[1], i+1)
			}
		}
	case n == "pom.xml":
		d := xml.NewDecoder(bytes.NewReader(data))
		for {
			t, e := d.Token()
			if e != nil {
				if e != io.EOF {
					f.Incomplete = true
				}
				break
			}
			if el, ok := t.(xml.StartElement); ok && el.Name.Local == "dependency" {
				var item struct {
					Group   string `xml:"groupId"`
					Name    string `xml:"artifactId"`
					Version string `xml:"version"`
				}
				if d.DecodeElement(&item, &el) != nil {
					f.Incomplete = true
					break
				}
				if item.Group != "" && item.Name != "" {
					add("maven", fmt.Sprintf("%s/%s", item.Group, item.Name), item.Version, 0)
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b core.Package) int { return strings.Compare(a.PURL, b.PURL) })
	return out
}
