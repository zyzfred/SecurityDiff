package core

import (
	"net/url"
	"regexp"
	"strings"
)

var (
	componentName    = regexp.MustCompile(`^@?[a-zA-Z0-9_][a-zA-Z0-9_./+-]{0,176}$`)
	componentVersion = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.!+-]{0,95}$`)
)

// ValidPackage checks a display-safe package coordinate, not the version
// semantics of a particular ecosystem. Callers must resolve ranges separately.
func ValidPackage(name, version string) bool {
	return componentName.MatchString(name) && componentVersion.MatchString(version) &&
		!strings.Contains(name, "..") && LocalPath(strings.TrimPrefix(name, "@")) && LocalPath(version)
}

// PackageURL builds an unqualified PURL. Never copy credentials, repository
// URLs or subpaths from an external scanner. The ecosystem is a local constant.
func PackageURL(eco, name, version string) string {
	if eco == "" || !ValidPackage(name, version) {
		return ""
	}
	parts := strings.Split(name, "/")
	for i, s := range parts {
		parts[i] = url.QueryEscape(s)
	}
	return "pkg:" + eco + "/" + strings.Join(parts, "/") + "@" + url.QueryEscape(version)
}
