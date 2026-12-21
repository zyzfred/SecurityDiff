package core

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Hash frames inputs with NUL. Callers pass normalized labels, never raw credentials.
func Hash(parts ...string) string {
	h := sha256.New()
	for _, s := range parts {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

var privateName = regexp.MustCompile(`(?i)(?:xox[baprs]-[a-z0-9-]{18,}|sk-(?:proj-|ant-)?[a-z0-9_-]{16,}|gh[pousr]_[a-z0-9]{20,}|github_pat_[a-z0-9_]{16,}|AKIA[A-Z0-9]{16}|[a-z0-9_-]{48,})`)

// LocalPath accepts only valid relative paths in portable slash notation.
func LocalPath(p string) bool {
	if p == "" || p == "." || len(p) > 512 || !utf8.ValidString(p) || p != path.Clean(p) || strings.HasPrefix(p, "/") || p == ".." || strings.HasPrefix(p, "../") || strings.ContainsAny(p, ":\\") || privateName.MatchString(p) {
		return false
	}
	for _, c := range p {
		if unicode.IsControl(c) || unicode.Is(unicode.Cf, c) || c == '\u2028' || c == '\u2029' {
			return false
		}
	}
	return true
}

// A path may be meaningful in a report yet unsafe in an agent prompt. Fail
// closed for prose, markup, separators outside the path grammar or very long names.
func PromptPath(p string) string {
	if !LocalPath(p) || len(p) > 220 {
		return "(按告警编号定位)"
	}
	for _, c := range p {
		if !unicode.IsLetter(c) && !unicode.IsDigit(c) && !strings.ContainsRune("._-/@[]()", c) {
			return "(按告警编号定位)"
		}
	}
	return p
}
