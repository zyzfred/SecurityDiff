package review

import (
	"bytes"
	"encoding/json"
	"strings"

	"securitydiff/internal/core"
)

// Keep the role flags in the existing on-disk baseline. Unknown roles never
// leave the parser, not even as part of a reconstructed evidence snippet.
type grant struct {
	line                int
	link, member, other bool
}

func (g grant) status() string {
	switch {
	case g.line == 0:
		return "unknown"
	case g.link:
		return "allow"
	case g.other:
		return "unknown"
	default:
		return "deny"
	}
}

func (g grant) excerpt(key string) string {
	var roles []string
	if g.member {
		roles = append(roles, `"member"`)
	}
	if g.link {
		roles = append(roles, `"link"`)
	}
	if g.other {
		roles = append(roles, "…")
	}
	return `"` + key + `": [` + strings.Join(roles, ", ") + "]"
}

func (f *features) preview() grant {
	return grant{f.PreviewLine, f.LinkPreview, f.MemberPreview, f.OtherPreview}
}
func (f *features) download() grant {
	return grant{f.DownloadLine, f.LinkDownload, f.MemberDownload, f.OtherDownload}
}

// Only the two top-level, explicit role arrays have a known meaning. Token
// offsets bind each fact to its own field, including when both share one line
// or a nested object uses the same keys. Missing fields stay unknown.
func analyzeAccess(f *features, b []byte) {
	if !json.Valid(b) {
		if bytes.Contains(b, []byte(`"download"`)) {
			f.Incomplete = true
		}
		return
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return
	}
	var preview, download grant
	var seenPreview, seenDownload bool
	for d.More() {
		key, err := d.Token()
		if err != nil {
			f.Incomplete = true
			return
		}
		offset := int(d.InputOffset())
		var raw json.RawMessage
		if d.Decode(&raw) != nil {
			f.Incomplete = true
			return
		}
		var dest *grant
		var seen *bool
		switch key {
		case "preview":
			dest, seen = &preview, &seenPreview
		case "download":
			dest, seen = &download, &seenDownload
		default:
			continue
		}
		if *seen {
			f.Incomplete = true
			*dest = grant{}
			continue
		}
		*seen = true
		if len(raw) == 0 || raw[0] != '[' {
			continue
		}
		var roles []string
		if json.Unmarshal(raw, &roles) != nil {
			continue
		}
		dest.line = lineAt(b, offset)
		for _, role := range roles {
			switch role {
			case "member":
				dest.member = true
			case "link":
				dest.link = true
			default:
				dest.other = true
			}
		}
	}
	f.PreviewLine, f.LinkPreview, f.MemberPreview, f.OtherPreview = preview.line, preview.link, preview.member, preview.other
	f.DownloadLine, f.LinkDownload, f.MemberDownload, f.OtherDownload = download.line, download.link, download.member, download.other
}

func accessFinding(m *core.Finding, prev, cur *features, remember string) {
	m.Preview = cur.LinkPreview && cur.MemberDownload
	m.Decision = remember
	m.Change = "expanded"
	if prev.download().status() != "deny" {
		m.Change = "observed"
		m.Title = "配置允许持链接的非成员下载原件"
	}
	if !m.Preview {
		m.Detail = "下载清单包含链接访问。预览和成员权限须分别核对。"
		m.Fix = "确认链接可以执行哪些操作。只修改与本次选择相关的授权，保留其他合法访问。"
		m.Check = "分别验证成员、仅持链接的访客与未授权访客的下载权限。"
	}
	if remember == "preview" {
		m.Title = "原件下载偏离了本地「仅预览」约定"
	}
	if remember == "both" && m.Preview {
		m.Severity = "low"
		m.Title = "链接下载符合上次选择，请核对本次范围"
	}

	rows := make([]core.AccessRow, 0, 2)
	for _, field := range []struct {
		key, label string
		old, now   grant
	}{
		{"preview", "预览样片", prev.preview(), cur.preview()},
		{"download", "下载原件", prev.download(), cur.download()},
	} {
		if field.now.line == 0 {
			continue
		}
		rows = append(rows, core.AccessRow{Key: field.key, Label: field.label, Before: field.old.status(), After: field.now.status(), Line: field.now.line})
		before, after := field.old.excerpt(field.key), field.now.excerpt(field.key)
		kind := "add"
		if field.old.line > 0 {
			if before == after {
				kind = "same"
			} else {
				m.Evidence = append(m.Evidence, core.Evidence{Kind: "del", Line: field.old.line, Text: before})
			}
		}
		m.Evidence = append(m.Evidence, core.Evidence{Kind: kind, Line: field.now.line, Text: after})
	}
	m.Impact = sharingImpact(rows)
}
