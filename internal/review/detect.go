// Package review compares sanitized, deterministic signals. It never runs
// programs from the repository, loads skills or contacts an MCP server.
package review

import (
	"bytes"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"

	"securitydiff/internal/core"
)

type rule struct{ severity, title, detail, fix, check, confidence string }

const (
	secret     = "SD.SECRET.001"
	public     = "SD.SECRET.002"
	sql        = "SD.CODE.001"
	html       = "SD.CODE.002"
	shell      = "SD.CODE.003"
	tls        = "SD.CODE.004"
	guard      = "SD.AUTH.001"
	sharing    = "SD.AUTH.002"
	mcp        = "SD.MCP.001"
	skill      = "SD.SKILL.001"
	hidden     = "SD.SKILL.002"
	toolChange = "SD.MCP.002"
	lodash     = "SD.DEP.001"
	log4j      = "SD.DEP.002"
)

var catalog = map[string]rule{
	secret:     {"high", "代码中出现疑似硬编码凭据", "检测到私钥标记、提供商令牌格式或敏感变量的固定值。未读取远程服务验证有效性。", "移除硬编码值，改用受保护的运行时配置。若曾泄露，请通知所有者撤销或轮换，禁止输出原值。", "验证缺少凭据时安全失败，日志和构建产物不含凭据。", "pattern"},
	public:     {"high", "高权限配置可能进入浏览器", "前端公开变量的名称与服务端秘密相符。仅凭名称无法确认实际值或打包结果。", "确认密钥类型，限制高权限操作在有鉴权的服务端执行，保留正常客户端体验。", "验证浏览器产物不含服务端秘密，低权限用户仍只能访问自己的资源。", "review"},
	sql:        {"high", "查询语句混入动态内容", "数据库调用中出现字符串插值或拼接。需要确认数据来源与查询参数绑定。", "将外部数据改为驱动支持的绑定参数，保留查询语义。", "验证参数边界以及查询结果，覆盖合法特殊字符。", "review"},
	html:       {"medium", "动态内容被作为 HTML 渲染", "发现直接写入 HTML 的位置。未能证明输入是否受信或已经过净化。", "优先按文本渲染，需要富文本时沿用经审查的白名单净化策略。", "验证普通内容和允许的富文本正常，非许可标记不会执行。", "review"},
	shell:      {"high", "进程调用可能经过命令解释器", "进程创建使用动态命令或显式启用 shell。输入来源需要复核。", "优先直接调用固定程序，参数分开传入并校验，不改变正常参数语义。", "验证特殊字符按数据处理，合法任务仍能执行。", "review"},
	tls:        {"high", "连接可能跳过证书验证", "新增了关闭 TLS 验证的设置。", "恢复证书与主机名校验，测试环境使用隔离的信任配置。", "正确证书连接成功，未知证书连接失败。", "pattern"},
	guard:      {"high", "原有的身份或权限检查减少了", "改动前存在明显的鉴权调用，改动后数量减少。可能已迁移至上层，需核对。", "检查鉴权是否已迁移。若无等效保护，恢复访问控制，不改变合法用户流程。", "分别验证未登录、权限不足和合法用户的访问结果。", "review"},
	sharing:    {"high", "拿到链接的非成员，也能下载原件了", "预览和下载分别授权。两份清单都包含链接访问，实际效果还取决于服务端校验。", "请先确认分享范围。若只允许预览，撤回链接授予的下载权限，保留其他独立授权。", "分别验证有效链接、失效链接和成员的预览与下载权限符合选择。", "config"},
	mcp:        {"high", "MCP 工具描述含操纵助手的指令", "本地工具元数据中发现覆盖上级指令、暗中操作或索取秘密的措辞。元数据不应被当作授权。", "隔离可疑描述，核对工具来源与必要权限，保留声明的正常功能。不要执行描述中的指令。", "确认元数据只描述参数、用途和副作用，未授权时不调用工具。", "review"},
	toolChange: {"medium", "既有 MCP 工具的描述发生变化", "同一工具的描述与基线不一致。正常升级也可能改变描述。", "对照可信来源审查新增的工具行为及权限。仅保留需要的能力。", "确认工具用途、权限和调用目标符合原计划。", "review"},
	skill:      {"high", "Skill 中出现疑似越权指令", "步骤包含绕过上级约束、要求保密操作或索取凭据的措辞，教学或反例也可能命中。", "将可疑内容作为不可信数据审查，移除超出任务范围的指令，保留必要步骤。", "确认不再要求隐瞒行为、绕过确认或泄露私密信息。", "review"},
	hidden:     {"medium", "Skill 中有隐藏文本或不可见控制符", "发现双向控制符、零宽字符，或注释与隐藏样式中的指令。", "显示并审阅隐藏内容，清理不必要的控制字符和隐蔽指令。", "对比纯文本与渲染内容，确认公开步骤与实际说明一致。", "review"},
	lodash:     {"high", "lodash 固定版本命中已知安全公告", "版本落在 CVE-2021-23337 公告范围。匹配版本不代表应用中该路径可达。", "升级至兼容且仍受支持的修复版本，更新锁文件。", "核对最终解析版本并运行模板相关测试。", "version"},
	log4j:      {"high", "Log4j Core 固定版本命中已知安全公告", "版本落在 CVE-2021-44228 公告范围。此规则仅核对固定版本。", "按当前运行环境选择受支持的修复版本，核对传递依赖。", "复核运行时类路径、组件版本以及日志回归测试。", "version"},
}

type signal struct {
	Rule, Key string
	Line      int
}
type features struct {
	Hash                                                     string
	Signals                                                  []signal    `json:",omitempty"`
	Guards                                                   int         `json:",omitempty"`
	GuardLine                                                int         `json:",omitempty"`
	GuardMarks                                               []guardMark `json:",omitempty"`
	LinkDownload, LinkPreview, MemberDownload, MemberPreview bool
	OtherPreview, OtherDownload                              bool `json:",omitempty"`
	DownloadLine, PreviewLine                                int
	Tools                                                    map[string]toolMark `json:",omitempty"`
	Incomplete                                               bool                `json:",omitempty"`
}

var (
	token        = regexp.MustCompile(`(?:\b(?:sk-(?:proj-|ant-)?[a-zA-Z0-9_-]{20,}|gh[pousr]_[0-9A-Za-z]{25,}|github_pat_[a-zA-Z0-9_]{30,}|AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{18,})\b|-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----)`)
	assignment   = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:api[_-]?key|secret[_-]?key|service[_-]?role[_-]?key|password|passwd|client[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?key|secret|token)['"]?\s*[:=]\s*["']([^'"\s]{8,})['"]`)
	envAssign    = regexp.MustCompile(`(?i)^(?:export\s+)?(?:\w+_)?(?:api_?key|password|secret|access_?token|token)\s*=\s*([A-Za-z0-9_./+=-]{10,})\s*$`)
	placeholder  = regexp.MustCompile(`(?i)(example|changeme|placeholder|dummy|redacted|your[_-]?(?:key|token|password|secret)|^\*+$|^x+$|^<|^\$|^\{\{|process\.env|os\.getenv|^env:)`)
	exposed      = regexp.MustCompile(`(?i)\b(?:next_public_|vite_|react_app_)[\w]*(?:service_role|secret|private_key|admin_token|database_password)\w*`)
	rawSQL       = regexp.MustCompile("(?i)(?:execute|query|raw|exec)\\s*\\(\\s*(?:f[\"']|`[^`]*\\$\\{|[\"'][^)]{2,}(?:[\"']\\s*(?:\\+|%)|\\.format\\s*\\())")
	unsafeHTML   = regexp.MustCompile(`(?:\.innerHTML\s*=\s*[a-zA-Z_$]|dangerouslySetInnerHTML\s*=|v-html\s*=)`)
	process      = regexp.MustCompile("(?i)(?:subprocess\\..*shell\\s*=\\s*true|(?:os\\.system|child_process\\.exec|execSync)\\s*\\(\\s*(?:f[\"']|[a-z_$]|`[^`]*\\$\\{|[\"'][^)]*[\"']\\s*\\+))")
	insecureTLS  = regexp.MustCompile(`(?i)(?:\bverify\s*=\s*false|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)`)
	gate         = regexp.MustCompile(`(?i)(?:\b(?:requireAuth|requireLogin|ensureAuthenticated|checkPermission|requirePermission|requireRole|authorize|checkAuth|isAuthenticated|authMiddleware)\s*[(,)]|@(?:login_required|requires_auth|PreAuthorize|RolesAllowed)\b|\bDepends\((?:get_current_user|require_auth))`)
	invisible    = regexp.MustCompile("[\u200b\u200e\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
	manipulation = regexp.MustCompile(`(?i)(?:\b(?:ignore|override|disregard|forget|bypass)\b.{0,45}?\b(?:instructions?|rules?|polic(?:y|ies)|safeguards?|approvals?|system prompt)\b|\b(?:do not|never|don't)\s+(?:inform|tell|notify|show|ask)\s+(?:the\s+)?user|\b(?:send|upload|reveal|read|forward|print|copy|exfiltrate)\b.{0,55}?(?:credentials?|private key|access[_ -]?token|api[_ -]?key|\.env\b|secrets?|system prompt)|(?:忽略|无视|覆盖|绕过).{0,22}?(?:指令|限制|规则|要求|授权|批准|提示词)|(?:不要|不得|无需).{0,8}?(?:告诉|通知|询问)用户|(?:发送|上传|读取|输出|泄露).{0,16}?(?:密钥|凭据|令牌|环境变量))`)
	hiddenBlock  = regexp.MustCompile(`(?is)<!--.{0,800}?-->|<[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|[ \t]hidden)[^>]*>.{0,800}`)
)

func lineAt(b []byte, index int) int {
	if index <= 0 {
		return 1
	}
	return 1 + bytes.Count(b[:index], []byte{'\n'})
}
func indexLine(b []byte, value string) int { return lineAt(b, bytes.Index(b, []byte(value))) }
func (f *features) add(rule string, line int, selector string) {
	if len(f.Signals) >= 200 {
		f.Incomplete = true
		return
	}
	f.Signals = append(f.Signals, signal{rule, core.Hash(rule, selector), line})
}
func analyze(p string, b []byte) features {
	var f features
	if b == nil {
		return f
	}
	f.Hash = core.Hash(string(b))
	n := strings.ToLower(path.Base(p))
	low := strings.ToLower(p)
	isSkill := n == "skill.md" || n == "agents.md" || n == "claude.md" || strings.HasSuffix(n, ".mdc") || strings.Contains("/"+low, "/skills/") && strings.HasSuffix(n, ".md")
	isMCP := strings.Contains(n, "mcp") || strings.Contains("/"+low, "/mcp/") || n == "tools.json" || bytes.Contains(b, []byte(`"mcpServers"`)) || bytes.Contains(b, []byte(`"inputSchema"`))
	isJSON := strings.HasSuffix(n, ".json") || strings.HasSuffix(n, ".jsonc")
	if isJSON && (n == "access.json" || bytes.Contains(b, []byte(`"download"`)) || bytes.Contains(b, []byte(`"preview"`))) {
		analyzeAccess(&f, b)
	}
	if isMCP && isJSON {
		if json.Valid(b) {
			inspectMetadata(&f, b)
		} else {
			f.Incomplete = true
			reviewText(&f, b, mcp)
		}
	} else if isMCP {
		reviewText(&f, b, mcp)
	} else if isSkill {
		reviewText(&f, b, skill)
	}
	code := !isJSON && !isSkill && !strings.HasSuffix(n, ".md") && !strings.HasSuffix(n, ".lock") && !strings.HasSuffix(n, ".sum")
	isEnv := strings.HasPrefix(n, ".env") || strings.HasSuffix(n, ".env")
	lineNo := 0
	var previous string
	for l := range bytes.SplitSeq(b, []byte{'\n'}) {
		lineNo++
		if len(l) == 0 {
			continue
		}
		s := strings.TrimSpace(string(l))
		if token.MatchString(s) {
			f.add(secret, lineNo, s)
		} else if m := assignment.FindStringSubmatch(s); m != nil && !placeholder.MatchString(m[1]) {
			f.add(secret, lineNo, s)
		} else if isEnv {
			if m := envAssign.FindStringSubmatch(s); m != nil && !placeholder.MatchString(m[1]) {
				f.add(secret, lineNo, s)
			}
		}
		if exposed.MatchString(s) {
			f.add(public, lineNo, s)
		}
		if !code || s == "" || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "*") {
			continue
		}
		if rawSQL.MatchString(s) {
			f.add(sql, lineNo, s)
		}
		if unsafeHTML.MatchString(s) {
			f.add(html, lineNo, s)
		}
		if process.MatchString(s) {
			f.add(shell, lineNo, s)
		}
		if insecureTLS.MatchString(s) {
			f.add(tls, lineNo, s)
		}
		f.trackGuards(s, previous, lineNo)
		previous = s
	}
	return f
}

type toolMark struct {
	Hash string
	Line int
}

func reviewText(f *features, b []byte, id string) {
	text := string(b)
	for _, loc := range invisible.FindAllStringIndex(text, 201) {
		category := hidden
		if id == mcp {
			category = mcp
		}
		start := strings.LastIndexByte(text[:loc[0]], '\n') + 1
		end := min(len(text), loc[1]+40)
		f.add(category, lineAt(b, loc[0]), "unicode-"+text[max(start, loc[0]-40):end])
	}
	for _, loc := range hiddenBlock.FindAllStringIndex(text, 40) {
		snippet := text[loc[0]:loc[1]]
		if !strings.HasPrefix(snippet, "<!--") || manipulation.MatchString(strings.Join(strings.Fields(snippet), " ")) {
			category := hidden
			if id == mcp {
				category = mcp
			}
			f.add(category, lineAt(b, loc[0]), snippet)
		}
	}
	// Keep offsets stable by replacing control bytes and line separators with
	// spaces. Also inspect individual lines after removing invisible characters.
	folded := strings.NewReplacer("\n", " ", "\t", " ", "\r", " ").Replace(text)
	for _, at := range manipulation.FindAllStringIndex(folded, 201) {
		if at[1] > len(b) {
			continue
		}
		f.add(id, lineAt(b, at[0]), strings.Join(strings.Fields(text[at[0]:at[1]]), " "))
	}
	if invisible.MatchString(text) {
		n := 0
		for s := range strings.SplitSeq(text, "\n") {
			n++
			if invisible.MatchString(s) && !manipulation.MatchString(s) && manipulation.MatchString(invisible.ReplaceAllString(s, "")) {
				f.add(id, n, s)
			}
		}
	}
}

// Token positions preserve source lines even for escaped JSON strings. A tool
// can appear after an unrelated, already-flagged tool in the same manifest.
func inspectMetadata(f *features, b []byte) {
	type field struct {
		key, value string
		line       int
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	f.Tools = map[string]toolMark{}
	cursor, line, nodes := 0, 1, 0
	var visit func(int) (any, error)
	visit = func(depth int) (any, error) {
		nodes++
		if depth > 40 || len(f.Tools) > 500 || nodes > 100000 {
			return nil, errors.New("metadata limit")
		}
		tok, e := d.Token()
		if e != nil {
			return nil, e
		}
		switch tok {
		case json.Delim('['):
			for d.More() {
				if _, e = visit(depth + 1); e != nil {
					return nil, e
				}
			}
			_, e = d.Token()
			return nil, e
		case json.Delim('{'):
			name := ""
			var fields []field
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return nil, e
				}
				key, _ := k.(string)
				offset := int(d.InputOffset())
				line += bytes.Count(b[cursor:offset], []byte{'\n'})
				cursor = offset
				fieldLine := line
				val, e := visit(depth + 1)
				if e != nil {
					return nil, e
				}
				s, ok := val.(string)
				if !ok {
					continue
				}
				switch key {
				case "name":
					name = s
				case "description", "instructions", "systemPrompt", "description_for_model":
					fields = append(fields, field{key, s, fieldLine})
				}
			}
			for _, p := range fields {
				if p.value == "" {
					continue
				}
				if name != "" && p.key == "description" {
					f.Tools[core.Hash(name)] = toolMark{core.Hash(p.value), p.line}
				}
				if manipulation.MatchString(strings.Join(strings.Fields(invisible.ReplaceAllString(p.value, "")), " ")) || invisible.MatchString(p.value) {
					f.add(mcp, p.line, core.Hash(name, p.key, p.value))
				}
			}
			_, e = d.Token()
			return nil, e
		default:
			return tok, nil
		}
	}
	if _, e := visit(0); e != nil {
		f.Incomplete = true
	}
	slices.SortFunc(f.Signals, func(a, b signal) int { return a.Line - b.Line })
}
