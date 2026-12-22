package review

import (
	"strings"

	"securitydiff/internal/core"
)

// These statements deliberately describe one possible effect at a time. No
// report text, tool description, code snippet or credential is interpolated.
type impactText struct{ actor, effect, hint string }

var impacts = map[string]impactText{
	secret:       {"能读取代码的人", "疑似凭据写在代码里，读者可能借此使用服务", "这取决于凭据是否有效、具有什么权限。未验证凭据，也未查询使用记录。"},
	public:       {"打开网页的人", "网页访客可能读到服务端密钥", "变量名像高权限配置。先核对它的用途，再检查构建产物是否真的包含敏感值。"},
	sql:          {"提交查询条件的人", "用户输入可能改变查询范围", "如果输入参与拼接，查询可能返回预期之外的数据。需核实输入来源和参数绑定。"},
	html:         {"查看页面的人", "页面可能把用户文字当成网页代码", "如果内容来自不可信输入，浏览器可能执行额外操作。需核实是否已做安全处理。"},
	shell:        {"提供运行参数的人", "用户输入可能改变程序执行的命令", "需确认谁能提供参数，以及程序是否会把参数当成命令的一部分。"},
	tls:          {"发起连接的应用", "应用可能连接到冒充服务端的设备", "发现关闭证书校验的设置。需确认这条连接是否实际使用它，以及是否有其他身份校验。"},
	guard:        {"未登录或权限不足的人", "原本没有权限的人可能也能完成这项操作", "当前文件中可识别的检查减少了。先核对入口或上层是否仍会检查身份和权限。"},
	mcp:          {"使用工具的助手", "工具说明可能诱导助手执行额外操作", "工具的文字说明不能授予权限。只检查了本地描述，未连接工具或执行指令。"},
	skill:        {"读取技能说明的助手", "助手可能执行你没有要求的操作", "这些文字也可能出自示例。核对它们会不会被当作实际步骤执行。"},
	hidden:       {"读取技能说明的助手", "助手读到的文字可能和屏幕显示不同", "注释、隐藏标记或不可见字符都可能造成差异。请对照原始文件与显示内容。"},
	toolChange:   {"使用该工具的助手", "同一工具给助手的说明变了", "助手可能据此改变调用方式。正常升级也会改说明，需核对预期用途和授权范围。"},
	lodash:       {"使用模板功能的人", "模板组件的版本落在安全公告范围内", "需确认实际安装的版本，以及应用是否使用了公告涉及的模板功能。"},
	log4j:        {"运行日志组件的服务", "日志组件的版本落在安全公告范围内", "需核实运行中的服务是否加载该组件，以及实际使用的版本。"},
	"dependency": {"运行该组件的应用", "依赖版本涉及已知安全公告", "只核对了组件版本。是否会影响用户，还取决于实际部署和使用方式。"},
	"config":     {"使用这项功能的人", "部署配置可能与预期不符", "工具对配置提出了疑问。请结合实际部署范围核对，尚未验证运行时行为。"},
	"other":      {"使用这项功能的人", "这处代码的实际影响需要核实", "请核对规则和使用场景。当前证据不足以判断哪些用户会受到影响。"},
}

func classification(ruleID string) string {
	if _, ok := catalog[ruleID]; ok {
		return ruleID
	}
	switch ruleID {
	case "semgrep.tls-python", "semgrep.tls-node", "semgrep.tls-go":
		return tls
	case "semgrep.html-write":
		return html
	case "semgrep.shell-python":
		return shell
	case "semgrep.sql-python":
		return sql
	}
	switch {
	case strings.HasPrefix(ruleID, "trivy.secret."):
		return secret
	case strings.HasPrefix(ruleID, "trivy.dependency."), strings.HasPrefix(ruleID, "opensca.dependency."):
		return "dependency"
	case strings.HasPrefix(ruleID, "trivy.config."):
		return "config"
	}
	return "other"
}

func sharingImpact(rows []core.AccessRow) *core.Impact {
	effect := "持链接的非成员可下载原件"
	hint := "若服务端按此配置放行，访客可把原件存到本地。之后撤销链接，通常也收不回这份副本。"
	if len(rows) == 0 {
		effect = "需要核对分享链接的下载权限"
		hint = "旧报告缺少完整的权限对比，请重新检查当前配置。"
	}
	return &core.Impact{Actor: "持链接的非成员", Effect: effect, Hint: hint, Rows: rows}
}

// Enrich attaches presentation-only impact summaries, including to old local
// reports. Never change a report ID, an existing choice or a detection result.
func Enrich(r *core.Report) {
	if r == nil {
		return
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Impact != nil {
			continue
		}
		key := classification(f.Rule)
		if key == sharing {
			f.Impact = sharingImpact(legacyAccess(f.Evidence))
			continue
		}
		text := impacts[key]
		f.Impact = &core.Impact{Actor: text.actor, Effect: text.effect, Hint: text.hint}
	}
}

// Version 0.1 emitted four controlled rows for a full two-action expansion.
// Do not infer "denied" from missing rows, arbitrary text or empty arrays.
func legacyAccess(evidence []core.Evidence) []core.AccessRow {
	if len(evidence) != 4 {
		return nil
	}
	rows := []core.AccessRow{{Key: "preview", Label: "预览样片"}, {Key: "download", Label: "下载原件"}}
	for _, e := range evidence {
		if e.Line < 1 {
			return nil
		}
		for i := range rows {
			row := &rows[i]
			switch {
			case e.Kind == "del" && e.Text == `"`+row.Key+`": ["member"]`:
				row.Before = "deny"
			case e.Kind == "add" && (e.Text == `"`+row.Key+`": ["member", "link"]` || e.Text == `"`+row.Key+`": ["link"]`):
				row.After = "allow"
				row.Line = e.Line
			}
		}
	}
	for _, row := range rows {
		if row.Before == "" || row.After == "" {
			return nil
		}
	}
	return rows
}
