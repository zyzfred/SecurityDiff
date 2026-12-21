# Security Diff

AI 交付一轮代码之后，看看谁多了什么权限，哪些秘密可能暴露，哪些依赖值得检查。选择要保留的功能，生成修复草稿，确认后再交给正在使用的助手。

**本地优先 · 无账号 · 无遥测 · 无后台扫描服务 · 不自动改代码**

## 1. [直接执行]

### 先看第 3 行

[相册样例](prototype/security-diff.html)的预览和原件下载各多出一个 `link`。由本地扫描逻辑生成的示例可以直接在浏览器打开。第 3 行会标出「访客可下载」。点「模拟下载原件」，再选「仅预览」。对比表会保留链接预览，拟收回下载原件的能力，成员仍可下载。这里没有发起真实下载，也不会自动提交。

macOS 桌面版在轮次结束发现问题时显示短卡。点「查看差异」展开原生侧窗。错过卡片可点击菜单栏盾牌，或在项目中运行 `security-diff open`。关闭详情后，菜单栏进程保留到手动退出。浏览器静态报告可复制草稿，无法核验当前文件或向会话提交。

[桌面入口与退出方式](docs/macos.md) · [三处交互改动与测试条件](docs/ux-validation.md)

### 先运行一次

源码构建需要 Go 1.25 和 Git。核心没有第三方 Go 依赖。预编译包可跳过构建。

```sh
make build
./dist/security-diff version
./dist/security-diff scan --root /path/to/project --report auto
./dist/security-diff open --root /path/to/project
```

默认扫描 Git 基线与当前落盘结果的差异，含符合条件的新文件。仅检查暂存版本用 `--staged`，检查指定提交到当前工作树用 `--base <ref>`，检查全项目用 `--all`。无 Git 时用项目快照，忽略构建产物和依赖目录。对于非 Git 目录，没有被 Git 忽略的文件清单可供参考，请指向具体项目。

### 接入编程工具

| 宿主 | 安装或使用方式 | 用户实际看到的内容 |
| --- | --- | --- |
| Codex 桌面端与 CLI | 见下方用户级安装 | 风险摘要卡、菜单栏历史和独立侧窗。核对全文后可提交给原会话 |
| Claude Code | `python3 scripts/install.py --claude`，或使用 [Claude 插件](integrations/claude) | 异步轮次检查，选择后复制草稿 |
| VS Code / Cursor | 安装对应平台的 VSIX | 状态栏、Git 工作树侧行内影响、原地权限选择和交互报告 |
| IntelliJ IDEA | 从磁盘安装对应平台的 ZIP | 状态栏、行内影响、行旁标记和本地报告 |
| CI | [通用脚本](integrations/ci/check.sh) | HTML、SARIF 2.1.0、SPDX 2.3 JSON，退出门槛可选 |
| 其他工具 | CLI `--format json` 或 [Node SDK](sdk/security-diff.mjs) | 一次进程调用返回版本化的结构化结果 |

更多细节见 [编辑器安装与调试](docs/editors.md) 和 [产品验收与覆盖边界](docs/product.md)。请只选一种同宿主自动触发方式，避免重复扫描。

### 安装到本机 Codex

macOS 源码构建需要 Swift 6 工具链与 macOS 13 或更新系统，已包含 `dist/security-diff-mac` 的本机发行包可跳过 `make mac`。安装脚本使用 Python 3.9+。请从可信来源构建或校验发布包。

```sh
make mac
python3 scripts/install.py --codex
"$HOME/.security-diff/bin/security-diff" doctor
python3 scripts/check-codex.py
```

安装器复制本地二进制。在标准用户目录安装时，还会把桌面入口放到 `~/Applications/Security Diff.app`。`--no-menu` 跳过这一步，不删除已安装的应用。`--codex` 选项会添加用户级 `hooks.json` 和 `skills/security-diff/SKILL.md`，保留现有通知、授权和 `config.toml`。有旧配置时先在 `~/.security-diff/backups` 备份。已有同名自定义 Skill 时拒绝替换。

在桌面端从 **Settings → Hooks** 或输入框附近的 **Review hooks** 检查。也可以在 Codex CLI 运行 `/hooks`，逐项检查并信任指向本机安装路径的 `UserPromptSubmit`、`Stop` 和 `Interrupt`。未信任时 Codex 跳过这些钩子。重新打开对话以加载。检查脚本仅调用宿主的发现接口。退出码 3 表示仍需信任，2 表示未完整发现。见 [Codex Hooks](https://learn.chatgpt.com/docs/hooks)。

安装会影响后续本机 Codex 项目。用户级钩子也可能在未信任的项目触发，程序只读文件、拒绝项目内执行器、不启动项目代码。默认自动检查只用内置规则，发现问题或覆盖不完整时，macOS 给出非激活提示。Stop 钩子还返回简短系统摘要，显示时机由宿主决定。Codex 的内置差异控件保持原样。Security Diff 的原生侧窗按文件和行号显示相应的安全批注。

**撤销自动接入** 用 `python3 scripts/install.py --codex --detach`，Claude Code 同理。仅移除本项目管理的钩子和 Skill，保留程序、报告和本地选择。可在宿主中随时禁用钩子。该安装脚本面向 macOS/Linux 用户目录，其他系统优先使用 CLI 和匹配的编辑器包。


### 可选的 Codex 本地插件目录

若要测试接近市场分发的方式，解压适配本机的 `security-diff-codex-darwin-arm64.zip` 到固定目录。进入解压出的 `security-diff` 子目录，执行以下命令。已通过上面的安装器接入 Codex 时，请勿重复安装。

```sh
codex plugin marketplace add "$PWD"
codex plugin add security-diff@security-diff-local
```

本地市场包在插件目录内自带同一套 macOS 应用与检查引擎，无需再安装用户级版本。受信任的本地路径需要保留，钩子同样需要人工确认。它是手动安装包，含钩子版本未提交到[公共插件目录](https://developers.openai.com/plugins/build/plugins#bundled-mcp-servers-and-lifecycle-hooks)。卸载可用 `codex plugin remove security-diff@security-diff-local`。

### 深度检查与标准导出

```sh
./dist/security-diff scan --root /path/to/project --all \
  --engines semgrep,trivy,opensca \
  --sarif /tmp/findings.sarif --spdx /tmp/bom.spdx.json \
  --report /tmp/review.html
```

外部引擎和漏洞库需单独准备，参考 [离线引擎](docs/engines.md) 和 [OpenSCA 公告子集](docs/catalog.md)。不下载依赖、不拉取规则。缺失、过期或解析不完整会显示覆盖缺口。可重复使用 `--import semgrep=/path/report.json` 等参数导入已有结果。导入文件应与所选仓库版本相符。

SARIF 记录发现、相对位置与覆盖状态。SPDX 只描述观察到的组件，不把告警硬塞进物料清单。需要全仓组件清单时用 `--all`。请把报告保存在项目外的私有目录。详见 [导出契约与校验](docs/formats.md)。

### 用户控制修复

```sh
sd="$HOME/.security-diff/bin/security-diff"
"$sd" inbox
"$sd" scan --report auto
"$sd" prompt --choice preview
"$sd" recheck
"$sd" memory
"$sd" memory --path gallery/access.json --choice preview
"$sd" memory --path gallery/access.json --choice forget
```

`inbox` 列出本地最近报告。可用 `inbox --report /absolute/path/latest.html --refresh-view` 从指定的本机缓存重建旧版界面，原证据、时间和决定不变。`prompt` 仅输出草稿，`--id` 可选单条。分享策略在命令行可用 `preview` 或 `both`。仅当你确定多个文件适用同一选择时才批量指定。桌面原生窗口中明确点击并确认后，才会用 [Codex queue](https://learn.chatgpt.com/docs/developer-commands) 向本轮记录的会话提交选中的草稿。不会自动恢复已关闭会话、发送到任意终端或替用户提交代码。不可用时复制草稿。宿主模型可能处理源码并使用其自身额度。

### 按需模型复核

```sh
# 本机已有的 Ollama 或 OpenAI 兼容服务。默认仅允许回环 IP
"$sd" advise --model local-model
# 用户明确授权后才向所选远程服务提交脱敏摘要
"$sd" advise --online --endpoint https://provider.example/v1/chat/completions --model chosen-model
```

使用 [Chat Completions 兼容接口](https://docs.ollama.com/api/openai-chat-completions)。远程密钥从 `SECURITY_DIFF_MODEL_KEY` 读取，插件不保存在配置中。在线服务可能单独收费，与复用原会话的路径分开。模型仅接收告警摘要，不传原始文件、路径或密钥。远程请求额外移除外部扫描器的私有组件信息。拒绝重定向，不自动切换提供方。回环地址只保证请求发往本机，使用者仍需检查所选服务是否转发。建议不改变确定性检测结果，不自动执行返回的文本。

## 2. [深度交互]

### 嵌入与维护

```js
import {scan} from './sdk/security-diff.mjs'
const result = await scan('/trusted/bin/security-diff', '/path/to/project')
console.log(result.partial, result.findings.length)
```

```sh
export SECURITY_DIFF_BIN=/trusted/bin/security-diff
export SECURITY_DIFF_OUTPUT=/private/artifacts/security-diff
export SECURITY_DIFF_BASE=origin/main
sh integrations/ci/check.sh /path/to/checkout
```

CI 未指定基线时检查全项目，避免在干净检出上得到空结果。使用合并基线的场景先准备可用的基线提交。默认发现不阻塞，`--fail-on high` 可选用 1 表示超出门槛，`--strict` 以 2 表示覆盖不完整。命令或输入错误也返回 2。自动钩子无条件放行。

- [检测规则、交互决策与验收](docs/product.md)
- [数据流、状态机与本地隐私边界](docs/architecture.md)
- [构建与测试](docs/testing.md)
- [Apache License 2.0](LICENSE)

安全审查是辅助判断。匹配到的模式可能有合理用途，静态规则无法证明线上可达性、用户业务意图或完整安全性。未命中、复扫通过和业务验收通过需要分别记录。
