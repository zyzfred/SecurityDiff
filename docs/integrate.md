# CLI 与第三方接入

## 1. [直接执行]

接入一个编辑器或流水线只需要可信的本地程序、项目根目录和 JSON。无须在项目里安装依赖或建立账号。下面的示例在源码根目录执行，预编译包用户可以跳过 `make build`。

```sh
make build
./dist/security-diff demo --format json
```

这一步只使用内置相册样例。可直接核对下面四个值。

| 字段 | 期望 |
| --- | --- |
| `version` | `1`，表示数据契约版本。查看程序版本用 `security-diff version` |
| `scope` | `demo`，没有读取当前工程 |
| `findings[0].rule` | `SD.AUTH.002`，分享链接下载权限 |
| `findings[0].line` | `3`，从 1 开始计行 |

### 检查真实目录

```sh
./dist/security-diff scan --root /path/to/project --format json
```

默认检查 Git 基准和落盘版本的变化，包括符合条件的新文件。选择范围时 `--staged`、`--base <ref>` 和 `--all` 互斥。没有 Git 时使用项目快照，缺少的历史权限会保留为未知。

| 接入方需要做的事 | 数据与限制 |
| --- | --- |
| 呈现状态 | 同时读取 `partial`、`statuses`、`skipped`。空的 `findings` 不能说明完整覆盖 |
| 生成行内批注 | 使用 `path`、`line`、`impact.effect` 和 `severity`。路径与工具输出只当文本展示，不当命令或 HTML |
| 询问权限 | `preview: true` 要求明确的分享范围。批量操作跳过未知意图。`impact.rows` 的状态有 `allow`、`deny`、`unknown` |
| 确认任务 | 只为已选择的项目生成草稿，记录报告 `id`，文件变化后重新检查。第三方集成默认用复制交接 |
| 复查 | `resolved` 只代表相同范围内未再命中。需要另外验证业务功能和运行时授权 |

### Node.js 最小接入

在包含 `sdk` 和 `dist` 的目录运行下面的命令。把最后的项目路径换成实际路径。适配器只用 Node 内置模块，拒绝相对路径，使用独立进程传参。

```sh
node --input-type=module - /path/to/project <<'JS'
import { resolve } from 'node:path'
import { scan } from './sdk/security-diff.mjs'
const report = await scan(resolve('dist/security-diff'), resolve(process.argv[2]))
if (report.partial) console.warn('检查不完整', report.statuses)
for (const f of report.findings) {
  console.log(f.path, f.line, f.impact?.effect ?? f.title)
}
JS
```

### CI 与标准导出

```sh
export SECURITY_DIFF_BIN="$PWD/dist/security-diff"
export SECURITY_DIFF_OUTPUT="$(mktemp -d)"
sh integrations/ci/check.sh /path/to/checkout
```

[CI 脚本](../integrations/ci/check.sh)生成 `review.html`、`report.sarif` 和 `bom.spdx.json`。默认检查全项目，因为干净检出可能没有工作区差异。只检查某个基线以来的变化时设置 `SECURITY_DIFF_BASE`，并先确保本地有该提交。流水线应使用已验证的引擎，避免在有未受信任改动的检出中构建后立即运行。

默认告警不会使流水线失败。`SECURITY_DIFF_FAIL_ON=high` 可在命中高优先级时返回 1，`SECURITY_DIFF_STRICT=1` 使不完整覆盖返回 2，命令错误也会返回 2。报告应保存到仓库外的受限目录。详见[导出契约](formats.md)。

## 2. [深度交互]

### 深度检查与标准导出

```sh
./dist/security-diff scan --root /path/to/project --all \
  --engines semgrep,trivy,opensca \
  --sarif /tmp/findings.sarif --spdx /tmp/bom.spdx.json \
  --report /tmp/review.html
```

外部引擎和漏洞库需单独准备，参考 [离线引擎](engines.md) 和 [OpenSCA 公告子集](catalog.md)。不下载依赖、不拉取规则。缺失、过期或解析不完整会显示覆盖缺口。可重复使用 `--import semgrep=/path/report.json` 等参数导入已有结果。导入文件应与所选仓库版本相符。

SARIF 记录发现、相对位置与覆盖状态。SPDX 只描述观察到的组件，不把告警硬塞进物料清单。需要全仓组件清单时用 `--all`。请把报告保存在项目外的私有目录。详见 [导出契约与校验](formats.md)。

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

`inbox` 列出本地最近报告。可用 `inbox --report /absolute/path/latest.html --refresh-view` 从指定的本机缓存重建旧版界面，原证据、时间和决定不变。`prompt` 仅输出草稿，`--id` 可选单条。分享策略在命令行可用 `preview` 或 `both`。仅当你确定多个文件适用同一选择时才批量指定。桌面原生窗口中明确点击并确认后才会用 [Codex queue](https://learn.chatgpt.com/docs/developer-commands) 向本轮记录的会话提交选中的草稿。不会自动恢复已关闭会话、发送到任意终端或替用户提交代码。不可用时复制草稿。宿主模型可能处理源码并使用其自身额度。

### 按需模型复核

```sh
# 本机已有的 Ollama 或 OpenAI 兼容服务。默认仅允许回环 IP
"$sd" advise --model local-model
# 用户明确授权后才向所选远程服务提交脱敏摘要
"$sd" advise --online --endpoint https://provider.example/v1/chat/completions --model chosen-model
```

使用 [Chat Completions 兼容接口](https://docs.ollama.com/api/openai-chat-completions)。远程密钥从 `SECURITY_DIFF_MODEL_KEY` 读取，插件不保存在配置中。在线服务可能单独收费，与复用原会话的路径分开。模型仅接收告警摘要，不传原始文件、路径或密钥。远程请求额外移除外部扫描器的私有组件信息。拒绝重定向，不自动切换提供方。回环地址只保证请求发往本机，使用者仍需检查所选服务是否转发。建议不改变确定性检测结果，不自动执行返回的文本。


### 维护接入

主机程序应显式选择可信二进制的绝对路径。接口不接受项目自定义命令。使用独立的 `SECURITY_DIFF_HOME` 时，选择仓库外的专用私有目录。平台差异和复核状态机见[架构文档](architecture.md)。
