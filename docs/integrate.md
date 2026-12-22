# CLI 与第三方接入

在源码根目录运行示例。使用预编译包时可跳过 `make build`。引擎向标准输出写入一份 JSON，错误信息写入标准错误。

```sh
make build
./dist/security-diff demo --format json
```

演示只读取内置相册样例。下面四个字段可用来检查集成是否正常。

| 字段 | 期望 |
| --- | --- |
| `version` | `1`，表示数据契约版本。查看程序版本用 `security-diff version` |
| `scope` | `demo`，没有读取当前工程 |
| `findings[0].rule` | `SD.AUTH.002`，分享链接下载权限 |
| `findings[0].line` | `3`，从 1 开始计行 |

## 检查项目目录

```sh
./dist/security-diff scan --root /path/to/project --format json
```

默认检查 Git 基准和落盘版本的变化，包括符合条件的新文件。选择范围时 `--staged`、`--base <ref>` 和 `--all` 互斥。没有 Git 时使用项目快照，缺少的历史权限会保留为未知。

| 接入方需要做的事 | 数据与限制 |
| --- | --- |
| 呈现状态 | 同时读取 `partial`、`statuses`、`skipped`。空的 `findings` 不能说明完整覆盖 |
| 定位未检查的文件 | 可选数组 `gaps` 最多包含 20 条原因。展示 `reason` 和可用的 `path`，不附加行号。旧报告可能只有计数 |
| 生成行内批注 | 使用 `path`、`line`、`impact.effect` 和 `severity`。路径与工具输出只当文本展示，不当命令或 HTML |
| 询问权限 | `preview: true` 要求明确的分享范围。批量操作跳过未知意图。`impact.rows` 的状态有 `allow`、`deny`、`unknown` |
| 确认任务 | 只为已选择的项目生成草稿，记录报告 `id`，文件变化后重新检查。第三方集成默认用复制交接 |
| 复查 | `resolved` 只代表相同范围内未再命中。需要另外验证业务功能和运行时授权 |

`scope` 可以是 `workspace`、`staged`、`range`、`project`、`turn` 或 `demo`。`impact` 描述受影响的对象、行为和复核建议。权限行的 `before` 与 `after` 会在证据不足时标为 `unknown`。`packages` 只列出扫描范围内观察到的组件。

## 在 Node.js 中调用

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

## CI 与标准导出

```sh
export SECURITY_DIFF_BIN="$PWD/dist/security-diff"
export SECURITY_DIFF_OUTPUT="$(mktemp -d)"
sh integrations/ci/check.sh /path/to/checkout
```

[CI 脚本](../integrations/ci/check.sh)生成 `review.html`、`report.sarif` 和 `bom.spdx.json`。默认检查全项目，因为干净检出可能没有工作区差异。只检查某个基线以来的变化时设置 `SECURITY_DIFF_BASE`，并先确保本地有该提交。流水线应使用已验证的引擎，避免在有未受信任改动的检出中构建后立即运行。

默认告警不会使流水线失败。`SECURITY_DIFF_FAIL_ON=high` 可在命中高优先级时返回 1，`SECURITY_DIFF_STRICT=1` 使不完整覆盖返回 2，命令错误也会返回 2。报告应保存到仓库外的受限目录。详见[导出契约](formats.md)。

## 调用外部扫描器并导出报告

```sh
out="$(mktemp -d)"
./dist/security-diff scan --root /path/to/project --all \
  --engines semgrep,trivy,opensca \
  --sarif "$out/findings.sarif" --spdx "$out/bom.spdx.json" \
  --report "$out/review.html"
```

外部引擎和漏洞库需单独准备，参考 [离线引擎](engines.md) 和 [OpenSCA 公告子集](catalog.md)。不下载依赖、不拉取规则。缺失、过期或解析不完整会显示覆盖缺口。可重复使用 `--import semgrep=/path/report.json` 等参数导入已有结果。导入文件应与所选仓库版本相符。

SARIF 记录发现、相对位置和覆盖状态。SPDX 列出本次扫描识别的组件。要生成全仓组件清单，请使用 `--all`，并将结果保存到项目外的私有目录。见[导出格式与校验](formats.md)。

## 生成草稿与复查

在项目目录中运行以下命令。`prompt` 只输出草稿。指定 `--id` 可选择单条发现，`--choice preview` 保留链接预览，`--choice both` 同时保留预览和下载。若多个文件的授权要求不同，请逐条处理。

```sh
sd="$HOME/.security-diff/bin/security-diff"
"$sd" scan --report auto
"$sd" prompt --choice preview
```

应用改动后，运行 `"$sd" recheck` 复查。这里使用相同的检测基线，仍需运行项目自己的权限测试。

以下命令分别用于查看、保存和删除项目级约定。`--path` 使用相对项目根目录的路径。

```sh
"$sd" memory
"$sd" memory --path gallery/access.json --choice preview
"$sd" memory --path gallery/access.json --choice forget
```

只有用户在原生窗口确认全文后，插件才会通过 [Codex queue](https://learn.chatgpt.com/docs/developer-commands) 把选中任务交给原会话。无法核实目标时可以手动复制。插件不会自动恢复已关闭的会话或向任意终端输入内容。

## 可选的模型复核

在已有报告的项目内运行。远程请求需明确指定 `--online` 和可信端点。示例中的远程地址仅作占位。

```sh
sd="$HOME/.security-diff/bin/security-diff"
# 本机已有的 Ollama 或 OpenAI 兼容服务。默认仅允许回环 IP
"$sd" advise --model local-model
# 用户明确授权后才向所选远程服务提交脱敏摘要
"$sd" advise --online --endpoint https://provider.example/v1/chat/completions --model chosen-model
```

使用 [Chat Completions 兼容接口](https://docs.ollama.com/api/openai-chat-completions)。远程密钥从 `SECURITY_DIFF_MODEL_KEY` 读取，插件不保存在配置中。在线服务可能单独收费，与复用原会话的路径分开。模型仅接收告警摘要，不传原始文件、路径或密钥。远程请求额外移除外部扫描器的私有组件信息。拒绝重定向，不自动切换提供方。回环地址只保证请求发往本机，使用者仍需检查所选服务是否转发。建议不改变确定性检测结果，不自动执行返回的文本。

## 进程和数据目录

主机程序应显式选择可信二进制的绝对路径。接口不接受项目自定义命令。使用独立的 `SECURITY_DIFF_HOME` 时，选择仓库外的专用私有目录。平台差异和复核状态机见[架构文档](architecture.md)。
