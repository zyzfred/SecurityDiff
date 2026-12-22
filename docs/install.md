# 安装、升级与卸载

从 [GitHub Releases](https://github.com/zyzfred/SecurityDiff/releases/tag/v0.3.0) 下载与目标平台匹配的文件。v0.3.0 的预编译包面向 Apple 芯片 Mac，桌面应用要求 macOS 13+。程序使用本地签名，未经 Apple 公证。如果系统阻止打开，可以从可信源码构建，无需降低系统安全设置。

## 选择安装包

| 用途 | 文件 |
| --- | --- |
| 在浏览器试用 | `security-diff.html` |
| Mac 菜单栏、CLI、Codex 或 Claude Code | `security-diff-darwin-arm64.zip` |
| 从 Codex 本地插件目录安装 | `security-diff-codex-darwin-arm64.zip` |
| [VS Code / Cursor](editors.md) | `security-diff-vscode-darwin-arm64.vsix` |
| [IntelliJ IDEA](editors.md) | `security-diff-idea-darwin-arm64.zip` |
| 从源码构建 | `security-diff-0.3.0-source.zip` |

编辑器包自带引擎。Codex 用户级安装与本地插件目录安装选一种即可，重复安装会触发两次检查。GitHub 自动生成的 **Source code** 下载项不含预编译程序。

## Mac 安装包

将 Mac 安装包与同一版本的 [SHA256SUMS](https://github.com/zyzfred/SecurityDiff/releases/download/v0.3.0/SHA256SUMS) 放在一起。运行校验命令，确认显示 `OK` 后再解压。

```sh
grep '  security-diff-darwin-arm64\.zip$' SHA256SUMS | shasum -a 256 -c -
```

```sh
unzip security-diff-darwin-arm64.zip -d preview-0.3.0
cd preview-0.3.0/security-diff
./dist/security-diff version
```

版本号应为 `0.3.0`。只使用 CLI 或运行[相册练习](first-check.md)时，到这里即可。

从源码安装时，在源码根目录用 Go 1.25 和 Git 运行 `make build`。如需 Mac 桌面应用，另需 Swift 6 和 macOS SDK，改用 `make mac`。

## Codex 用户级安装

以下安装命令需要 Python 3.9+。在解压目录或完成构建的源码根目录执行。

```sh
python3 scripts/install.py --codex
"$HOME/.security-diff/bin/security-diff" doctor
python3 scripts/check-codex.py
```

安装器将程序写入 `~/.security-diff/bin`，合并用户级 `hooks.json` 并安装 `skills/security-diff/SKILL.md`。修改已有配置前会备份到 `~/.security-diff/backups`。安装器保留 `config.toml` 和宿主信任设置。

在 Codex 的 Hooks 设置或 `/hooks` 中检查 `UserPromptSubmit`、`Stop` 和 `Interrupt`。它们应指向本机安装的 `security-diff hook --host codex`。用户级钩子会影响其他项目，逐项审阅后再决定是否信任。重新打开会话以加载配置。详见 [Codex Hooks](https://learn.chatgpt.com/docs/hooks)。

`check-codex.py` 默认检查 PATH 中的 Codex。桌面内置 CLI 与独立 CLI 可能不同，可用 `--codex /absolute/path/to/codex` 指定。退出码 3 表示仍需启用或信任钩子，2 表示未发现完整配置。

## Codex 本地插件目录

将 `security-diff-codex-darwin-arm64.zip` 解压到长期保留的可信目录。进入其中的 `security-diff` 子目录后执行以下命令。

```sh
codex plugin marketplace add "$PWD"
codex plugin add security-diff@security-diff-local
```

插件目录中已有引擎和桌面应用，钩子仍需在宿主中审阅。此命令只适用于该独立插件包。

## Claude Code

在 Mac 安装包或已构建的源码目录运行 `python3 scripts/install.py --claude`，安装器会合并 `UserPromptSubmit` 和 `Stop` 两个事件。核对配置并重启 Claude Code。检查完成后，在报告里选择要处理的项，再将草稿复制到会话。

若已单独安装 CLI，也可以使用 [Claude 插件目录](../integrations/claude)。该目录的钩子依赖 `~/.security-diff/bin/security-diff`，与用户级安装方式二选一。

## 在 Mac 上找回报告

**切回 Codex 会话后**，输入 `$security-diff 上次弹窗在哪个文件哪一行？`。如果记得提示卡上的 8 位报告编号，输入 `$security-diff 定位 a1b2c3d4`，把示例编号换成自己的。回查只读本机记录，保留当时的行号。修改文件后，先核对当前代码。

有待确认的变化时，点击「查看差异」打开侧窗。文件栏显示项目相对路径和行号，点「复制位置」可得到 `gallery/access.json:3` 这样的文本。若有多条告警，通过「查看列表」或前后箭头切换。

若显示「0 项命中 · 检查不完整」，点「查看范围」看未检查的文件和原因。跳过整个文件时没有可定位的风险行。旧版只保存了跳过项的数量。提示卡约 30 秒后收起，点「稍后」也能收起。完整检查没有命中时，插件不会弹窗。

- **菜单栏**　点盾牌按项目和时间选择。菜单最多显示 24 份记录，第 7 份起列在「更多记录」。数字合计非归档报告的发现数，同一项目的不同会话分别计数。
- **Finder**　用户级安装保留路径 `~/Applications/Security Diff.app`，显示名为 Tiny432 · 小小。安装时加 `--no-menu` 可跳过复制。若从 Codex 本地插件目录安装，应用在插件的 `bin` 下。
- **终端**　在原项目目录运行 `where` 查找本项目各会话保留的告警和检查不完整记录。能识别当前 Codex 会话时，其记录优先显示。每次最多列出 24 份，按编号查询时先筛选再计数。若所在目录不同，用 `--root` 指定原项目目录。

```sh
sd="$HOME/.security-diff/bin/security-diff"
"$sd" where
"$sd" where --id a1b2c3d4
"$sd" inbox
```

`inbox` 列出最近各项目的记录。`open` 打开项目最近的检查，可能来自另一会话。要打开指定记录，用 `"$sd" open --report "/absolute/path/latest.html"`，替换为刚查到的报告路径。归档只供查看。关闭侧窗后菜单栏图标仍在，点「退出 Tiny432」可退出应用。应用不设登录启动项。

以上定位功能从 v0.3.0 起提供。若旧版的 `"$sd" help` 中没有该命令，先用 `"$sd" inbox` 查询，再按报告路径打开。

## 常见问题

| 现象 | 处理方法 |
| --- | --- |
| Codex 差异页没有安全提示 | Tiny432 使用独立侧窗。先看菜单栏和 `inbox`。如果没有记录，检查钩子是否已启用并受信任，以及文件是否已保存 |
| 找不到「交给原会话」 | 演示、归档、静态网页、其他宿主或未绑定会话的手动检查都不提供该操作。支持复制时，可手动粘贴草稿 |
| 复制或提交停用 | 如果出现「查看最新」，先核对保留的旧草稿，再切换报告。文件发生变化时需要复查。没有待处理任务或任务已提交时，提交按钮也不可用 |
| 检查不完整 | 展开「检查范围」，查看跳过的文件以及[工具和数据库状态](engines.md) |

## 升级与卸载

升级前先从菜单栏退出旧版，使用原安装方式更新，再核对钩子。要更新旧报告的显示样式，可运行 `"$sd" inbox --report "/absolute/path/latest.html" --refresh-view`。该命令保留检测时间、原始证据和已有选择。

| 已安装的组件 | 移除方法 |
| --- | --- |
| Codex 用户级钩子与技能 | `python3 scripts/install.py --codex --detach` |
| Claude Code 用户级钩子与技能 | `python3 scripts/install.py --claude --detach` |
| Codex 本地插件 | `codex plugin remove security-diff@security-diff-local` |
| 编辑器扩展 | 在编辑器的扩展或插件管理页卸载 Tiny432 |

`--detach` 只移除安装器管理的钩子和技能。应用、程序、报告、配置备份和项目选择仍保留在本机，详见[本地数据与权限](architecture.md)。
