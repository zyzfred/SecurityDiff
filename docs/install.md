# 安装、升级与撤销

## 1. [直接执行]

### 选对文件

从 [v0.2.0 版本页](https://github.com/zyzfred/SecurityDiff/releases/tag/v0.2.0)下载需要的文件。GitHub 自动附带的 **Source code** 是源码快照，没有预编译程序。

| 文件 | 用途 |
| --- | --- |
| `security-diff.html` | 直接打开的合成演示，无需安装 |
| `security-diff-darwin-arm64.zip` | Apple 芯片 Mac 的 CLI、菜单栏应用、安装脚本以及 Claude Code 接入 |
| `security-diff-codex-darwin-arm64.zip` | 独立的 Codex 本地插件目录，和上一行的用户级接入二选一 |
| `security-diff-vscode-darwin-arm64.vsix` | [VS Code / Cursor 安装步骤](editors.md)，无需再装 CLI |
| `security-diff-idea-darwin-arm64.zip` | [IDEA 从磁盘安装](editors.md)，直接选择 ZIP |
| `security-diff-0.2.0-source.zip` | 含交互演示、测试、SDK 和构建脚本的源码包 |
| `SHA256SUMS` | 同版发布文件的 SHA-256 摘要 |

Mac 桌面应用需要 macOS 13+，宿主安装脚本需要 Python 3.9+，Git 项目需要本机 Git。预编译程序使用本地签名，未经 Apple 公证。如果系统阻止打开，可从核对过的源码本地构建。无需为运行本项目降低系统安全设置。

将 Mac 包和 `SHA256SUMS` 放在同一目录。下面的命令只验证这个包，成功后解压至一个新目录，避免覆盖旧安装文件。校验和可以帮助发现传输损坏，仍需核实下载来源。

```sh
grep '  security-diff-darwin-arm64\.zip$' SHA256SUMS | shasum -a 256 -c -
unzip security-diff-darwin-arm64.zip -d preview-0.2.0
cd preview-0.2.0/security-diff
./dist/security-diff version
```

应输出 `0.2.0`。只做[离线验收](first-check.md)或调用 CLI 时，到这里就可以开始。

### 源码路径

在可信的源码根目录使用 Go 1.25。只要 CLI 时运行 `make build`。macOS 桌面版另需 Swift 6 与 macOS SDK，运行 `make mac` 会构建 CLI 和桌面应用。命令完成后仍在源码根目录执行下面的安装步骤。

### Codex 用户级安装

```sh
python3 scripts/install.py --codex
"$HOME/.security-diff/bin/security-diff" doctor
python3 scripts/check-codex.py
```

安装器复制本地程序，合并用户级 `hooks.json`，安装 `skills/security-diff/SKILL.md`。已有配置变动前会在 `~/.security-diff/backups` 备份。不会修改 `config.toml`、账号或信任设置。应用显示名为 **Tiny432 · 小小**。为了兼容已有安装，标准用户目录仍复制到 `~/Applications/Security Diff.app`，`--no-menu` 可跳过复制。项目展示名和技术路径的对应关系见[项目标识](brand.md)。

1. 在桌面端 Hooks 设置或 CLI 的 `/hooks` 中检查 `UserPromptSubmit`、`Stop` 和 `Interrupt`。三者应指向受信任的本机 `security-diff hook --host codex`。用户级钩子影响后续本机项目，逐条审阅后再决定是否信任。
2. 新开会话并完成一次文件改动。出现需要确认的变化或部分覆盖时，Mac 会显示提示。错过时可从菜单栏盾牌找回。宿主自己决定异步摘要的显示时机。参考 [Codex Hooks](https://learn.chatgpt.com/docs/hooks)。
3. 点击报告中的处理选项。只有可核实的 Codex 会话才可在原生确认框交接，默认取消。浏览器静态报告只能复制。详见[桌面操作](macos.md)。

`check-codex.py` 默认检查 PATH 中的 Codex。桌面内置 CLI 与独立 CLI 可能不同，可以用 `--codex /absolute/path/to/codex` 指定。返回 3 表示等待人工信任或启用，2 表示未发现完整配置。它不会代替用户授权。

### Codex 本地插件目录

仅使用独立的 `security-diff-codex-darwin-arm64.zip`。将其解压到长期保留的可信路径，进入解压后的 `security-diff` 子目录。不要在 Mac 用户级安装包或普通源码目录里执行这两条命令。

```sh
codex plugin marketplace add "$PWD"
codex plugin add security-diff@security-diff-local
```

这个包自带应用和引擎，钩子仍需人工审阅。它没有上架公共市场。移除时使用 `codex plugin remove security-diff@security-diff-local`，再检查插件目录中是否仍有其他项目依赖该路径。

### Claude Code

```sh
python3 scripts/install.py --claude
```

安装器合并用户设置中的 `UserPromptSubmit` 和 `Stop`。如已通过其他方式安装 CLI，也可使用 [Claude 插件目录](../integrations/claude)，其中钩子依赖 `~/.security-diff/bin/security-diff`。两种方式选一种。请核对配置后重新打开 Claude Code。使用复制草稿交接。

## 2. [深度交互]

### 排查入口

进入实际改动的工作区目录，使用以下只读检查。`inbox` 跨本机项目列出最近记录，请勿把完整输出粘贴到公开 Issue。

```sh
sd="$HOME/.security-diff/bin/security-diff"
"$sd" doctor
"$sd" inbox
```

| 现象 | 建议核实 |
| --- | --- |
| 只有普通 Codex 差异 | 原生安全侧窗独立显示。先看菜单栏或运行 `"$sd" open`。没有钩子记录时检查信任状态及会话是否重新加载 |
| 提示消失 | 用盾牌选择相应项目和时间，或将 `inbox` 中的完整路径传给 `"$sd" open --report "/absolute/path/latest.html"` |
| 有本地报告却看不到发送按钮 | 演示、静态网页、归档、未绑定原会话的扫描与非 Codex 宿主均不提供该操作 |
| 提交按钮停用 | 检查是否已有新报告、文件已变化、没有待处理任务或原草稿已经提交 |
| 检查显示不完整 | 展开「检查范围」。核对支持的文件类型、跳过项、工具版本与[离线数据库](engines.md) |
| 没有任何弹窗 | 覆盖完整且未命中时保持安静。仅聊天无文件改动时保留上一份有用的记录 |

### 升级与撤销

升级前从菜单栏退出旧应用。在新版安装包内重复原安装命令，再检查实际宿主的钩子。`inbox --report "/absolute/path/latest.html" --refresh-view` 可以根据指定私有缓存重绘旧界面。它不修改原证据、检测时间或权限选择。

运行与你安装方式对应的命令。两种宿主相互独立。

```sh
python3 scripts/install.py --codex --detach
python3 scripts/install.py --claude --detach
```

撤销只移除本项目管理的钩子和技能，保留应用、程序、报告、配置备份和个人选择。可先在宿主中禁用钩子并退出菜单栏应用。删除用户数据前检查是否需要保留项目选择或备份。
