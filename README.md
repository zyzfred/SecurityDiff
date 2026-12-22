# <img src="docs/assets/mark.svg" width="32" alt=""> Tiny432 · 小小

[在线演示](https://zyzfred.github.io/SecurityDiff/) · [离线演示](https://github.com/zyzfred/SecurityDiff/releases/download/v0.3.0/security-diff.html) · [下载 v0.3.0](https://github.com/zyzfred/SecurityDiff/releases/tag/v0.3.0) · [English](README.en.md)

Tiny432 在本机检查代码变更。编程助手完成一轮任务，或编辑器保存文件后，Tiny432 会标出需要复核的行，说明可能影响谁。你选择要保留的行为，再把修复草稿交给助手。

内置检查无需账号、API 密钥或联网模型。插件不自动改文件，不收集遥测数据。

## 一条分享链接，多了什么权限？

相册的 `preview` 和 `download` 都加了 `link`。如果服务端按这份配置授权，拿到链接的非成员就能保存原件。撤销链接后，已经下载的副本仍在对方手里。

[![第 3 行开放了原件下载。选择“仅预览”后，表格对比改动前、当前和拟调整的权限。](docs/assets/preview.png)](https://zyzfred.github.io/SecurityDiff/)

在[演示](https://zyzfred.github.io/SecurityDiff/)里点击第 3 行的「访客可下载」，再点「模拟下载原件」。选「仅预览」后打开草稿，确认访客仍能预览，下载原件的权限只留给成员。若分享本来就包含下载，可选「预览和下载」只补测试，或点「本次忽略」。

演示使用合成数据，不会读取你的仓库或发送任务。要用真实 Git 差异验证修复前后的结果，见[相册练习](docs/first-check.md)。

## 安装

[v0.3.0 预览版](https://github.com/zyzfred/SecurityDiff/releases/tag/v0.3.0)的预编译包适用于 Apple 芯片 Mac。桌面应用要求 macOS 13 或更高版本，使用本地签名，未做 Apple 公证。其他平台可以从源码构建 CLI。

| 环境 | 安装方式 | 查看结果 |
| --- | --- | --- |
| Codex | [Mac 安装包](https://github.com/zyzfred/SecurityDiff/releases/download/v0.3.0/security-diff-darwin-arm64.zip) · [安装说明](docs/install.md) | 点菜单栏盾牌打开独立侧窗，核对全文后可提交给原会话 |
| Claude Code | 在同一 Mac 安装包内运行 `python3 scripts/install.py --claude` | 轮次结束后查看报告，复制草稿 |
| VS Code / Cursor | [VSIX](https://github.com/zyzfred/SecurityDiff/releases/download/v0.3.0/security-diff-vscode-darwin-arm64.vsix) · [编辑器设置](docs/editors.md) | 在 Git 差异的工作树一侧点击行内提示 |
| IntelliJ IDEA | [插件 ZIP](https://github.com/zyzfred/SecurityDiff/releases/download/v0.3.0/security-diff-idea-darwin-arm64.zip) · [从磁盘安装](docs/editors.md) | 点击行旁标记、状态栏或 Tools 菜单 |
| 其他工具和 CI | [CLI 与 Node.js 示例](docs/integrate.md) | 读取 JSON，按需导出 SARIF 或 SPDX |

### 接入 Codex

解压 Mac 安装包，进入其中的 `security-diff` 目录。安装需要 Python 3.9+、Git 和本机 Codex。

```sh
python3 scripts/install.py --codex
"$HOME/.security-diff/bin/security-diff" doctor
python3 scripts/check-codex.py
```

在 Codex 的 Hooks 设置或 `/hooks` 中核对 `UserPromptSubmit`、`Stop`、`Interrupt` 绑定的命令，确认信任后新开会话。安全批注显示在 Tiny432 侧窗中，Codex 内置差异页保持原样。[找回报告、排查触发问题或撤销安装](docs/install.md)。

从 v0.3.0 起，切回会话后可以直接问 `$security-diff 上次告警在哪一行？`。侧窗中的「复制位置」会复制项目相对路径和检查时的行号。若只有「检查不完整」提示，展开检查范围查看原因。

### 从源码运行

核心仅依赖 Go 标准库。安装 Go 1.25 和 Git 后，在仓库根目录执行以下命令。它们不会安装钩子。

```sh
make demo
./dist/security-diff demo --format json
```

在本地浏览器打开 [prototype/security-diff.html](prototype/security-diff.html)。检查自己的项目时，把下方路径换成项目目录。

```sh
./dist/security-diff scan --root /path/to/project --report auto
./dist/security-diff open --root /path/to/project
```

## 检查范围与隐私

- [内置规则和离线引擎](docs/engines.md)覆盖部分授权变化、疑似密钥、危险代码模式、依赖版本及 MCP 和 Skill 中的可疑指令。Semgrep、Trivy、OpenSCA 及数据库需另行准备。
- [本地缓存](docs/architecture.md)默认写入 `~/.security-diff`。报告可能包含文件名、组件版本和诊断信息。复制到其他工具或提交给助手前，请检查草稿内容和目标会话。
- [导出格式](docs/formats.md)包括记录发现的 SARIF 2.1.0 和记录组件的 SPDX 2.3 JSON。报告显示「检查不完整」时，先展开检查范围。复查未再命中后，仍需要业务测试验证实际授权。

## 项目资料

[版本记录](CHANGELOG.md) · [参与开发](CONTRIBUTING.md) · [构建与测试](docs/testing.md) · [安全反馈](SECURITY.md) · [Apache-2.0](LICENSE)

项目图形提供[盾牌 SVG](docs/assets/mark.svg)、[透明 PNG](docs/assets/mark.png) 和[中英文字标](docs/assets/tiny432.svg)。Tiny432 是独立开源项目，文中提到的宿主名称仅用于说明兼容性。
