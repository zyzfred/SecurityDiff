# <img src="docs/assets/mark.svg" width="32" alt=""> Tiny432 · 小小

**AI 写完代码，看清这次改动让谁多了什么权限。**

[**在线体验**](https://zyzfred.github.io/SecurityDiff/) · [English](README.en.md) · [下载离线演示](https://github.com/zyzfred/SecurityDiff/releases/download/v0.2.0/security-diff.html) · [v0.2.0 预览版](https://github.com/zyzfred/SecurityDiff/releases/tag/v0.2.0) · [接入文档](docs/install.md) · [Apache-2.0](LICENSE)

Tiny432（小小）是一个为 AI 编程设计的开源安全差异插件（Security Diff）。它在一轮编程结束或编辑器文件落盘后检查变更，把风险标在相关行，按你的选择生成给 AI 的修复草稿。基础检查在本机完成，无需注册账号、配置密钥或调用模型。

## 1. [直接执行]

### 先用相册试一次

AI 给 `preview` 和 `download` 各加了一个 `link`。现在拿到链接的非成员除了看样片，还能把原件保存到本地。即使后来撤销分享，也很难收回已保存的副本。

1. [打开在线演示](https://zyzfred.github.io/SecurityDiff/)，或[下载单文件演示](https://github.com/zyzfred/SecurityDiff/releases/download/v0.2.0/security-diff.html)，在浏览器打开。也可从源码包打开 [prototype/security-diff.html](prototype/security-diff.html)。GitHub 文件页只显示源码。
2. 点击第 3 行的「访客可下载」，再点「模拟下载原件」。模拟按配置推演，无实际下载。
3. 选「仅预览」并查看草稿。它会保留访客预览和成员下载，只撤回访客下载。若本来就想开放下载，选「预览和下载」只补测试，或「本次忽略」。

[![相册分享示例。第 3 行标出访客可下载，选择仅预览后对照原权限、当前权限和拟调整的权限。](docs/assets/preview.png)](https://zyzfred.github.io/SecurityDiff/)

静态演示只提供模拟和复制。要复现真实的 1 项发现到 0 项未再命中，跟着[隔离相册练习](docs/first-check.md)走一遍。

### 选择入口

预编译安装包面向 **Apple 芯片 Mac**。桌面组件要求 macOS 13 或更新系统，采用本地签名，未做 Apple 公证。其他环境可从源码构建 CLI。下表按宿主选择一种接入方式，同一宿主无需重复安装。

| 入口 | 如何开始 | 能做什么 |
| --- | --- | --- |
| Codex 桌面端与 CLI | [Mac 安装包](https://github.com/zyzfred/SecurityDiff/releases/download/v0.2.0/security-diff-darwin-arm64.zip) · [接入步骤](docs/install.md) | 自动轮次检查、菜单栏盾牌、独立侧窗。确认全文后交给产生该报告的本机会话 |
| Claude Code | 同一 Mac 安装包，运行 `python3 scripts/install.py --claude` | 轮次结束后检查，选择并复制草稿 |
| VS Code / Cursor | [VSIX](https://github.com/zyzfred/SecurityDiff/releases/download/v0.2.0/security-diff-vscode-darwin-arm64.vsix) · [安装说明](docs/editors.md) | 工作树一侧的行内提示、状态栏、原地选择和嵌入面板 |
| IntelliJ IDEA | [IDEA 插件 ZIP](https://github.com/zyzfred/SecurityDiff/releases/download/v0.2.0/security-diff-idea-darwin-arm64.zip) · [兼容范围](docs/editors.md) | 行旁标记、状态栏、Tools 菜单与本地报告 |
| 自有工具或 CI | [JSON、Node SDK 与 CI](docs/integrate.md) | 一次进程调用取得数据，按需导出 SARIF 2.1.0、SPDX 2.3 JSON |

**接入 Codex**　解压 Mac 安装包，进入其中的 `security-diff` 目录。需要 Python 3.9+、Git 以及本机 Codex。

```sh
python3 scripts/install.py --codex
"$HOME/.security-diff/bin/security-diff" doctor
python3 scripts/check-codex.py
```

在 Codex 的 Hooks 设置或 `/hooks` 检查 `UserPromptSubmit`、`Stop`、`Interrupt` 三个事件绑定的本机命令。信任后新开一次会话。轮次出现发现或检查不完整时看 Mac 菜单栏的盾牌。**Codex 原生 Diff 保持原样**，安全标注显示在独立侧窗。未找到结果时先查[桌面入口](docs/macos.md)。要撤销自动接入，运行 `python3 scripts/install.py --codex --detach`。

**从源码运行**　需要 Go 1.25 和 Git，核心只有 Go 标准库。以下命令在仓库根目录执行，不安装宿主钩子。

```sh
make demo
./dist/security-diff demo --format json
```

浏览器打开 `prototype/security-diff.html`。检查自己的项目时，把下方路径换成实际项目目录。

```sh
./dist/security-diff scan --root /path/to/project --report auto
./dist/security-diff open --root /path/to/project
```

## 2. [深度交互]

### 检查什么，哪些事情需要人决定

| 检查对象 | 内置规则举例 | 仍需核实 |
| --- | --- | --- |
| 访问控制、代码与凭据 | 权限扩大、守卫减少、危险拼接、疑似密钥 | 实际入口、数据来源、服务端约束和凭据用途 |
| 依赖与部署配置 | 少量内置版本公告，可接入本地 Semgrep、Trivy、OpenSCA | 实际加载版本、数据库时效和传递依赖 |
| MCP 与 Skill | 本地工具描述变化、可疑指令、隐藏文本 | 示例和真实指令的区别、运行时授权 |

- **默认离线。** 自动路径只用内置规则。外部工具及数据库需要另行准备。不会运行项目代码、连接仓库声明的 MCP 服务或自动下载规则。
- **你决定是否交接。** 不自动修改文件、阻断生成或发起新模型轮次。原生交接前会复核文件和报告，目标会话不可确认时可以复制。交给外部助手可能消耗其额度。
- **保留证据边界。** 项目和会话的私有缓存在 `~/.security-diff`。路径、组件和诊断仍可能敏感。检查不完整、规则未再命中和业务验证通过分别记录。没有遥测。

[版本记录](CHANGELOG.md) · [完整规则与限制](docs/product.md) · [离线引擎](docs/engines.md) · [架构与隐私](docs/architecture.md) · [测试与复现](docs/testing.md) · [参与开发](CONTRIBUTING.md) · [安全反馈](SECURITY.md) · [项目标识](docs/brand.md)

独立社区项目。支持的宿主名称仅用于说明兼容性。
