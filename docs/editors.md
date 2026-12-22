# 编辑器扩展

从 [Releases](https://github.com/zyzfred/SecurityDiff/releases/tag/v0.3.0) 下载与系统和 CPU 架构匹配的包。v0.3.0 预编译包面向 Apple 芯片 Mac（`darwin-arm64`）。扩展已包含扫描器，无需另装 CLI。

## VS Code 和 Cursor

1. 打开命令面板，运行 **Extensions: Install from VSIX…**，选择 `security-diff-vscode-<平台>.vsix`，按提示重新加载。[VS Code 安装说明](https://code.visualstudio.com/docs/configure/extensions/extension-marketplace#_install-from-a-vsix)
2. 在受信任的本地工作区保存文件。扩展会合并连续的写入，约 750 毫秒后启动检查。
3. 打开 Git 差异页。在工作树一侧，按住 Cmd 或 Ctrl 点击行尾提示，也可以点状态栏的盾牌。选择问题后，光标会移到对应行，差异页保持打开。
4. 选中要保留的权限并复制草稿，或按 Esc 取消。点击源代码管理标题栏的盾牌可查看完整报告。修复后保存文件，等待下一次检查。

命令面板中搜索 **Tiny432** 可手动复查、调用外部引擎或批量复制草稿。批量操作会跳过尚未确认的分享权限。新报告到达时，当前草稿会保留，旧报告暂停复制和记忆操作。点击「查看最新」后再选择新版本的处理方式。

| 设置 | 关闭后的行为 |
| --- | --- |
| `securityDiff.autoScan` | 停止自动检查，仍可手动复查 |
| `securityDiff.inline` | 隐藏行内提示，保留状态栏和问题面板 |

行过长时，提示会移到 CodeLens 或状态栏。窄分栏中看不到完整文字时，点状态栏查看。受限模式下扩展不会启动，详见 [Workspace Trust](https://code.visualstudio.com/api/extension-guides/workspace-trust)。Cursor 对同一 VSIX 的支持取决于客户端 API 版本和扩展策略。

## IntelliJ IDEA

1. 在 **Settings → Plugins → 齿轮 → Install Plugin from Disk** 选择 `security-diff-idea-<平台>.zip`，无需解压。按提示重启。[JetBrains 本地安装说明](https://www.jetbrains.com/help/idea/managing-plugins.html#install_plugin_from_disk)
2. 在受信任的项目中保存文件，或等待 IDE 刷新。约 800 毫秒后开始检查。点击状态栏的「安全变化」、行尾说明或行旁标记，选择处理方式并复制草稿。
3. 在 **Tools → Tiny432** 中可定位问题、复查、调用外部引擎、批量复制或暂停本次会话的自动检查。[安全模式](https://plugins.jetbrains.com/docs/intellij/trusted-projects.html)下插件不执行。

「查看完整报告」会打开浏览器中的静态 HTML。要核对最新文件，请在 IDE 内复查或复制。项目级权限约定可通过 [CLI 的 `memory` 命令](integrate.md)维护。

### 使用 External Tool 手动检查

若项目只允许配置外部工具，可在 **Settings → Tools → External Tools** 新建以下[只读检查动作](https://www.jetbrains.com/help/idea/settings-tools-external-tools.html)。这个方式输出摘要和报告路径，不提供行内标记。

| 字段 | 值 |
| --- | --- |
| Program | 工作区外可信的 `security-diff` 可执行文件绝对路径 |
| Arguments | `scan --root "$ProjectFileDir$" --report auto` |
| Working directory | 扫描器的安装目录 |

## 检查范围与草稿

- 插件读取已保存的本地文件。远程工作区、虚拟文件、Git 历史版本和助手内置的差异页可能没有对应的工作树行号。只检查暂存区时请用 `scan --staged`。
- 自动检查仅使用内置规则。手动选择[外部引擎](engines.md)前，需在本机准备好工具和数据库。
- 编辑器内复制会核对报告和文件版本。未保存、已变动或无法核验的内容不能直接复制。扩展不会将草稿发给助手。要提交到原 Codex 会话，请使用[桌面应用](install.md)。
- 扩展启动前会核对包内可执行文件的摘要。VS Code 面板只使用安装包内的模板，禁用网络连接、命令 URI 和本地资源读取。详细说明见[架构与本地数据](architecture.md)。

## 构建与验证

源码构建需要 Go 1.25、Python 3.9+。编辑器测试另需 Node.js 22+ 或 JDK 17+。从仓库根目录运行以下命令。

```sh
make build
python3 integrations/vscode/scripts/package.py
node --test integrations/vscode/test/*.test.js
node integrations/vscode/test/native.cjs dist/security-diff
```

若已安装 VS Code 桌面版，可用以下命令测试受限模式和受信任工作区。请按实际情况替换 VSIX 文件名及 `--code` 路径。脚本使用临时配置、独立扩展目录和合成 Git 仓库。

```sh
python3 integrations/vscode/scripts/smoke.py dist/security-diff-vscode-darwin-arm64.vsix --code code
```

安装 Playwright 和对应 Chromium 后，将 VSIX 解压到独立测试目录，执行 `node integrations/vscode/test/panel.cjs /path/to/unpacked/extension`。该测试使用实际页面和内置引擎，模拟编辑器消息与剪贴板。

首次构建 IDEA 插件时，`--fetch-sdk` 从 [JetBrains 仓库](https://plugins.jetbrains.com/docs/intellij/intellij-artifacts.html) 与 Maven Central 下载编译依赖并校验 SHA-256。默认缓存位于 `~/.cache/security-diff-idea`。有完整缓存后，可去掉下载参数或用 `--sdk` 指向已有目录。

```sh
python3 integrations/idea/scripts/package.py --fetch-sdk --smoke
python3 integrations/idea/scripts/package.py --test-only
```

编译目标为 IntelliJ Platform 233 和 Java 17。`--smoke` 在本机平台解包并执行扫描器，核对项目入口、服务、状态栏和菜单动作与 SDK 的链接。实际窗口中的显示效果仍需在 IDE 内检查。

两个打包脚本都接受第一个位置参数指定目标平台的 Go 可执行文件。跨平台打包时只读取 Go 构建信息，不运行异构二进制。
