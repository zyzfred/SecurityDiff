# 编辑器接入

从 `dist` 选择与**系统和 CPU 架构**匹配的安装包。如 Mac 的 Apple 芯片对应 `darwin-arm64`。两个包都包含本地扫描器，不需要另装 Go、Node 或 JDK 才能使用。构建和运行测试才需要开发环境。

## 1. [直接执行]

### VS Code 与 Cursor

1. 在支持 VS Code 扩展的桌面编辑器中，运行 **Extensions: Install from VSIX…**，选择 `security-diff-vscode-<平台>.vsix`，按编辑器提示重新加载。[VS Code 安装说明](https://code.visualstudio.com/docs/configure/extensions/extension-marketplace#_install-from-a-vsix)及 [Cursor 社区对本地 VSIX 的说明](https://forum.cursor.com/t/how-to-install-vsix-format-extension/1667)。
2. 打开你信任的本地项目。文件落盘后约 750 毫秒启动一次内置检查。连写合并，每个根目录最多有一个运行中的扫描和一个待处理请求。新写入会让旧结果失效。未保存的编辑内容不会被读取。
3. 打开 Git 工作树差异，在修改侧行尾读到本次影响。按编辑器的链接手势点击提示（通常是 Cmd 或 Ctrl 加点击），或点左下角盾牌计数，在有多个问题时选择一条。已有对比会停留在原处，光标移到对应行。也可点文件标题栏的盾牌，只看当前文件。
4. 选择“仅预览”复制收回下载权限的修复草稿，或选择“预览和下载”复制保留授权的验收草稿。按 Esc 取消。要看完整依据、记住项目选择或批量处理，选择“打开完整报告”或点击源代码管理标题栏的盾牌。批量加入不会替用户决定分享范围。
5. 修改完成后，在报告中点“重新检查”，或等待本地自动复查。若改动仅在 Git 暂存区，而实际工作树内容已不同，请用 CLI 的 `scan --staged` 单独审查暂存版本。

命令面板可搜索 **Security Diff**。

| 操作 | 结果 |
| --- | --- |
| 定位并处理安全变化 | 从业务影响跳到对应行，选择并复制处理要求 |
| 复查本地变更 | 重新运行内置检查并打开报告 |
| 用已安装的离线引擎复查变更 | 追加 Semgrep、Trivy、OpenSCA，可能需要本地数据库 |
| 查看风险与权限变化 | 查看本工作区最近的报告，过期时重新扫描 |
| 选择并复制修复草稿 | 批量选取普通问题，待确认的权限策略在报告中单独决定 |

要暂停自动检查，请在用户设置中关闭 `securityDiff.autoScan`。关闭 `securityDiff.inline` 可收起行尾和行上批注，保留状态栏计数与问题面板。长行让出代码空间，优先使用行上 CodeLens。若编辑器关闭了差异视图的 CodeLens，状态栏仍展示当前差异的影响。公开编辑器 API 不提供每栏实际像素宽度，窄分栏可能截断部分文字。

启用受限模式时扩展不启动，详见 [Workspace Trust](https://code.visualstudio.com/api/extension-guides/workspace-trust)。仅支持本地文件工作区。远程和虚拟工作区、Git 历史视图、宿主私有的 AI 会话差异视图没有工作树坐标保证。Cursor 复用同一 VSIX，具体可用性取决于客户端的 VS Code API 版本及本地扩展策略。

### 保留正在看的草稿

在 VS Code 面板里打开报告后，后台检查发布新版本会显示「查看最新」。旧面板保留选择，复制与记忆暂停。切换后使用当前工作区的新快照，避免把旧方案误用于新版本。主动复查、保存本地约定或重新从诊断打开会按用户操作刷新面板。

### IntelliJ IDEA

1. 在 **Settings → Plugins → 齿轮 → Install Plugin from Disk** 选择 `security-diff-idea-<平台>.zip`。保留 ZIP 原样，按提示重启。[JetBrains 本地安装说明](https://www.jetbrains.com/help/idea/managing-plugins.html#install_plugin_from_disk)。
2. 在可信项目中打开文件，保存或等待 IDE 刷新。约 800 毫秒后开始检查。点击状态栏“安全变化”定位问题，或点击行尾的影响说明、行号旁标记，原地选择分享范围并复制草稿。长行或已有其他行尾批注时，说明会另占一行。未保存的文档不绘制标记。
3. **Tools → Security Diff** 可定位问题、手动复查、选择额外引擎、复制全部无需权限确认的草稿，或暂停本次会话的自动检查。项目处于安全模式时不执行，见 [JetBrains Trusted Project](https://plugins.jetbrains.com/docs/intellij/trusted-projects.html)。
4. “查看完整报告”会在浏览器打开本地 HTML。该静态快照可预览和复制当时的草稿，无法核实后续文件变化。需要核对当前文件时，请使用 IDE 的原地复制或复查动作。要记住本项目的分享权限，可使用 CLI 的 `memory` 命令。独立比对视图能否显示行内标记取决于 IDE 能否关联到实际工作树文档。

## 2. [深度交互]

### 交互选择与参考

| 体验问题 | 参考设计 | 在插件中的取舍 |
| --- | --- | --- |
| 检查入口难发现 | [VS Code 状态栏规范](https://code.visualstudio.com/api/ux-guidelines/status-bar)、[JetBrains 状态栏组件](https://plugins.jetbrains.com/docs/intellij/status-bar-widgets.html) | VS Code 多工作区共用一个左侧计数，IDEA 每个项目一个入口。无需常亮警告背景。 |
| 离开 diff 才能处理 | [VS Code Peek 与行上动作](https://code.visualstudio.com/docs/editing/editingevolved)、[Quick Picks](https://code.visualstudio.com/api/ux-guidelines/quick-picks) | 已经在对比时原地定位，列表只做问题选择与处理决定。详细评估按需展开。 |
| 行尾信息遮挡代码 | [Error Lens](https://marketplace.visualstudio.com/items?itemName=usernamehw.errorlens)、[VS Code 可交互行内标签](https://code.visualstudio.com/api/references/vscode-api#InlayHintLabelPart)、[IntelliJ Inlay Hints](https://plugins.jetbrains.com/docs/intellij/inlay-hints.html) | 同一行优先展示一项影响与其他数量，避免覆盖原文本。行内链接关闭时回退到文本批注和盾牌。长行使用独立提示或状态栏。 |
| 难判断授权变化 | [IAM Access Analyzer 的新增访问检查](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-custom-policy-checks.html) | 先呈现谁能执行什么操作，再让用户确认期望范围。缺少基线明确显示“未知”。 |

### 可选的 External Tool 接入

若组织策略不允许安装 IntelliJ 插件，可在 **Settings → Tools → External Tools** 新建只读检查动作，按下表填写。仅在可信项目中手工触发。[官方 External Tools 说明](https://www.jetbrains.com/help/idea/settings-tools-external-tools.html)。

| 字段 | 值 |
| --- | --- |
| Program | 受信任的本机 `security-diff` 可执行文件绝对路径，放在工作区外 |
| Arguments | `scan --root "$ProjectFileDir$" --report auto` |
| Working directory | 扫描器所在的可信目录 |

这个入口输出检查摘要和报告路径，缺少行内标记和自动检查。

### 权限与范围

- 编辑器调用安装包内的固定二进制，先做摘要校验。该校验用于发现损坏，不替代验证插件来源。启动目录为二进制所在目录，进程不通过 shell，不读取仓库指定的启动命令。
- 自动模式只运行内置规则。手工深度模式需要[离线引擎与本地数据](engines.md)。工具不可用时按部分覆盖处理，编辑器不会自动下载工具、模型或漏洞库。
- 报告按工作区根目录分开，默认缓存为 `~/.security-diff/projects/<项目标识>/latest.html`。如设置 `SECURITY_DIFF_HOME`，请指定工作区外的专用绝对路径。
- VS Code 面板只渲染随插件安装的模板，从缓存中校验并提取当前结果的数据。禁止网络连接、命令 URI 和本地资源读取。面板只支持用户发起的复制、复查、记住和忘记决策。实现参考 [VS Code Webview 安全建议](https://code.visualstudio.com/api/extension-guides/webview#security)。
- 编辑器不会代发消息、向终端输入命令或自动改写文件。要使用 Codex 的原会话交接，请走单独的 Codex 接入。复制给 AI 后，数据由你选择的 AI 客户端处理。
- 原生复制与 VS Code 报告面板会将选择及报告编号交给本地引擎复核。文件、检查范围或草稿不符时拒绝写入剪贴板。核验可能需要重新运行先前选用的本地检测器。
- 结果来自当前工作区，无法仅凭 Git 区分 AI 改动与人工改动。规则未再命中也不能替代业务验收。

### 构建与验证

从仓库根目录执行。需要 Go、Python 3.9+、Node 20+ 和 JDK 17+。发往其他平台时将对应的 Go 可执行文件路径作为两个打包脚本的首个参数。打包器只读取目标文件的 Go 构建信息，不会在跨平台构建中执行它。

```sh
go build -trimpath -ldflags="-s -w" -o dist/security-diff ./cmd/security-diff
python3 integrations/vscode/scripts/package.py
node --test integrations/vscode/test/*.test.js
node integrations/vscode/test/native.cjs dist/security-diff
```

首次构建 IntelliJ 包时，`--fetch-sdk` 显式下载 [JetBrains 官方仓库](https://plugins.jetbrains.com/docs/intellij/intellij-artifacts.html) 的精简编译模块及 Maven Central 依赖，逐一核验 SHA-256。缓存默认位于 `~/.cache/security-diff-idea`，可用 `--sdk` 指定已有目录。缓存齐全后去掉 `--fetch-sdk` 即可离线打包。编译目标为 IntelliJ Platform 233 与 Java 17，仅把运行时需要的 Gson 一起放入插件。

```sh
python3 integrations/idea/scripts/package.py --fetch-sdk --smoke
python3 integrations/idea/scripts/package.py --test-only
```

`--smoke` 只适用于本机架构。它会在独立临时目录中解包并实际运行扫描器，验证问题命中、复查、权限选择、旧草稿拒绝和报告隔离。脚本同时校验项目启动入口、服务、状态栏和五个菜单动作能否与选定的 SDK 链接。这些校验不代表已在真实 IntelliJ 窗口验证每个 GUI 行为。

VS Code 桌面端可执行额外验收。替换示例中的包名和 `--code` 参数。脚本只在自己创建的临时配置、扩展目录和合成 Git 仓库中运行，先检查受限模式，再仅为该受控样例启用可信模式。测试结束自动清理，不写系统剪贴板。

```sh
python3 integrations/vscode/scripts/smoke.py dist/security-diff-vscode-darwin-arm64.vsix --code code
```

已安装 Playwright 和对应 Chromium 时，可以在独立测试目录中解压 VSIX，将解压后的 `extension` 目录作为参数传给 `node integrations/vscode/test/panel.cjs`。该可选测试使用真实页面和内置扫描器，模拟编辑器消息通道及剪贴板。发布包不含测试脚本或浏览器依赖。
