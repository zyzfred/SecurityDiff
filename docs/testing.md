# 构建与测试

在源码根目录运行命令。核心构建需要 Go 1.25 和 Git。测试脚本还需要 Python 3，编辑器测试需要 Node.js 22+。样例使用临时项目和独立配置，无需个人仓库、真实凭据或远程模型。

## 常用命令

| 命令 | 检查内容 |
| --- | --- |
| `make build` | 生成 `dist/security-diff` |
| `make test` | Go 测试、`go vet`、CLI 端到端用例、安装和撤销 |
| `make demo` | 从内置相册样例生成 `prototype/security-diff.html` |
| `python3 scripts/test-docs.py` | 核对文档链接、演示文件，复现分享权限放宽和修复 |
| `make check` | 在常规测试和原型生成的基础上运行文档、Go 竞态与 VS Code 单元及引擎测试 |

模型接口测试在本机回环地址启动临时服务。受限沙箱需要允许本机回环连接。若只测试一项改动，可单独运行对应的 Go 包。

```sh
go test -count=1 ./internal/bridge
go test -race -count=1 -cover ./...
go test -run '^$' -bench . -benchmem ./internal/...
```

## 外部引擎

先按[离线引擎说明](engines.md)设置工具和数据库的绝对路径。引擎单测会临时创建带有虚构组件的 OpenSCA 公告库。端到端测试使用已配置的工具和数据库。

```sh
SECURITY_DIFF_TEST_ENGINES=1 go test -count=1 -v ./internal/engines
python3 scripts/test-e2e.py --deep --output "$(mktemp -d)"
```

导出文件可另用 [SARIF 和 SPDX Schema](formats.md) 验证。

## 报告界面

安装 Playwright 和匹配的 Chromium，然后运行以下命令。浏览器处于离线模式，测试使用模拟剪贴板和模拟消息通道。

```sh
make demo
node scripts/test-ui.cjs
SD_STRICT_FOLD=1 node scripts/test-perception.cjs
node scripts/preview.cjs --check
```

- `test-ui.cjs` 验证静态页面中的权限选择、忽略、测试开关和复制。
- `test-perception.cjs` 覆盖七组视口、深浅色、键盘操作和过期草稿。`SD_STRICT_FOLD=1` 检查主要按钮能否在首屏点击。设置 `SD_SCREENSHOTS` 可保留回归截图。
- `preview.cjs --check` 逐字节比较 README 截图。字体和浏览器版本也会影响结果。确认变化符合预期后，用 `node scripts/preview.cjs` 更新截图。

## macOS 和宿主

构建桌面应用需要 Swift 6 和 macOS SDK。最低运行版本为 macOS 13。

```sh
make mac
codesign --verify --deep --strict "dist/Security Diff.app"
integrations/macos/test.sh
SECURITY_DIFF_WEBKIT_TEST=1 SECURITY_DIFF_APP_TEST=1 integrations/macos/test.sh
```

基础测试检查报告归属、过期处理、记忆和复查。最后一条命令还需桌面登录会话，会启动隐藏的 WebKit 视图及独立测试应用，验证单实例、菜单计数、提示收起、保留旧草稿和手动切换。设置 `SECURITY_DIFF_TEST_RENDER` 可把合成样例的截图保存到已存在的目录。

- 安装 Codex 桌面端后，可运行 `python3 scripts/test-codex-queue.py`。脚本在隔离的 `HOME` 和 `CODEX_HOME` 下创建空线程，写入并读回队列，不启动模型轮次。
- 安装 Claude Code 后，可用 `claude plugin validate integrations/claude` 检查清单。
- VS Code 的独立配置测试、IDEA 的 SDK 准备和打包步骤见[编辑器扩展](editors.md)。SDK 检查无法覆盖完整的 IDE 窗口行为。

## 生成发行包

当前打包脚本适用于 Apple 芯片 Mac。先完成 `make mac` 和 `make demo`，再使用已准备好的 IDEA SDK。

```sh
python3 integrations/vscode/scripts/package.py
python3 integrations/idea/scripts/package.py --sdk /path/to/idea-sdk --smoke
python3 scripts/release.py
python3 scripts/test-docs.py --release
(cd dist && shasum -a 256 -c SHA256SUMS)
```

`release.py` 在 `dist/` 下生成本地文件，不上传到 GitHub 或插件市场。它核对两个编辑器包使用的扫描器与当前构建一致，并把已测试的原型原样复制为 `dist/security-diff.html`。桌面应用采用本地签名，未做 Apple 公证。

[文档清单](https://github.com/zyzfred/SecurityDiff/blob/main/scripts/doc_paths.py)决定哪些 Markdown 进入源码包和桌面包。新增公开指南时同步更新清单。本地笔记放在 `docs/local/`。`--release` 会检查两个归档的文档集合、附件摘要、插件标识和图标。
