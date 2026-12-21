# 构建、复现和验收

## 1. [直接执行]

在解压后的源码根目录执行。Go 1.25、Git、Python 3 及 Node.js 22+ 用于构建测试；macOS 原生窗口使用 Swift 6。测试使用临时项目与独立配置，不需要真实用户仓库、真实凭据或远程模型。

```sh
make test
go test -race -count=1 -cover ./...
go test -run '^$' -bench . -benchmem ./internal/...
make demo
node --test integrations/vscode/test/*.test.js
node integrations/vscode/test/native.cjs dist/security-diff
```

`make test` 执行 Go 测试、静态检查、端到端 CLI 用例以及安装撤销测试。模型 HTTP 用例在回环地址使用临时服务，受限沙箱需要允许本机回环连接。默认不访问外部网络。`scripts/test-e2e.py` 还会验证一次会话内的提交、删除鉴权、分享权限、Skill、MCP、凭据、依赖、门槛和 CI 产物。外部引擎为可选验证，先按[离线引擎说明](engines.md)指定可信工具和缓存的绝对路径。

```sh
SECURITY_DIFF_TEST_ENGINES=1 go test -count=1 -v ./internal/engines
python3 scripts/test-e2e.py --deep --output /tmp/security-diff-fixture
```

真实引擎单测临时写入一份带虚构组件的独立微型公告库，用来断言命中和无库回退。它不会安装或写入用户库。集成测试的 `--deep` 模式只读显式环境变量给出的工具与库。标准输出另用[官方 JSON Schema 校验](formats.md)。

### 视觉和宿主验证

```sh
make mac
integrations/macos/test.sh
SECURITY_DIFF_WEBKIT_TEST=1 SECURITY_DIFF_APP_TEST=1 integrations/macos/test.sh
node scripts/test-ui.cjs
node scripts/preview.cjs --check
SD_STRICT_FOLD=1 node scripts/test-perception.cjs
python3 integrations/vscode/scripts/package.py
python3 integrations/idea/scripts/package.py --sdk /trusted/idea-sdk --smoke
claude plugin validate integrations/claude
python3 scripts/test-codex-queue.py
python3 scripts/release.py
python3 scripts/test-docs.py --release
(cd dist && shasum -a 256 -c SHA256SUMS)
```

界面测试的 Playwright 与浏览器需另行准备，不进入发行包。使用离线浏览器和模拟剪贴板，验证 320、375、820、1024 像素视口、深浅色、两种权限、忽略和测试开关。`test-perception.cjs` 会额外核对首屏按钮底边、点击命中、键盘焦点、过期草稿和跨版本切换。设置 `SD_SCREENSHOTS` 可保存合成项目的回归截图。详细指标见[交互验收记录](ux-validation.md)。WebKit 测试使用隐藏窗口，禁止向真实助手发送草稿。可选的 test-codex-queue.py 只在 macOS 安装了对应 Codex 桌面端时运行。它使用隔离的 HOME、CODEX_HOME 和临时项目，创建空的本机测试线程，关闭该实例后执行真实队列命令，再启动独立实例读回队列。测试不启动模型轮次，也不处理日常对话。VS Code 真宿主与 IDEA SDK 获取、集成测试见[编辑器接入](editors.md)。

### 发行边界

默认产物在 `dist/`。`node scripts/preview.cjs` 只对合成相册运行，重建 README 的界面截图。带上 `--check` 时只核对图片字节。截图受字体和浏览器版本影响，请在相同环境核对，出现差异先查看原因。`python3 scripts/test-docs.py` 检查文档链接、示例和权限复查，使用 `--release` 时还会核对发布附件和各个插件的标识。`scripts/release.py` 会逐字节复制 `prototype/security-diff.html` 作为 `dist/security-diff.html`，并生成只针对实际分发文件的 `SHA256SUMS`。源码包只从模块下的明确目录和文件生成。Mac 预编译发行包包含 CLI、原生窗口、菜单栏应用与安装脚本。Codex 本地目录包直接使用应用内的同一引擎。Codex 本地目录包与用户级直接安装器二选一。两个编辑器包都内置匹配平台的基础引擎。打包程序核对编辑器内置引擎与当前构建是否字节一致。已安装的工具、数据库、宿主配置和报告不放进公开包。

`scripts/release.py` 当前只生成 Apple 芯片 macOS 的一套本地制品。macOS 本机构建签名不代表 Apple Developer ID 公证或任何官方背书。没有执行发布或商店上架。其他平台可独立交叉构建 Go CLI；安装脚本、IDE 和原生窗口的系统要求不同。

## 2. [深度交互]

### 哪些结论可以从自动测试得到

| 断言 | 测试依据 | 仍需人工或宿主判断 |
| --- | --- | --- |
| 自动检查不会要求继续生成 | 钩子输出没有 block、decision 或模型追加上下文 | 宿主信任与异步进程调度 |
| 能在 Git 变更与工作区之间定位 | 暂存与工作树分离、未跟踪、目录、脏基线、提交、同大小写入测试 | 同目录多人写入的作者归属 |
| 修复提示可复查 | 模拟队列、重复请求、超时、篡改、项目隔离、过期输入 | 实际模型消费额度、生成质量和业务执行效果 |
| 日志与产物不包含合成秘密 | 三个离线解析器与 CLI 端到端断言 | 路径、依赖坐标和问题摘要依旧可能敏感 |
| UI 选择符合预期 | 真浏览器、原生桥、打包后的编辑器与合成示例 | 宿主版本、团队策略和私有 diff 的可扩展边界 |

建议在修改 Git 读取、状态机、原生桥或可选引擎时分别增加异常路径样例，验证失败状态对用户可见且不会触发修复。为响应时间设定预算时，将进程启动、快照、规则执行、外部数据库加载与 UI 打开分开测量。
