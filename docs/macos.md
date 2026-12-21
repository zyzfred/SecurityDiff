# 在 macOS 找回 Security Diff

## 1. [直接执行]

**从 Finder 打开。** 通过用户级安装器装好桌面组件后，按 `⇧⌘G`，输入 `~/Applications/Security Diff.app`。双击应用可打开最近的检查。没有报告时，窗口会说明如何开始。再次打开应用仍会使用同一个菜单栏进程。应用不在 Dock 显示图标，不注册登录项。仅从 Codex 本地市场安装时，应用随插件放在其 `bin` 目录，仍可通过菜单栏或 Security Diff 技能找回结果。

**从菜单栏打开。** 点击盾牌，选择对应项目的检查。菜单显示时间、数量与最重要的一项影响。最近列表最多 24 份，超过六份的部分在「更多记录」。数字合计最近列表中非归档报告的发现数，同一项目不同会话可能各有一份。它不代表去重后的漏洞数。历史快照可查看和手动选中文字，不能提交、记忆或重新扫描。

**从提示展开。** 有待确认的变化或检查不完整时，卡片会显示影响与可用的文件行号。可以拖动卡片。点击「查看差异」会在相同位置打开约 482 点宽的报告，窗口可调整宽度。点击「稍后」或关闭卡片不会改变检测结果。卡片约 30 秒后自动收起，鼠标停留时会延后。没有发现且覆盖完整的自动检查保持安静。

**决定要保留的行为。** 以分享链接为例，选择「仅预览」后先核对拟调整的权限。复制前，应用将重新核对文件和草稿。若源报告绑定了可用的 Codex 会话，点击交接按钮还会显示全文确认框，默认取消。确认后仅把已选任务交给生成报告的会话。原助手可能使用远程模型及现有额度。工作区变更后，请重新检查再决定。

**处理新版本。** 同一位置发布新报告时，已打开的草稿会保留。旧版上的复制和提交操作暂停，点击「查看最新」才切换到新结果。单纯重复送达相同版本不会重复提示。

**关闭与退出。** 关掉窗口会释放网页视图，保留菜单栏入口。选择「退出 Security Diff」会结束应用。下一次触发有效提示或手动打开仍能再次启动。如果菜单栏空间不足，macOS 可能隐藏额外图标，仍可通过 Finder 或命令行找回。

在项目目录可使用以下命令。最后一条会打开报告窗口。也可复制 `inbox` 的第二行路径，用 `security-diff open --report "/absolute/path/latest.html"` 直接找回那一份。只允许本机生成的私有报告。

```sh
"$HOME/.security-diff/bin/security-diff" inbox
"$HOME/.security-diff/bin/security-diff" scan --report auto
"$HOME/.security-diff/bin/security-diff" open
```

## 2. [深度交互]

### 本机接入边界

- 正式桌面应用从当前登录用户的 `~/.security-diff` 读取私有缓存。使用其他 `SECURITY_DIFF_HOME` 的 CLI 走独立查看器，不把其他目录交给正在运行的菜单栏应用。未安装桌面组件时也可使用 CLI 和独立查看器，关闭后通过 CLI 再打开。
- 应用按 [LSUIElement](https://developer.apple.com/documentation/bundleresources/information-property-list/lsuielement) 方式运行。菜单栏采用[系统建议的菜单入口](https://developer.apple.com/design/human-interface-guidelines/the-menu-bar)。自动提示采用[非激活面板](https://developer.apple.com/documentation/appkit/nswindow/stylemask-swift.struct/nonactivatingpanel)，不发系统推送、不请求通知、屏幕录制或辅助功能权限。遵循 [Apple 通知设计建议](https://developer.apple.com/design/human-interface-guidelines/notifications)，卡片只显示短摘要和位置。文件名和项目名仍可能包含业务信息。
- Go 将一次性请求放在 `~/.security-diff/requests`。LaunchServices 将文件交给指定应用。应用校验目录归属、文件名、所有者、权限、链接与长度，再根据私有索引复核项目、报告版本和会话权限。仅验证通过才消费请求。无有效回执时，调用方可退回独立查看器。
- 应用打开菜单时刷新最近列表。运行期间只监听私有 `projects` 目录的发布事件，合并连续变更，不轮询、监听或打开工作区文件。明确发起复制、记忆、重查或交接等操作时，Go 才会依据所选报告读取相关项目。macOS 对受保护目录的文件访问限制仍然生效。
- 查看器使用临时 WebKit 存储，[文件读取范围](https://developer.apple.com/documentation/webkit/wkwebview/loadfileurl%28_%3Aallowingreadaccessto%3A%29)限于已验证的单份本地报告。原生桥拒绝子框架、跳转和未知操作。发送前后两次检查文件与草稿，避免误发旧版本。网页不能指定命令行、目标会话或二进制路径。

### 构建与验证

建议使用 Swift 6、较新的 macOS SDK 和项目指定的 Go 工具链。最低系统版本为 macOS 13。构建只生成产物，不修改用户设置。

```sh
make mac
codesign --verify --deep --strict "dist/Security Diff.app"
```

`make mac` 先生成 Go CLI，再运行 `integrations/macos/build.sh dist` 和 `integrations/macos/bundle.sh dist`。后者将两个二进制和程序图标打入独立应用，也可通过第二个参数指定新的目标 `.app` 路径。构建采用本地 ad-hoc 签名，正式分发时仍需按发行渠道处理签名和公证。替换已运行的应用前，请先从菜单退出旧版。

以下测试只使用临时合成 Git 仓库，禁止向真实 Codex 会话发送任务。第一条检查参数、文件边界、鉴权、记忆、过期报告与实际 Go CLI。第二条额外使用隐藏 WebKit 和隔离的测试应用，检查交互、单实例投递、菜单内容、干净轮次事件与再次打开。

```sh
integrations/macos/test.sh
SECURITY_DIFF_WEBKIT_TEST=1 SECURITY_DIFF_APP_TEST=1 integrations/macos/test.sh
```

第二条需要桌面登录会话与 Python 3。若要留存合成界面作视觉回归，可额外把 `SECURITY_DIFF_TEST_RENDER` 设为已存在的输出目录。该开关只用于测试构建，离屏渲染自产生的测试视图，无需读取用户屏幕。
