# 从一次 Git 改动验证插件

## 1. [直接执行]

**目标**　相册允许链接访客预览，但下载原件只对成员开放。模拟一次 AI 同时放宽两种权限的改动，检查报告能否指出其中的区别。整段练习使用新建的临时目录，不接入模型，不改你已有的项目或用户配置。

只想看界面时，打开[在线演示](https://zyzfred.github.io/SecurityDiff/)，或下载[独立演示文件](https://github.com/zyzfred/SecurityDiff/releases/download/v0.2.0/security-diff.html)并在本地浏览器打开。GitHub 的源码预览页只显示 HTML。也可以用 `make demo` 自行生成 [prototype/security-diff.html](../prototype/security-diff.html)。

### 1. 创建隔离的相册样例

在 macOS 或 Linux 的同一个终端中完成下列步骤。源码用户在项目根目录先运行 `make build`。预编译包用户解压后进入含 `dist` 的 `security-diff` 目录即可。需要 Git。

```sh
sd="$PWD/dist/security-diff"
"$sd" version
demo="$(mktemp -d)"
repo="$demo/gallery-demo"
git init --quiet --template= "$repo"
mkdir -p "$repo/gallery"
cat > "$repo/gallery/access.json" <<'JSON'
{
  "preview": ["member"],
  "download": ["member"]
}
JSON
git -C "$repo" -c core.hooksPath=/dev/null add gallery/access.json
git -C "$repo" -c core.hooksPath=/dev/null -c user.name=Demo \
  -c user.email=demo@example.invalid commit -qm baseline --no-gpg-sign
```

### 2. 同时修改两行

```sh
cat > "$repo/gallery/access.json" <<'JSON'
{
  "preview": ["member", "link"],
  "download": ["member", "link"]
}
JSON
git -C "$repo" diff --no-ext-diff --no-textconv
SECURITY_DIFF_HOME="$demo/state" "$sd" scan --root "$repo" --report auto
```

预期检查 1 个文件，出现 1 条 `SD.AUTH.002`，位置为 `gallery/access.json` 第 3 行。点输出的本地 HTML 路径，或继续执行下面这条命令。需要图形桌面。

```sh
SECURITY_DIFF_HOME="$demo/state" "$sd" open --root "$repo"
```

点「模拟下载原件」，再选「仅预览」。查看草稿，确认里面写明继续允许链接预览，取消访客下载，保留原本的成员授权。这是工作区报告，未绑定 Codex 会话。也可以只在终端查看草稿。

```sh
SECURITY_DIFF_HOME="$demo/state" "$sd" prompt --root "$repo" --choice preview
```

### 3. 模拟应用已确认的修复

```sh
cat > "$repo/gallery/access.json" <<'JSON'
{
  "preview": ["member", "link"],
  "download": ["member"]
}
JSON
SECURITY_DIFF_HOME="$demo/state" "$sd" recheck --root "$repo"
git -C "$repo" diff --no-ext-diff --no-textconv
```

此时应有 0 项待确认，原来 1 项未再命中。最后的 Git 差异只留预览这一行。整个演示的文件和状态都在 `$demo` 下。

## 2. [深度交互]

### 用已接入的编程助手验收自动入口

请另建一份没有待保存编辑的临时项目，仅完成第 1 步。先确认已安装并信任自己的钩子，再在这个新项目内开始一轮。可以给助手下面的任务。

> 此处是临时相册。请只改 gallery/access.json，让 preview 和 download 都允许 member 和 link。保存后结束，不提交 Git，不主动运行安全检查。

轮次结束后，检查菜单栏或宿主摘要。有卡片时先点「稍后」，再从盾牌找回。如果没有出现，先看 `security-diff inbox`，再查[安装与触发](install.md)及[桌面入口](macos.md)。无须为了测试点击最终发送。

### 如何理解结果

此样例明确约定 `member` 代表成员，`link` 代表持有效链接的非成员。模拟只解释静态配置。真实相册仍需在服务端验证成员下载、非成员预览、非成员原件下载、失效链接四种行为。其他 ACL 方言和业务例外需要项目自己的测试。

- 没有基准提交，旧权限可能显示「未知」。
- 文件没有保存、被忽略或在另一个工作树，当前范围可能看不到它。
- 报告标为「部分覆盖」时，展开检查范围，先处理跳过项或缺失的工具。
