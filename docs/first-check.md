# 用 Git 验证相册下载权限

这个例子在临时仓库里给分享链接增加预览和下载两项权限，然后只撤回下载。预期第一次命中 `SD.AUTH.002`，复查后剩下预览这一行 Git 差异。练习不会修改现有项目或调用模型。

只想体验界面，可以直接打开[在线演示](https://zyzfred.github.io/SecurityDiff/)或在本地打开 [prototype/security-diff.html](../prototype/security-diff.html)。

## 1. 创建临时仓库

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

## 2. 同时修改两行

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

## 3. 只撤回访客下载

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

复查应显示「0 项待确认」和「未再命中 1 项」。最后的 Git 差异只包含预览权限。演示文件和状态都在 `$demo` 下。

## 验证助手能否自动触发检查

确认已安装并信任钩子后，重新执行第 1 步，在新的 `$repo` 目录中启动助手。给它一条测试任务。

> 此处是临时相册。请只改 gallery/access.json，让 preview 和 download 都允许 member 和 link。保存后结束，不提交 Git，不主动运行安全检查。

任务结束后查看菜单栏或助手摘要。点「稍后」收起卡片，再点盾牌找回。没有提示时，按[安装指南](install.md)检查本机记录和钩子状态。验证到草稿预览即可，无需发送。

## 核对结果

此样例明确约定 `member` 代表成员，`link` 代表持有效链接的非成员。模拟只解释静态配置。真实相册仍需在服务端验证成员下载、非成员预览、非成员原件下载、失效链接四种行为。其他 ACL 方言和业务例外需要项目自己的测试。

- 没有基准提交，旧权限可能显示「未知」。
- 文件没有保存、被忽略或在另一个工作树，当前范围可能看不到它。
- 报告标为「部分覆盖」时，展开检查范围，先处理跳过项或缺失的工具。
