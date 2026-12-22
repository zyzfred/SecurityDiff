# 版本记录

## [v0.3.0](https://github.com/zyzfred/SecurityDiff/releases/tag/v0.3.0) · 2026-12-22

切回 Codex 会话后，输入 `$security-diff 上次告警在哪一行？`，可找回检查时的文件位置。也可在原项目目录运行 `security-diff where`，用 `--id` 指定提示卡上的 8 位报告编号。

- 回查按项目查找本机保留的记录，优先展示能识别的当前会话和它的历史快照。查询不会重新扫描或覆盖报告。
- macOS 提示卡和菜单显示报告编号。侧窗支持长路径换行，点击「复制位置」即可复制项目相对路径和行号。
- 单独显示「检查不完整」。新报告会列出可安全展示的跳过路径和原因，例如文件超过 2 MiB。没有定位到风险行时不显示行号。旧记录只有计数时无法恢复原路径。

[安装和升级](docs/install.md) · [校验文件](https://github.com/zyzfred/SecurityDiff/releases/download/v0.3.0/SHA256SUMS)

## [v0.2.0](https://github.com/zyzfred/SecurityDiff/releases/tag/v0.2.0) · 2026-12-21

Tiny432 · 小小首次公开预览。[在线演示](https://zyzfred.github.io/SecurityDiff/)与[离线 HTML](https://github.com/zyzfred/SecurityDiff/releases/download/v0.2.0/security-diff.html)使用同一份相册样例。

- 编程助手完成一轮任务后，在本机检查代码、权限、密钥、依赖和本地工具说明的变化。
- 在 macOS 菜单栏找回近期报告。Codex 使用独立侧窗，VS Code 在 Git 差异的工作树一侧显示行内提示。
- 对比改动前、当前和拟议的分享权限。用户可以保留原需求、只补测试或忽略本次提醒。
- 提交给原 Codex 会话前检查文件版本并展示完整草稿。报告过期后暂停提交，重复请求不会重复入队。
- 提供 CLI、Node.js 适配器、JSON v1、SARIF 2.1.0 和 SPDX 2.3 JSON。可选用本机 Semgrep、Trivy 和 OpenSCA。

预编译包面向 Apple 芯片 Mac。桌面应用未经 Apple 公证。Cursor 和 IntelliJ IDEA 的完整窗口尚未实机验证。安装或升级前请核对 [SHA256SUMS](https://github.com/zyzfred/SecurityDiff/releases/download/v0.2.0/SHA256SUMS)，再按[安装指南](docs/install.md)操作。
