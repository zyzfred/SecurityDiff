# 版本记录

## [v0.2.0](https://github.com/zyzfred/SecurityDiff/releases/tag/v0.2.0) · 2026-12-21

Tiny432 · 小小首次公开预览。[在线演示](https://zyzfred.github.io/SecurityDiff/)与[离线 HTML](https://github.com/zyzfred/SecurityDiff/releases/download/v0.2.0/security-diff.html)使用同一份相册样例。

- 编程助手完成一轮任务后，在本机检查代码、权限、密钥、依赖和本地工具说明的变化。
- 在 macOS 菜单栏找回近期报告。Codex 使用独立侧窗，VS Code 在 Git 差异的工作树一侧显示行内提示。
- 对比改动前、当前和拟议的分享权限。用户可以保留原需求、只补测试或忽略本次提醒。
- 提交给原 Codex 会话前检查文件版本并展示完整草稿。报告过期后暂停提交，重复请求不会重复入队。
- 提供 CLI、Node.js 适配器、JSON v1、SARIF 2.1.0 和 SPDX 2.3 JSON。可选用本机 Semgrep、Trivy 和 OpenSCA。

预编译包面向 Apple 芯片 Mac。桌面应用未经 Apple 公证。Cursor 和 IntelliJ IDEA 的完整窗口尚未实机验证。安装或升级前请核对 [SHA256SUMS](https://github.com/zyzfred/SecurityDiff/releases/download/v0.2.0/SHA256SUMS)，再按[安装指南](docs/install.md)操作。
