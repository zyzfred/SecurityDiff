# 版本记录

## 1. [直接执行]

### [v0.2.0](https://github.com/zyzfred/SecurityDiff/releases/tag/v0.2.0) · Tiny432 · 小小 · 代码安全差异原型

首次公开预览。[直接体验](https://zyzfred.github.io/SecurityDiff/)。源码、[单文件演示](prototype/security-diff.html)、Apple 芯片 Mac 安装包、Codex 本地目录、VSIX 与 IDEA 插件来自同一个版本。安装前请核对 [SHA256SUMS](https://github.com/zyzfred/SecurityDiff/releases/download/v0.2.0/SHA256SUMS)。

- **找回提示**　macOS 显示非激活风险卡片。应用启动后可从菜单栏盾牌找回近期记录，历史快照只读。
- **定位变更**　安全批注紧邻文件行号。VS Code 支持 Git 工作树一侧的行内影响、长行入口和原地选择。Codex 通过独立侧窗显示结果。
- **理解影响**　相册分享场景展示改动前、当前和拟议权限。模拟下载无需访问真实文件。只有明确的选择才会进入交接草稿。
- **控制交接**　原生窗口核对文件版本、展示提示词全文、等待确认后交给原会话。过期结果不可提交，重复的同一请求受保护。
- **嵌入与导出**　CLI、Node 适配器、CI 脚本及 JSON v1。内置离线规则，可选 Semgrep、Trivy、OpenSCA。支持 SARIF 2.1.0 与 SPDX 2.3 JSON。

## 2. [深度交互]

### 适用范围

本版面向本地工作区。覆盖完整时没有发现也无法证明业务安全。内置依赖公告范围有限，外部工具和数据库需另外准备。桌面包未经 Apple 公证，尚未上架公共插件市场。Cursor 和 IDEA 的完整窗口仍需实机验收。详见[测试方法](docs/testing.md)及[交互验证](docs/ux-validation.md)。

### 升级

已使用早期本地版本时，保留已有技术 ID 和缓存目录。退出旧桌面应用后执行相同安装方式并检查钩子。历史结果可用 `inbox --report "/absolute/path/latest.html" --refresh-view` 重绘而无需改动原记录。参见[安装文档](docs/install.md)。
