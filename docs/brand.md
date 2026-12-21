# Tiny432 的项目标识与来源

## 1. [直接执行]

<img src="assets/tiny432.svg" alt="Tiny432 加减号盾牌与字标" width="252">

项目名为 **Tiny432**，中文名为 **小小**。在编辑器扩展列表中显示为 **Tiny432 · 小小**。功能描述为「代码安全差异」（Security Diff）。现有命令、缓存路径和插件标识保持兼容。

[盾牌 SVG](assets/mark.svg)、[透明背景 PNG](assets/mark.png) 和 [Tiny432 组合字标](assets/tiny432.svg)使用与交互报告相同的加减号盾牌。macOS 的应用图标保留原有的桌面底板。标识用于识别项目、版本和改动来源。

| 对象 | 标识 |
| --- | --- |
| 交互原型 | [在线相册演示](https://zyzfred.github.io/SecurityDiff/) · [可下载的独立演示](https://github.com/zyzfred/SecurityDiff/releases/download/v0.2.0/security-diff.html) |
| 源码及版本 | [zyzfred/SecurityDiff](https://github.com/zyzfred/SecurityDiff) · [Releases](https://github.com/zyzfred/SecurityDiff/releases) |
| CLI 与技能 | `security-diff` |
| 本地插件 | `security-diff@security-diff-local` |
| 用户数据 | `~/.security-diff`，另可显式指定 `SECURITY_DIFF_HOME` |
| JSON 契约 | `version: 1`，与程序发布号分开 |
| 扫描规则 | 保持 `SD.*` 前缀，方便追溯和跨版本比对 |

## 2. [深度交互]

按 [Apache-2.0](../LICENSE) 使用、修改或嵌入代码。进行二次分发时请保留相应许可和声明，清楚标注修改来源。许可中的标识使用范围见[第 6 条](https://www.apache.org/licenses/LICENSE-2.0)。集成说明可直接链接源码及具体版本。

衍生项目请使用自己的发布身份，避免让使用者误以为是由本仓库维护者或宿主厂商发布。兼容某个编辑器或助手不表示取得该厂商的认可。
