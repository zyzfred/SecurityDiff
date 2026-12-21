# 安全反馈

## 报告 Tiny432 自身的漏洞

如果发现数据意外外发、草稿发给了错误的会话、读取超出项目范围或绕过宿主信任检查，请优先使用仓库的 **Security → Report a vulnerability** 私下联系维护者。

若仓库未显示该入口，可在 [Issues](https://github.com/zyzfred/SecurityDiff/issues) 中请求私密联系方式。请勿公开漏洞细节、真实项目或个人信息。

## 误报和兼容性问题

在 [Issues](https://github.com/zyzfred/SecurityDiff/issues) 中提供 Tiny432 版本、操作系统、宿主版本、复现步骤、预期结果和实际结果。请用最小合成样例替代真实代码。

请勿上传 `~/.security-diff`、完整仓库、密钥、对话记录或未经检查的报告。即使凭据已遮盖，路径、组件版本和权限变化仍可能敏感。数据保存位置和助手交接流程见[架构说明](docs/architecture.md)。
