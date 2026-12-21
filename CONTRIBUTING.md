# 参与开发

提交误报或兼容性问题时，请附上版本、复现步骤和最小合成样例。涉及 Tiny432 自身的漏洞，请按[安全反馈](SECURITY.md)私下报告。

## 本地开发

在仓库根目录运行以下命令。需要 Go 1.25、Git、Python 3 和 Node.js 22+。桌面组件、外部引擎及编辑器的测试环境见[构建与测试](docs/testing.md)。

```sh
make test
make demo
python3 scripts/test-docs.py
node --test integrations/vscode/test/*.test.js
```

[相册练习](docs/first-check.md)可以复现一次权限放宽和复查。修改 `internal/render` 后运行 `make demo` 更新原型。请勿直接编辑生成的 HTML。

## 提交检查

| 改动 | 建议覆盖的情况 |
| --- | --- |
| `internal/review` 规则 | 一对应该命中和不应命中的样例，检查行号、重复命中和敏感内容遮盖 |
| `internal/gitdiff`、`internal/bridge` | 已有未提交改动、轮次切换、过期报告和取消 |
| `integrations`、`internal/render` | 窄窗口、键盘操作、空结果、部分覆盖和用户取消 |
| `internal/engines`、`internal/formats` | 工具未安装、缺库、输入解析失败和导出校验 |
| 文档 | 从干净检出运行示例，核对链接、适用版本和前提条件 |

请在拉取请求中说明解决的问题、验证方法和未测试的环境。截图和测试数据应使用虚构内容。不要提交私有仓库、密钥、真实对话、原始报告或个人路径。

新增宿主集成时保留用户确认步骤。自动检查不得擅自发起模型请求、写入业务代码或改变宿主信任设置。引入第三方内容时说明来源和许可。
