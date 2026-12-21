# 检查规则与离线引擎

自动检查使用内置规则，不需要账号、模型或外部工具。手动扫描可以调用本机的 Semgrep、Trivy 和 OpenSCA，也可以导入已有报告。程序不会自动下载扫描器、规则或漏洞库。

## 内置规则

| 规则 | 检查内容 | 如何复核 |
| --- | --- | --- |
| `SD.AUTH.001` | 文件中可识别的身份或权限检查减少 | 确认检查是否迁移到中间件或上层入口 |
| `SD.AUTH.002` | JSON 顶层 `download` 允许 `link` | 若 `preview` 也允许 `link` 且成员仍能下载，可在报告里选择授权范围。其他权限格式需另行核对 |
| `SD.SECRET.001` | 疑似硬编码令牌、私钥头或敏感常量 | 原文已遮盖，插件不会联网验证凭据 |
| `SD.SECRET.002` | 前端公开变量名指向高权限配置 | 核实变量用途和实际打包内容 |
| `SD.CODE.001` | 动态拼接数据库查询 | 核实输入来源与参数绑定 |
| `SD.CODE.002` | 动态写入 HTML | 核实内容来源及转义或净化步骤 |
| `SD.CODE.003` | 动态命令或显式使用命令解释器 | 检查传参方式与可控输入 |
| `SD.CODE.004` | 显式关闭 TLS 证书校验 | 核实连接的使用范围和验证配置 |
| `SD.MCP.001`、`SD.MCP.002` | 本地工具说明中的可疑指令、不可见字符或同名工具的描述变化 | 对照可信来源确认变更。扫描不会连接 MCP 服务 |
| `SD.SKILL.001`、`SD.SKILL.002` | 疑似越权指令、隐藏文本和不可见控制符 | 对比源文件与渲染内容。文档中的反例也可能命中 |
| `SD.DEP.001`、`SD.DEP.002` | 固定版本的 [lodash](https://github.com/advisories/GHSA-35jh-r3h4-6jhm) 和 [Log4j Core](https://github.com/advisories/GHSA-jfh8-c2jp-5v3q) | 仅匹配这两份公告的普通三段数字版本。核实部署版本和使用路径 |

内置检查不做完整的跨文件数据流分析。报告中的文件级发现可能早于本轮改动，多个工具也可能分别报告同一处问题。

## 运行外部引擎

以下示例使用用户级安装目录。按本机路径修改所需变量，`--engines` 可以只指定一种工具。可执行文件和数据库应存放在仓库外的可信目录。

```sh
export SECURITY_DIFF_SEMGREP="$HOME/.security-diff/tools/osemgrep"
export SECURITY_DIFF_TRIVY="$HOME/.security-diff/tools/trivy"
export SECURITY_DIFF_TRIVY_CACHE="$HOME/.security-diff/cache/trivy"
export SECURITY_DIFF_OPENSCA="$HOME/.security-diff/tools/opensca-cli"
export SECURITY_DIFF_OPENSCA_DB="$HOME/.security-diff/db/opensca.json"

"$HOME/.security-diff/bin/security-diff" scan --engines semgrep,trivy,opensca
```

`SECURITY_DIFF_TRIVY_CACHE` 指向包含 `db/trivy.db` 与 `db/metadata.json` 的父目录。OpenSCA 的自备 JSON 库与 Trivy 数据库不可互换。没有 OpenSCA 公告库时可留空。CLI 优先使用显式设置，其次检查 `~/.security-diff`（或自定义 `SECURITY_DIFF_HOME`）下对应路径，仍未找到可执行文件时依次查找 `/opt/homebrew/bin`、`/usr/local/bin`、`/usr/bin` 和 `~/.local/bin`，不从项目或系统 PATH 中任意选择程序。Windows 请显式指定可信的绝对路径。只设置运行所需的变量，不要从仓库配置载入路径。

外部引擎与内置检查读取同一份选定文件快照，`--staged` 使用暂存区内容，不混入后续落盘修改。外部引擎可能报告同一文件中早已存在的问题。报告将这些结果标为文件级发现。

### 准备 OpenSCA 公告库

按[转换说明](catalog.md)用授权的离线 OSV 归档生成 OpenSCA 数据。只含部分可列明的精确版本。完成转换后，可运行以下命令校验主文件摘要、保留来源和许可元数据并安装。脚本同时更新本地 CLI，不修改任何宿主钩子。

```sh
python3 scripts/install.py --opensca-catalog /path/to/opensca.json
```

加载此子集时，报告明确说明有限范围。未带严重程度的 OpenSCA 匹配按中优先级提示核查。更新 Trivy 库和 OpenSCA 子集需要显式维护，自动扫描不会联网获取情报。

## 已验证的工具版本

| 工具 | 验证版本 | 主要能力 | 离线条件 |
| --- | --- | --- | --- |
| [Semgrep CE](https://docs.semgrep.dev/cli-reference) | 1.190.0，原生 osemgrep，macOS arm64 | 由项目维护的六条本地规则，检查 Python、JS/TS 和 Go 中显式禁用 TLS 校验、动态 HTML、Shell 参数和 SQL 插值等模式 | 使用[项目规则](https://github.com/zyzfred/SecurityDiff/blob/main/internal/engines/semgrep.yaml)，不加载在线注册表，关闭[遥测](https://docs.semgrep.dev/metrics)、版本检查和 Git 忽略规则。使用独立二进制时保留原有相对路径下的动态库 |
| [Trivy](https://trivy.dev/docs/latest/guide/advanced/air-gap/) | 0.77.0，macOS arm64 | 文件中的疑似凭据与可识别的软件包，结合本地库检测有公告的依赖 | 关闭全部数据库、检查项、版本和 VEX 仓库更新，另行关闭[遥测](https://trivy.dev/docs/latest/guide/advanced/telemetry/)。缺库时仅做密钥检测与组件清单。过期库仍可用，明确标注不完整 |
| [OpenSCA CLI](https://github.com/XmirrorSecurity/OpenSCA-cli/tree/v3.0.12) | 3.0.12，macOS arm64 | npm、Python、Go、Maven 等受支持清单的组件解析和本地公告匹配 | 只执行已核实的 3.0.12，其他版本可导入 JSON。按[官方格式](https://opensca.xmirror.cn/docs/v1/cli.html)自备离线 JSON 库，缺库时只生成清单。不要把演示数据库当作完整公告源 |

OpenSCA 3.0.12 会在二进制旁尝试创建空的 `.opensca-cache` 目录。请采用专属安装目录，已有内容或符号链接的缓存会被拒绝。该版本[在注册表配置为空时保留内置远端地址](https://github.com/XmirrorSecurity/OpenSCA-cli/blob/v3.0.12/opensca/sca/javascript/sca.go)。适配器覆盖所有默认仓库为不可用的本地协议，关闭动态命令、云端账号、UI 与归档递归，排除自带仓库或镜像定义的 Maven 清单。缺少锁文件或跨文件信息时，传递依赖可能不完整。

## 导入原生 JSON

```sh
"$HOME/.security-diff/bin/security-diff" scan \
  --import semgrep=/path/to/semgrep.json \
  --import trivy=/path/to/trivy.json \
  --import opensca=/path/to/opensca.json
```

输入分别是 Semgrep `results`、Trivy 文件扫描 `Results` 和 OpenSCA `task_info` 与 `children` 图。建议在受检仓库根目录生成报告，原生报告放在仓库外，使用仓库相对路径。导入不会运行工具，也无法倒推原始扫描的范围、是否联网或数据库是否完整。报告版本与工作区是否匹配由生成方保证。

原始报告可能包含敏感代码、匹配值和日志。适配器不复制这些字段，仅使用安全位置、受限的规则标识、可信说明模板及规范化组件坐标。SPDX 清单输出观察到的组件，SARIF 输出发现。多处命中缺少准确行号时以清单首行定位，不能将首行视为漏洞出现的位置。

## 资源限制和返回状态

每个工具使用独立的私有临时目录。仅复制选定的普通文本文件，跳过符号链接、二进制文件和控制文件。默认单引擎上限为 1,000 文件、每文件 2 MiB、合计 32 MiB、45 秒。报告上限 32 MiB，过度复杂的输入也会被拒绝。各工具并行执行，按请求顺序合并。本地工具以当前用户权限运行，离线参数和隔离环境不能替代操作系统沙箱。高保密环境可在禁网容器中预置工具和数据库，或只导入报告。

| 状态 | 含义 |
| --- | --- |
| `ok` | 指定范围已处理，或范围内没有适用的文件。无法证明全部代码安全 |
| `partial` | 工具返回了部分结果，如缺库、数据库过期、解析失败或文件超限 |
| `unavailable` | 工具缺失、路径不可信或离线行为未经确认 |
| `error` | 执行失败、超时、取消或报告不可解析 |

## 复现适配测试

```sh
go test ./internal/engines
SECURITY_DIFF_TEST_ENGINES=1 go test -count=1 -race -v ./internal/engines
```

首条只用合成报告、受控子进程和边界用例。第二条需要上表列出的工具及 Trivy 缓存，在临时目录创建合成样例和独立的 OpenSCA 测试公告，并验证带库与无库两种路径。无需扫描真实项目或配置任何真实密钥。
