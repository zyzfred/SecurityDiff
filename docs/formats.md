# SARIF 与 SPDX 离线导出

## 1. [直接执行]

两个导出器接收同一份已脱敏的 `core.Report`，返回 UTF-8 JSON。导出不会再读项目、调用扫描器或联网。结果可以直接由流水线归档。报告仍然包含相对文件名和依赖信息，对外共享前请检查这些元数据。

| 目标 | 输出 | 使用建议 |
| --- | --- | --- |
| 定位待核实的安全问题 | `formats.SARIF(report)` | 读取 `runs[0].results`，同时检查 `runs[0].properties.partial` 和工具通知 |
| 了解扫描范围内的组件 | `formats.SPDX(report)` | 读取 `packages`、`relationships` 和文档 `comment`。若需要项目清单，选择完整项目检查并核对支持的包管理器 |

**SARIF 2.1.0。** 采用 [OASIS Errata 01 Schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json)。每个结果对应一个文件位置，路径按相对 URI 编码，行号从 1 开始。绝对路径、目录穿越和无效行号会使本次导出返回错误。高、中、低优先级分别映射到 `error`、`warning`、`note`。消息取受控标题和修复建议，原始证据、提示词、工具日志和本机根目录不进入输出。

`fingerprints["securityDiff/v1"]` 结合工具、规则、相对路径和引擎标识。引擎标识不变时，单纯挪动行号不改变指纹。缺少标识时回退到行号。`partialFingerprints["securityDiffRuleFile/v1"]` 仅标识同一文件中的同类规则，不能用作唯一键。结果的 `properties` 还可标明引擎、判断依据和变化类型。

**SPDX 2.3 JSON。** 按 [SPDX 文档信息](https://spdx.github.io/spdx-spec/v2.3.1/document-creation-information/) 和 [软件包信息](https://spdx.github.io/spdx-spec/v2.3.1/package-information/) 序列化。相同名称、版本及 PURL 的记录合并，相对来源路径去重。受支持的 [PURL](https://spdx.github.io/spdx-spec/v2.3.1/external-repository-identifiers/) 通过 `externalRefs` 保留，不透传注册表地址、查询参数和子路径。未知版本省略，不推断缺失的 PURL。未知许可、版权、下载地址使用 `NOASSERTION`，`filesAnalyzed` 为 `false`，关系仅包含文档对已观察组件的 `DESCRIBES`。

文档时间取报告创建时间的 UTC 整秒。时间为空或格式错误时返回错误。相同输入重复导出字节一致，文档内容变化会更新命名空间。导出不提供安装状态、传递依赖图或许可证结论。

## 2. [深度交互]

### 覆盖缺口

SARIF 中 `executionSuccessful` 描述汇总过程。缺失扫描器、跳过项和部分成功分别进入 `toolExecutionNotifications` 与 SPDX 的 `comment`。SPDX 还记录省略的不支持或不安全的元数据数量。报告的范围可能只是一轮改动。零条发现、零个组件均不足以证明项目安全或依赖齐全。

### 复现规范验证

在源码根目录运行 `go test ./internal/formats` 即可离线检查字段、稳定指纹、去重和敏感信息边界。额外的官方 Schema 测试需要准备两份固定文件及 Python 校验器，以下联网准备仅用于开发验证。

```sh
export SECURITY_DIFF_SCHEMA_DIR="$(mktemp -d)"
curl -fsSL https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json \
  -o "$SECURITY_DIFF_SCHEMA_DIR/sarif-schema-2.1.0.json"
curl -fsSL https://raw.githubusercontent.com/spdx/spdx-spec/v2.3.1/schemas/spdx-schema.json \
  -o "$SECURITY_DIFF_SCHEMA_DIR/spdx-schema-2.3.json"
python3 -m venv "$SECURITY_DIFF_SCHEMA_DIR/venv"
. "$SECURITY_DIFF_SCHEMA_DIR/venv/bin/activate"
python3 -m pip install 'jsonschema==4.26.0' 'rfc3339-validator==0.1.4' 'rfc3986-validator==0.1.1'
```

以下步骤可在离线环境中运行。测试脚本会先核对固定的 Schema SHA-256，再验证日期、URI 和文档结构。第二条命令中的文件名替换为待检查的导出文件。

```sh
go test -count=1 -v ./internal/formats
python3 internal/formats/testdata/validate.py "$SECURITY_DIFF_SCHEMA_DIR" findings.sarif inventory.spdx.json
```

Schema 能确认文档结构，无法替代扫描准确率、数据完整性或目标平台导入测试。可用 `go test -run '^$' -bench=BenchmarkExport -benchmem ./internal/formats` 单独测量每 1,000 条合成记录的导出开销。
