# 可选的 OpenSCA 离线依赖公告子集

## 1. [直接执行]

`scripts/build-opensca-db.py` 在本地把 OSV 归档中一部分 GitHub 已审阅公告转成 [OpenSCA 3.0.12 自备 JSON](https://opensca.xmirror.cn/docs/v1/cli.html)。脚本只使用 Python 3.10 及以上版本的标准库。无需账号，不联网，不运行项目代码。插件运行时无需安装 Python。没有自备数据库时，OpenSCA 仍可生成组件清单。

**覆盖范围**　只收录 npm、PyPI、Maven 的已确认数字版本点。按既有检测器的版本比较规则给出复核线索。未命中可能是库覆盖不足、组件版本不明确或清单未完整解析。对准备上线的项目，仍需结合其他检测器和最新公告核实。

### 准备输入

可信来源为 [OSV 生态数据导出](https://google.github.io/osv.dev/data/)。可以在联网的维护机上一次性取得归档，再将文件和对应的响应头复制到离线机。每次下载应使用独立目录，避免混用不同批次。

```sh
catalog="$(mktemp -d)"
for eco in npm PyPI Maven; do
  curl --fail --silent --show-error --proto '=https' \
    --dump-header "$catalog/$eco.headers" \
    --output "$catalog/$eco.zip" \
    "https://storage.googleapis.com/osv-vulnerabilities/$eco/all.zip" || exit 1
done
```

有本地归档时，直接把 `catalog` 指向它们所在的目录。无需重复下载。若归档旁有同名 `.headers`，脚本检查 Google Storage 响应中的长度和 MD5，记录上游对象代次与更新时间。没有对应文件时，元数据将标明未检查响应头。校验和可发现传输损坏，不能证明不可信来源的真实性。

### 本地转换与核验

从源码根目录运行。按需要保留一个或多个生态的参数。输出目录须已存在，建议使用仓库之外的独立目录。

```sh
python3 scripts/build-opensca-db.py \
  --npm "$catalog/npm.zip" --pypi "$catalog/PyPI.zip" --maven "$catalog/Maven.zip" \
  --output "$catalog/opensca.json"

python3 - "$catalog" <<'PY'
from pathlib import Path
import hashlib, json, sys
p = Path(sys.argv[1])
meta = json.loads((p / 'opensca.meta.json').read_bytes())
data = (p / 'opensca.json').read_bytes()
if hashlib.sha256(data).hexdigest() != meta['sha256']:
    raise SystemExit('catalog checksum mismatch')
rows = json.loads(data)
if len(rows) != meta['counts']['rows'] or len(rows) != len({r['id'] for r in rows}):
    raise SystemExit('catalog row count or identity mismatch')
print(meta['counts'])
PY
```

将同一批的 `opensca.json` 和 `opensca.meta.json` 保存在一起。使用 `SECURITY_DIFF_OPENSCA_DB` 指向第一份文件的绝对路径。第二份文件记录来源、许可、输入与输出 SHA-256、日期、转换范围及排除计数。新批次校验通过后再切换路径。程序及离线仓库设置见[检测器接入说明](engines.md)。请把归档和产物放在本地专用目录，排除在项目仓库与插件发行包之外。

## 2. [深度交互]

### 如何解释结果

| 数据 | 处理规则 |
| --- | --- |
| 来源 | GHSA 文件名须匹配记录 ID，记录须未撤回，带 GitHub 审阅标记、审阅时间、修改时间，并指向同一 ID 的 GitHub 已审阅公告。忽略其他数据源、描述、原文、示例和第三方别名 |
| 明列版本 | PyPI 与 Maven 保留一至五段纯数字版本。npm 保留三段稳定版本。跳过预发布、构建元数据和无法确定的上下文 |
| 区间 | 遵循 [OSV 版本事件定义](https://ossf.github.io/osv-schema/)。npm 只额外采用简单 SEMVER 范围明确包含的数字起点和末个受影响点。跳过起点哨兵 `0`，不展开中间版本，不把 `fixed` 当作受影响点。排除与同一公告中修复边界冲突的版本 |
| 精确匹配 | 用 `[v,v]||[w,w]` 表达离散版本，避免把间隙扩大为命中。OpenSCA 的[版本比较逻辑](https://github.com/XmirrorSecurity/OpenSCA-cli/blob/v3.0.12/cmd/detail/cmp.go)会归一化部分前缀、后缀和尾零，不能代替生态原生解析器。优先使用已锁定版本 |
| 多包公告 | OpenSCA [按本地 ID 去重](https://github.com/XmirrorSecurity/OpenSCA-cli/blob/v3.0.12/cmd/detail/origin.go)。同一 GHSA 涉及多包时，只有共享唯一 CVE 和来源才生成按组件区分的本地行键。保留原始 GHSA 和 CVE，不把行键当成公告编号 |
| 严重性 | 该子集只提供组件与版本事实，不转换评分。原始工具可能显示未知，插件的默认复核优先级不等于公告严重性。若日志显示外部仓库解析被禁，需同时保留传递依赖覆盖缺口 |

**数据署名**　数据来自 [GitHub Advisory Database 贡献者](https://github.com/github/advisory-database)，经 OSV 汇集。GitHub 数据库的[许可文件](https://github.com/github/advisory-database/blob/main/LICENSE.md)采用 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)。本转换选取已审阅条目、筛选数字版本点、合并重复组件并改写为 OpenSCA 字段。元数据保留署名和修改说明。此子集由使用者本地生成，与项目源码许可分开管理，不代表 GitHub、OSV 或 OpenSCA 背书。
