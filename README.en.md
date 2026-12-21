# <img src="docs/assets/mark.svg" width="32" alt=""> Tiny432

**See who gained access when an AI coding assistant changed your code.**

[**Try the demo**](https://zyzfred.github.io/SecurityDiff/) · [简体中文](README.md) · [Download the offline demo](https://github.com/zyzfred/SecurityDiff/releases/download/v0.2.0/security-diff.html) · [v0.2.0 preview](https://github.com/zyzfred/SecurityDiff/releases/tag/v0.2.0) · [Apache-2.0](LICENSE)

Tiny432 (小小) is a local, open-source security diff for AI-assisted development. It runs after a coding turn or a file save. It connects findings to the changed lines and drafts a repair request for the decisions you make. The built-in checks require no account, API key, or remote model. The current UI and generated prompts are in Simplified Chinese.

## 1. [直接执行] Quick start

A photo gallery change adds `link` to both `preview` and `download`. A visitor with a valid link can now save the original. Revoking the link later may leave that local copy intact.

1. [Open the live demo](https://zyzfred.github.io/SecurityDiff/) or download [security-diff.html](https://github.com/zyzfred/SecurityDiff/releases/download/v0.2.0/security-diff.html) and open it locally. It is self-contained. The [repository file](prototype/security-diff.html) displays as source on GitHub.
2. Select the line 3 annotation and try **模拟下载原件** (simulate downloading the original). No download takes place.
3. Choose **仅预览** (preview only) and **查看草稿** (review draft). The proposed change preserves previews for guests and downloads for members. Choose **预览和下载** to keep both and request tests only, or **本次忽略** to skip.

[![The original, current and proposed permissions for a guest with a share link, shown beneath the annotated download line.](docs/assets/preview.png)](https://zyzfred.github.io/SecurityDiff/)

### Run locally

From a trusted source checkout with Go 1.25 and Git, run the following. The demo uses synthetic input and has no runtime dependencies outside the browser. No hooks are installed.

```sh
make demo
./dist/security-diff demo --format json
```

Open `prototype/security-diff.html` locally. To inspect a real checkout, replace the path below.

```sh
./dist/security-diff scan --root /path/to/project --report auto
./dist/security-diff open --root /path/to/project
```

### Connect a host

[Download the preview builds](https://github.com/zyzfred/SecurityDiff/releases/tag/v0.2.0) and verify your file against `SHA256SUMS`. Prebuilt packages target Apple silicon. The macOS companion requires macOS 13 or later. Binaries use ad hoc local signing and have not been notarized by Apple.

| Host | Setup and behavior |
| --- | --- |
| Codex | From the extracted Mac package, run `python3 scripts/install.py --codex`. Review `UserPromptSubmit`, `Stop` and `Interrupt` in `/hooks`, then start a fresh conversation. A menu bar shield reopens an independent review window. The built-in Codex diff is unchanged. |
| Claude Code | Use `python3 scripts/install.py --claude`. Copy the selected draft into the conversation yourself. |
| VS Code or Cursor | Install the VSIX for your platform. Open a trusted local Git workspace and check the working-tree side of the diff. |
| IntelliJ IDEA | Install the IDE plugin ZIP from disk. Use the status bar or Tools menu in a trusted project. |
| CI or another editor | Call `scan --format json` once per snapshot. Inspect `partial` and `statuses` along with `findings`. See the [Node adapter](sdk/security-diff.mjs) and [CI script](integrations/ci/check.sh). |

The installer requires Python 3.9+. For a macOS source build, run `make mac` with Swift 6 before installation. Use a single install method per host. Detach with `python3 scripts/install.py --codex --detach` or substitute `--claude`. This removes the managed hooks and skill, leaving local reports and binaries intact.

## 2. [深度交互] Trust and scope

- Local rules cover selected authorization changes, suspicious secrets, common code patterns, a small set of dependency advisories, and potentially unsafe text in local MCP and Skill definitions. External Semgrep, Trivy and OpenSCA scans require separately supplied executables and data.
- No telemetry. Automatic checks do not start a model turn or edit code. Only a confirmed, revalidated draft can be handed to its originating local Codex conversation. The static HTML demo can only preview and copy. Your chosen assistant may use cloud inference and consume your quota.
- Reports under `~/.security-diff` can contain sensitive filenames, package details and findings. Keep them private. A clean scan does not establish that the application enforces the intended policy.
- The CLI supports SARIF 2.1.0 for findings and SPDX 2.3 JSON for observed dependencies. An incomplete scan or a missing advisory database should be visible to your integration.

[Release notes](CHANGELOG.md) · [Installation](docs/install.md) · [Reproducible Git example](docs/first-check.md) · [Integration](docs/integrate.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

This is an independent open-source project. Host names describe compatibility only.
