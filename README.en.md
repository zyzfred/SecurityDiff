# <img src="docs/assets/mark.svg" width="32" alt=""> Tiny432

[Live demo](https://zyzfred.github.io/SecurityDiff/) · [Offline demo](https://github.com/zyzfred/SecurityDiff/releases/download/v0.3.0/security-diff.html) · [Download v0.3.0](https://github.com/zyzfred/SecurityDiff/releases/tag/v0.3.0) · [简体中文](README.md)

Tiny432 (小小) checks code changes locally after a coding assistant finishes a turn or an editor saves a file. It annotates the affected lines and drafts a repair request based on the behavior you choose to keep. Built-in checks require no account, API key, or remote model. The interface and repair prompts are in Simplified Chinese.

In the [gallery demo](https://zyzfred.github.io/SecurityDiff/), a change adds `link` to both `preview` and `download`. If the service honors those settings, anyone with the link can save the original photo. Revoking the link later won't remove copies people have saved.

[![The download annotation on line 3 and a comparison of the original, current, and proposed permissions.](docs/assets/preview.png)](https://zyzfred.github.io/SecurityDiff/)

Select **模拟下载原件** to simulate a download, then **仅预览** to keep previews for visitors and original downloads for members. Open **查看草稿** to review the draft. If the change was intentional, choose **预览和下载** to request tests only or **本次忽略** to skip it. The demo uses synthetic data and cannot submit tasks.

## Run locally

From a trusted checkout with Go 1.25 and Git, run the following commands to build the CLI and generate the demo without installing hooks.

```sh
make demo
./dist/security-diff demo --format json
```

Open [prototype/security-diff.html](prototype/security-diff.html) in a local browser. To inspect a working tree, replace the path below.

```sh
./dist/security-diff scan --root /path/to/project --report auto
./dist/security-diff open --root /path/to/project
```

After switching Codex conversations, run `./dist/security-diff where --root /path/to/project` from this checkout to find saved alerts. Add `--id a1b2c3d4` with the report number from the notification to narrow the results. **复制位置** copies the relative path and line at scan time. Files skipped during a check have no finding line.

## Installation

[Preview builds](https://github.com/zyzfred/SecurityDiff/releases/tag/v0.3.0) target Apple silicon. Verify your file against [SHA256SUMS](https://github.com/zyzfred/SecurityDiff/releases/download/v0.3.0/SHA256SUMS). The macOS companion requires macOS 13 or later. It uses ad hoc signing and has not been notarized by Apple.

| Host | Setup |
| --- | --- |
| Codex | From the extracted Mac package, run `python3 scripts/install.py --codex`. Review `UserPromptSubmit`, `Stop` and `Interrupt` in `/hooks`, then start a fresh conversation. The menu bar shield opens a separate review window. |
| Claude Code | Run `python3 scripts/install.py --claude`. Copy the selected draft into your conversation. |
| VS Code or Cursor | Install the VSIX and open a trusted local Git workspace. Check the working-tree side of the diff. |
| IntelliJ IDEA | Install the plugin ZIP from disk. Use the status bar or Tools menu in a trusted project. |
| CI or another editor | Call `scan --format json`. Inspect `partial` and `statuses` alongside `findings`. See the [Node adapter](sdk/security-diff.mjs) and [CI script](integrations/ci/check.sh). |

The installer requires Python 3.9+. For a macOS source build, run `make mac` with Swift 6 before installation. Use one installation method per host. To remove the managed hooks and skill, run `python3 scripts/install.py --codex --detach` or substitute `--claude`. This leaves local reports and binaries intact.

## Coverage and privacy

- Local rules cover selected access changes, possible credentials in code, risky code patterns, a small set of dependency advisories, and suspicious text in local MCP and Skill definitions. Optional Semgrep, Trivy and OpenSCA scans require separately installed tools and data.
- Tiny432 collects no telemetry. Automatic checks never start a model turn or edit code. The native app verifies the draft against the current files and asks for confirmation before sending it to the original local Codex conversation. Your assistant may use cloud inference and consume your quota.
- Reports under `~/.security-diff` can include sensitive paths, package details and findings. Keep them private. Verify actual access with application tests even after a finding clears.
- The CLI exports findings as SARIF 2.1.0 and observed components as SPDX 2.3 JSON.

[Release notes](CHANGELOG.md) · [Installation guide](docs/install.md) · [Git example](docs/first-check.md) · [Integration](docs/integrate.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0](LICENSE)

Tiny432 is an independent open-source project. Host names identify supported integrations.
