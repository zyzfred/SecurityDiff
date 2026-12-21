#!/usr/bin/env python3
"""Produce reproducible source and local installation archives without publishing."""

from pathlib import Path
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED
import hashlib
import json
import os
import plistlib
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
manifest = json.loads((ROOT / "integrations/codex/plugin.json").read_text())
version = manifest["version"]
binary = DIST / "security-diff"
meta = subprocess.check_output(
    ["go", "version", "-m", str(binary.resolve())], text=True
)
platform = dict(re.findall(r"\b(GOOS|GOARCH)=(\w+)", meta))
tag = platform["GOOS"] + "-" + platform["GOARCH"]
if tag != "darwin-arm64":
    raise SystemExit("Native release currently verified only on darwin-arm64")
if subprocess.check_output([binary, "version"], text=True).strip() != version:
    raise SystemExit("Version mismatch")
cli = binary.read_bytes()
mac = (DIST / "security-diff-mac").read_bytes()
license_text = (ROOT / "LICENSE").read_bytes()
artifacts = []


def archive(name, members):
    target = DIST / (name + ".zip")
    with ZipFile(target, "w") as z:
        for file, (content, mode) in sorted(members.items()):
            assert ".." not in Path(file).parts and not file.startswith("/")
            if str(Path.home()).encode() + b"/" in content:
                raise SystemExit("Personal build path in " + file)
            q = ZipInfo("security-diff/" + file, (2026, 1, 1, 0, 0, 0))
            q.create_system = 3
            q.external_attr = (0o100000 | mode) << 16
            z.writestr(q, content, ZIP_DEFLATED, compresslevel=9)
    artifacts.append(target)
    print(target.name, len(members), "entries")


def include(files, relative):
    p = ROOT / relative
    if p.is_symlink() or not p.is_file():
        raise ValueError(relative)
    files[relative] = (p.read_bytes(), 0o755 if os.access(p, os.X_OK) else 0o644)


public = {}
shared_docs = (
    "LICENSE",
    "README.md",
    "README.en.md",
    "CHANGELOG.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "docs/assets/mark.svg",
    "docs/assets/mark.png",
    "docs/assets/preview.png",
    "docs/assets/tiny432.svg",
)
for f in (".gitignore", "go.mod", "Makefile", *shared_docs):
    include(public, f)
suffixes = {
    ".go",
    ".js",
    ".mjs",
    ".cjs",
    ".json",
    ".py",
    ".sh",
    ".md",
    ".css",
    ".html",
    ".swift",
    ".plist",
    ".java",
    ".xml",
    ".yaml",
    ".yml",
}
for area in ("cmd", "internal", "sdk", "integrations", "docs", "prototype", "scripts"):
    for p in sorted((ROOT / area).rglob("*")):
        if p.is_file() and p.suffix in suffixes and "__pycache__" not in p.parts:
            if p.name.endswith((".spdx.json", ".meta.json")) or p.name in (
                "opensca.json",
                "settings.json",
                "latest.json",
            ):
                raise SystemExit("Unexpected generated file: " + p.name)
            include(public, p.relative_to(ROOT).as_posix())
archive("security-diff-" + version + "-source", public)
standalone = {
    "dist/security-diff": (cli, 0o755),
    "dist/security-diff-mac": (mac, 0o755),
}
for f in (
    *shared_docs,
    "prototype/security-diff.html",
    "scripts/install.py",
    "scripts/check-codex.py",
    "scripts/build-opensca-db.py",
    "integrations/skills/security-diff/SKILL.md",
    "integrations/ci/check.sh",
    "sdk/security-diff.mjs",
):
    include(standalone, f)
for f in sorted(public):
    if f.startswith("docs/") or f.startswith("integrations/claude/"):
        standalone[f] = public[f]
# Preserve the pre-signed LaunchServices bundle including its resources.
bundle = DIST / "Security Diff.app"
subprocess.run(
    ["/usr/bin/codesign", "--verify", "--deep", "--strict", bundle], check=True
)
info = plistlib.loads((bundle / "Contents/Info.plist").read_bytes())
assert info["CFBundleShortVersionString"] == version
assert info["CFBundleIdentifier"] == "org.securitydiff.desktop"
assert subprocess.check_output(
    [bundle / "Contents/MacOS/security-diff", "version"], text=True
).strip() == version
for rel in (
    "Info.plist",
    "MacOS/security-diff",
    "MacOS/security-diff-mac",
    "Resources/AppIcon.icns",
    "_CodeSignature/CodeResources",
):
    include(standalone, "dist/Security Diff.app/Contents/" + rel)
archive("security-diff-" + tag, standalone)

# Standalone Codex marketplace. The installed plugin resolves its private copy
# of the scanner, never a command name from the user's project.
prefix = "plugins/security-diff/"
codex = {
    ".agents/plugins/marketplace.json": public["integrations/codex/marketplace.json"],
    prefix + ".codex-plugin/plugin.json": public["integrations/codex/plugin.json"],
    prefix + "LICENSE": (license_text, 0o644),
    prefix + "assets/mark.png": public["docs/assets/mark.png"],
}
# Use the embedded scanner for the hook too. No additional CLI copy,
# repository search, or global installation is required.
for rel, member in standalone.items():
    if rel.startswith("dist/Security Diff.app/"):
        codex[prefix + "bin/" + rel.removeprefix("dist/")] = member
plugin_binary = '"${PLUGIN_ROOT}/bin/Security Diff.app/Contents/MacOS/security-diff"'
hooks = {}
for event in ("UserPromptSubmit", "Stop", "Interrupt"):
    hooks[event] = [
        {
            "hooks": [
                {
                    "type": "command",
                    "command": plugin_binary + " hook --host codex",
                    "async": True,
                    "timeout": 3 if event == "Interrupt" else 25,
                }
            ]
        }
    ]
codex[prefix + "hooks/hooks.json"] = (
    json.dumps({"hooks": hooks}, indent=2).encode(),
    0o644,
)
skill = (
    public["integrations/skills/security-diff/SKILL.md"][0]
    .decode()
    .replace("`'@BINARY@'", "`" + plugin_binary)
)
skill = skill.replace(
    "在当前项目工作目录执行。",
    "在当前项目工作目录执行。命令中 PLUGIN_ROOT 指当前 SKILL.md 文件所在目录的上两级。请先用该文件的真实位置确定绝对路径，不能信任项目或工作区传入的同名变量。",
)
codex[prefix + "skills/security-diff/SKILL.md"] = (skill.encode(), 0o644)
archive("security-diff-codex-" + tag, codex)
for file in (
    DIST / ("security-diff-vscode-" + tag + ".vsix"),
    DIST / ("security-diff-idea-" + tag + ".zip"),
):
    with ZipFile(file) as z:
        copies = [n for n in z.namelist() if n.endswith("/bin/security-diff")]
        assert len(copies) == 1 and z.read(copies[0]) == cli, (
            "Rebuild editor archives before release"
        )
    artifacts.append(file)
# Every name listed in SHA256SUMS is a public release asset. Raw helper
# binaries stay in the install archives. Publish the exact tested demo too.
demo = DIST / "security-diff.html"
demo.write_bytes(public["prototype/security-diff.html"][0])
artifacts.append(demo)
with (DIST / "SHA256SUMS").open("w", encoding="utf-8") as sums:
    for file in sorted(artifacts):
        print(
            hashlib.sha256(file.read_bytes()).hexdigest(),
            file.name,
            sep="  ",
            file=sums,
        )
