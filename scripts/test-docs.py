#!/usr/bin/env python3
"""Offline verification of the published tutorial, identity and public artifacts."""

from pathlib import Path
from urllib.parse import unquote, urlsplit
from zipfile import ZipFile
import hashlib
import io
import json
import os
import plistlib
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from doc_paths import DESKTOP_DOCS, SOURCE_DOCS

root = Path(__file__).resolve().parents[1]
dist = root / "dist"
binary = dist / "security-diff"
demo = root / "prototype/security-diff.html"
version = subprocess.check_output([binary, "version"], text=True).strip()
assets = set()


def check_documents():
    # Check links without fetching remote URLs or executing Markdown snippets.
    docs = {root / path for path in SOURCE_DOCS}
    for doc in sorted(docs):
        assert doc.is_file() and not doc.is_symlink(), doc
        text = doc.read_text()
        # A predictable heading hierarchy keeps the generated outline usable.
        previous = 0
        for section in re.split(r"^```.*$", text, flags=re.MULTILINE)[::2]:
            for match in re.finditer(r"^(#{1,6})\s+(.+)$", section, re.MULTILINE):
                level, heading = len(match[1]), match[2].strip()
                assert level <= previous + 1, (doc, heading)
                assert not re.match(r"^\d+[.)]\s+\[[^]]+\](?:\s|$)", heading), (doc, heading)
                previous = level
        tag = version
        for link in re.finditer(r'^## \[v([0-9]+\.[0-9]+\.[0-9]+)\]|\]\(([^)\s]+)\)|<img[^>]+src="([^"]+)"', text, re.M):
            if link[1]:
                if doc == root / "CHANGELOG.md":
                    tag = link[1]
                continue
            url = link[2] or link[3]
            if "/releases/download/" in url and "zyzfred/SecurityDiff" in url:
                # Historical entries keep links to the assets published with that tag.
                expected = f"https://github.com/zyzfred/SecurityDiff/releases/download/v{tag}/"
                assert url.startswith(expected), (doc, url)
                if tag == version:
                    assets.add(url.removeprefix(expected))
            parts = urlsplit(url)
            if parts.scheme or not parts.path:
                continue
            target = (doc.parent / unquote(parts.path)).resolve()
            assert root in target.parents and target.exists(), (doc, target)
            if target.suffix.lower() == ".md":
                assert target in docs, (doc, "link to unpublished document", target)
    print(f"Markdown links in {len(docs)} documents passed")


def check_demo():
    emulated = json.loads(subprocess.check_output([binary, "demo", "--format", "json"]))
    assert emulated["version"] == 1 and emulated["scope"] == "demo"
    assert not emulated["partial"] and len(emulated["findings"]) == 1
    finding = emulated["findings"][0]
    assert (finding["rule"], finding["path"], finding["line"]) == (
        "SD.AUTH.002", "gallery/access.json", 3
    )
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "demo.html"
        subprocess.run([binary, "demo", "--report", copy], check=True, stdout=subprocess.DEVNULL)
        assert copy.read_bytes() == demo.read_bytes(), "Rebuild the checked-in prototype with make demo"
    data = re.search(r'<script type="application/json" id="data">([^<]+)</script>', demo.read_text())
    body = json.loads(data[1])
    assert body["version"] == version and body["r"]["scope"] == "demo"
    assert body["r"]["findings"] == emulated["findings"]
    assert not body["r"].get("reportPath") and not body["r"].get("root")
    print("Demo version, synthetic findings and standalone HTML match")


def check_tutorial():
    with tempfile.TemporaryDirectory() as tmp:
        here = Path(tmp).resolve()
        repo = here / "album"
        target = repo / "gallery/access.json"
        target.parent.mkdir(parents=True)
        env = dict(os.environ, HOME=str(here), SECURITY_DIFF_HOME=str(here / "state"),
                   GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)

        def run(*args):
            return subprocess.check_output(args, cwd=repo, env=env, text=True)

        def git(*args):
            run("git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=Fixture",
                "-c", "user.email=fixture@example.invalid", *args)

        git("init", "-q", "--template=")
        target.write_text('{\n  "preview": ["member"],\n  "download": ["member"]\n}\n')
        git("add", "gallery/access.json")
        git("commit", "-qm", "baseline", "--no-gpg-sign")
        sample = '{\n  "preview": ["member", "link"],\n  "download": ["member", "link"]\n}\n'
        target.write_text(sample)
        report = json.loads(run(binary, "scan", "--format", "json", "--report", "auto"))
        assert len(report["findings"]) == 1 and not report["partial"]
        assert report["findings"][0]["line"] == 3
        assert "无法下载原件" in run(binary, "prompt", "--choice", "preview")
        target.write_text(sample.replace('"download": ["member", "link"]', '"download": ["member"]'))
        status = run(binary, "recheck")
        assert "未再命中 1 项" in status and "0 项待确认" in status
        assert json.loads(target.read_text()) == {"preview": ["member", "link"], "download": ["member"]}
    print("Gallery tutorial passed, one finding to zero with preview preserved")


def check_release():
    files = {}
    for line in (dist / "SHA256SUMS").read_text().splitlines():
        expected, name = line.split("  ")
        assert Path(name).name == name and name not in files
        path = dist / name
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected, name
        files[name] = path
    assert assets <= set(files) | {"SHA256SUMS"}, "Broken download links"
    assert files["security-diff.html"].read_bytes() == demo.read_bytes()
    for name, path in files.items():
        if path.suffix not in [".zip", ".vsix"]:
            continue
        with ZipFile(path) as package:
            assert package.testzip() is None
            for entry in package.namelist():
                assert ".." not in Path(entry).parts and not entry.startswith("/")
            if name.endswith("-source.zip") or name == "security-diff-darwin-arm64.zip":
                expected_docs = SOURCE_DOCS if name.endswith("-source.zip") else DESKTOP_DOCS
                actual_docs = {
                    item.removeprefix("security-diff/")
                    for item in package.namelist() if item.lower().endswith(".md")
                }
                assert actual_docs == set(expected_docs), (name, actual_docs ^ set(expected_docs))
            if name.endswith("-source.zip"):
                for item in package.namelist():
                    assert package.read(item) == (root / item.removeprefix("security-diff/")).read_bytes(), item
            elif "-vscode-" in name:
                manifest = json.loads(package.read("extension/package.json"))
                assert manifest["version"] == version and "Tiny432" in manifest["displayName"]
                assert package.read("extension/" + manifest["icon"]).startswith(b"\x89PNG")
            elif "-idea-" in name:
                with ZipFile(io.BytesIO(package.read("security-diff/lib/security-diff.jar"))) as jar:
                    info = ET.fromstring(jar.read("META-INF/plugin.xml"))
                    assert info.findtext("version") == version and "Tiny432" in info.findtext("name")
                    assert jar.read("META-INF/pluginIcon.svg")
            elif "-codex-" in name:
                base = "security-diff/plugins/security-diff/"
                manifest = json.loads(package.read(base + ".codex-plugin/plugin.json"))
                assert manifest["version"] == version
                for key in ("logo", "composerIcon"):
                    assert package.read(base + manifest["interface"][key].removeprefix("./")).startswith(b"\x89PNG")
            elif "-darwin-" in name:
                info = plistlib.loads(package.read("security-diff/dist/Security Diff.app/Contents/Info.plist"))
                assert info["CFBundleShortVersionString"] == version and "Tiny432" in info["CFBundleDisplayName"]
    print(f"v{version}: {len(files)} release assets, checksums, manifests and icons passed")


if __name__ == "__main__":
    import sys

    check_documents()
    check_demo()
    check_tutorial()
    if "--release" in sys.argv:
        check_release()
