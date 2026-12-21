#!/usr/bin/env python3
"""Offline install. Never touches config.toml, notify, auth, or hook trust."""

import argparse
import hashlib
import json
import plistlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
NAME = "security-diff"


def checked(path):
    if path.is_symlink():
        raise ValueError(f"Refusing a symlink at {path}")
    return path


def private(path):
    checked(path).mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.stat().st_mode & 0o022 or path.stat().st_uid != os.getuid():
        raise ValueError(
            f"Directory is writable by others or has the wrong owner: {path}"
        )


def write(target, data=None, source=None, mode=0o600):
    checked(target)
    private(target.parent)
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".sd-install-")
    os.close(fd)
    try:
        if source:
            checked(source)
            if not source.is_file():
                raise ValueError(f"Missing regular file: {source}")
            if sys.platform == "darwin":
                # Request a local clone where supported. cp falls back to a copy.
                subprocess.run(["/bin/cp", "-c", str(source), tmp], check=True)
            else:
                shutil.copyfile(source, tmp)
        else:
            Path(tmp).write_bytes(data)
        os.chmod(tmp, mode)
        os.replace(tmp, target)
    finally:
        Path(tmp).unlink(missing_ok=True)


def command(binary, host):
    if any(c in str(binary) for c in "'\r\n"):
        raise ValueError("Choose an installation directory without quotes or newlines")
    return f"'{binary}' hook --host {host}"


def merged(doc, cmd, remove, host):
    if not isinstance(doc, dict) or not isinstance(doc.setdefault("hooks", {}), dict):
        raise ValueError("Expected an object with a hooks object")
    hooks = doc["hooks"]
    events = ["UserPromptSubmit", "Stop"]
    if host == "codex":
        events.append("Interrupt")
    for event in events:
        groups = hooks.get(event, [])
        if not isinstance(groups, list):
            raise ValueError(f"Unrecognized {event} hooks")
        kept = []
        for group in groups:
            if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
                raise ValueError("Unrecognized hook group")
            original = group["hooks"]
            new = [
                h
                for h in original
                if not (
                    isinstance(h, dict)
                    and h.get("type") == "command"
                    and h.get("command") == cmd
                )
            ]
            if new or not original:
                kept.append(dict(group, hooks=new))
        if not remove:
            entry = {
                "type": "command",
                "command": cmd,
                "async": True,
                "timeout": 3 if event == "Interrupt" else 25,
            }
            kept.append({"hooks": [entry]})
        if kept:
            hooks[event] = kept
        else:
            hooks.pop(event, None)
    return doc


def configure(host, base, home, remove):
    target = checked(base / ("hooks.json" if host == "codex" else "settings.json"))
    cmd = command(home / "bin" / NAME, host)
    skill = base / "skills" / NAME / "SKILL.md"
    if remove and not target.exists() and not skill.exists():
        return
    raw = target.read_bytes() if target.exists() else None
    doc = merged(json.loads(raw) if raw is not None else {}, cmd, remove, host)
    if not doc.get("hooks") and remove:
        doc.pop("hooks", None)
    content = (json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode()
    if not remove:
        template = (ROOT / "integrations" / "skills" / NAME / "SKILL.md").read_text()
        if skill.exists() and "<!-- security-diff-managed -->" not in skill.read_text():
            raise ValueError(f"Existing skill is not managed: {skill}")
        write(skill, template.replace("@BINARY@", str(home / "bin" / NAME)).encode())
    if raw != content:
        if raw is not None:
            backup = home / "backups" / f"{host}-{time.time_ns()}.json"
            write(backup, raw)
            print("Backup", backup)
        if (target.read_bytes() if target.exists() else None) != raw:
            raise RuntimeError("Hook config changed during installation")
        write(target, content)
    if (
        remove
        and skill.is_file()
        and "<!-- security-diff-managed -->" in skill.read_text()
    ):
        checked(skill).unlink()
    print("Removed" if remove else "Configured", target)


def install_tools(home, src, trivy):
    if src:
        for name in ("osemgrep", "trivy", "opensca-cli"):
            write(home / "tools" / name, source=src / name, mode=0o700)
        for p in sorted((src / "libs").glob("*.dylib")):
            write(home / "tools" / "libs" / p.name, source=p)
    if trivy:
        for n in ("trivy.db", "metadata.json"):
            write(home / "cache" / "trivy" / "db" / n, source=trivy / "db" / n)


def install_catalog(home, db):
    meta = checked(db.with_suffix(".meta.json"))
    info = json.loads(meta.read_bytes())
    if (
        info.get("format") != "security-diff/opensca-ghsa-exact-v1"
        or info.get("license") != "CC-BY-4.0"
    ):
        raise ValueError("Expected an attributed OSV catalog for Tiny432")
    data = checked(db).read_bytes()
    if info.get("sha256") != hashlib.sha256(data).hexdigest():
        raise ValueError("OpenSCA catalog metadata mismatch")
    write(home / "db" / "opensca.json", data)
    write(home / "db" / "opensca.meta.json", meta.read_bytes())


def install_app(source, parent):
    """Copy only the self-contained desktop bundle; never launch or change trust."""
    if source.is_symlink() or not source.is_dir():
        raise ValueError("Missing macOS application")
    checked(parent)
    private(parent)
    target = checked(parent / "Security Diff.app")

    def validate(path):
        if any(p.is_symlink() for p in path.rglob("*")):
            raise ValueError("Refusing application links")
        manifest = plistlib.loads((path / "Contents/Info.plist").read_bytes())
        if manifest.get("CFBundleIdentifier") != "org.securitydiff.desktop":
            raise ValueError("Unrelated application at " + str(path))
        subprocess.run(
            ["/usr/bin/codesign", "--verify", "--deep", "--strict", path], check=True
        )

    if target.exists():
        validate(target)
    with tempfile.TemporaryDirectory(dir=parent, prefix=".sd-upgrade-") as tmp:
        stage = Path(tmp) / target.name
        validate(source)
        shutil.copytree(source, stage)
        validate(stage)
        # Keep the previous generation until the new bundle is in place.
        old = parent / f".sd-before-{time.time_ns()}.app"
        if target.exists():
            target.rename(old)
        try:
            stage.rename(target)
        except BaseException:
            if old.exists():
                old.rename(target)
            raise
        if old.exists():
            shutil.rmtree(old)
    print("Installed desktop entry", target)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--codex", action="store_true", help="Install user hooks and skill for Codex"
    )
    ap.add_argument(
        "--claude",
        action="store_true",
        help="Install user hooks and skill for Claude Code",
    )
    ap.add_argument(
        "--detach",
        action="store_true",
        help="Remove only our selected hooks and managed skill, keeping data",
    )
    ap.add_argument("--dist", type=Path, default=ROOT / "dist")
    ap.add_argument(
        "--tools-from", type=Path, help="Trusted unpacked CLI directory (optional)"
    )
    ap.add_argument(
        "--trivy-cache-from",
        type=Path,
        help="Trusted offline Trivy cache root (optional)",
    )
    ap.add_argument(
        "--opensca-catalog",
        type=Path,
        help="Local converted GHSA subset, with neighboring .meta.json",
    )
    ap.add_argument(
        "--no-menu", action="store_true", help="Skip installing the macOS menu application"
    )
    a = ap.parse_args()
    home = Path(os.environ.get("SECURITY_DIFF_HOME", Path.home() / ".security-diff"))
    if not home.is_absolute() or home == Path("/") or home == Path.home():
        raise ValueError("Use a dedicated absolute SECURITY_DIFF_HOME")
    if a.detach and not (a.codex or a.claude):
        ap.error("--detach requires --codex and/or --claude")
    private(home)
    if not a.detach:
        private(home / "bin")
        write(home / "bin" / NAME, source=a.dist / NAME, mode=0o700)
        if sys.platform == "darwin" and (a.dist / "security-diff-mac").is_file():
            write(
                home / "bin" / "security-diff-mac",
                source=a.dist / "security-diff-mac",
                mode=0o700,
            )
        bundle = a.dist / "Security Diff.app"
        if (
            sys.platform == "darwin"
            and not a.no_menu
            and bundle.is_dir()
            and home == Path.home() / ".security-diff"
        ):
            install_app(bundle, Path.home() / "Applications")
        install_tools(home, a.tools_from, a.trivy_cache_from)
        if a.opensca_catalog:
            install_catalog(home, a.opensca_catalog)
        print("Installed", home / "bin" / NAME)
    if a.codex:
        configure(
            "codex",
            Path(os.environ.get("CODEX_HOME", Path.home() / ".codex")),
            home,
            a.detach,
        )
        if not a.detach:
            print(
                "Review your hooks in Codex /hooks. Trust settings were not modified."
            )
    if a.claude:
        configure(
            "claude",
            Path(os.environ.get("CLAUDE_CONFIG_DIR", Path.home() / ".claude")),
            home,
            a.detach,
        )


if __name__ == "__main__":
    main()
