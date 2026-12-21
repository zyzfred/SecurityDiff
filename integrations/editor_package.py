"""Shared, deterministic desktop plugin packaging. No npm or Gradle runtime."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def parser(editor):
    p = argparse.ArgumentParser(description=f"Bundle the Security Diff {editor} plugin")
    p.add_argument("binary", type=Path, nargs="?", default=ROOT / "dist/security-diff",
                   help="path to the compiled Security Diff Go binary")
    p.add_argument("--out", type=Path, default=ROOT / "dist")
    return p


def entry(archive, name, data, executable=False):
    info = zipfile.ZipInfo(name, (2024, 1, 1, 0, 0, 0))
    info.create_system = 3
    info.external_attr = (0o100755 if executable else 0o100644) << 16
    archive.writestr(info, data, zipfile.ZIP_DEFLATED, compresslevel=9)


class Engine:
    def __init__(self, binary):
        self.data = binary.read_bytes()
        # Inspect the Go build metadata without executing the target, even when cross compiling.
        meta = subprocess.check_output(["go", "version", "-m", str(binary.resolve())], text=True)
        if not re.search(r"^\s*path\s+\S+/cmd/security-diff\s*$", meta, re.MULTILINE):
            raise SystemExit("Expected the Go executable built from ./cmd/security-diff")
        settings = dict(re.findall(r"\b(GOOS|GOARCH)=(\w+)", meta))
        system = {"darwin": "darwin", "linux": "linux", "windows": "win32"}.get(settings.get("GOOS"))
        arch = {"arm64": "arm64", "amd64": "x64"}.get(settings.get("GOARCH"))
        if not system or not arch:
            raise SystemExit("Expected a macOS, Windows or Linux amd64/arm64 Go binary")
        self.target = f"{system}-{arch}"
        self.filename = "security-diff.exe" if system == "win32" else "security-diff"
        self.digest = hashlib.sha256(self.data).hexdigest()

    def add(self, archive, prefix):
        entry(archive, f"{prefix}/bin/{self.filename}", self.data, True)
        entry(archive, f"{prefix}/bin/sha256", self.digest + "\n")
        entry(archive, f"{prefix}/LICENSE.txt", (ROOT / "LICENSE").read_bytes())
