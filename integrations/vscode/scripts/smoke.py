"""Install a VSIX into an isolated, disposable VS Code and exercise native diagnostics."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

p = argparse.ArgumentParser()
p.add_argument("vsix", type=Path)
p.add_argument("--code", default="code", help="VS Code CLI path")
args = p.parse_args()
code = shutil.which(args.code)
if not code:
    raise SystemExit("Pass the desktop VS Code bin/code launcher using --code")
code = str(Path(code).resolve())

short = "/private/tmp" if sys.platform == "darwin" else None  # Unix IPC socket path limit
with tempfile.TemporaryDirectory(prefix="sd-host-", dir=short) as scratch:
    tmp = Path(scratch).resolve()
    profile = tmp / "profile"
    extensions = tmp / "extensions"
    project = tmp / "离线 project"
    (profile / "User").mkdir(parents=True)
    (profile / "User/settings.json").write_text(json.dumps({
        "telemetry.telemetryLevel": "off",
        "extensions.autoCheckUpdates": False, "extensions.autoUpdate": False,
        "update.mode": "none", "workbench.startupEditor": "none", "git.autofetch": False,
        "git.enabled": True, "git.path": shutil.which("git"),
        "editor.inlayHints.enabled": "on", "editor.codeLens": True, "diffEditor.codeLens": False,
        "chat.disableAIFeatures": True, "security.workspace.trust.startupPrompt": "never"
    }), encoding="utf8")
    project.mkdir()
    allowed = ("HOME", "USER", "USERPROFILE", "TMPDIR", "TMP", "TEMP", "LANG", "PATH", "SystemRoot",
               "WINDIR", "APPDATA", "LOCALAPPDATA", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "SHELL")
    env = {k: os.environ[k] for k in allowed if k in os.environ}
    env.update(SECURITY_DIFF_HOME=str(tmp / "private"), SD_EDITOR_FIXTURE=str(project),
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    # Commit only synthetic baseline files under a fresh repository, with hooks disabled.
    def git(*params):
        subprocess.run(["git", "-c", "core.hooksPath=" + os.devnull, "-c", "user.name=Fixture",
                        "-c", "user.email=fixture@example.invalid", *params],
                       cwd=project, check=True, env=env)

    git("init", "--quiet")
    src = project / "settings.ts"
    rights = project / "access.json"
    safe = 'export const field = process.env.PUBLIC_TITLE;\n'
    src.write_text(safe, encoding="utf8")
    rights.write_text('{\n  "preview":["member"],\n  "download":["member"]\n}\n', encoding="utf8")
    git("add", "settings.ts", "access.json")
    git("commit", "--quiet", "--no-gpg-sign", "-m", "Synthetic baseline")
    src.write_text('export const field = process.env.NEXT_PUBLIC_ADMIN_TOKEN; // ' + 'width ' * 18 + '\n',
                   encoding="utf8")
    rights.write_text('{\n  "preview":["member","link"],\n  "download":["member","link"]\n}\n', encoding="utf8")
    base = [code, "--user-data-dir", str(profile), "--extensions-dir", str(extensions),
            "--disable-telemetry", "--disable-updates"]
    subprocess.run([*base, "--install-extension", str(args.vsix.resolve())],
                   check=True, cwd=tmp, timeout=90, env=env)
    installed = next(extensions.glob("security-diff.security-diff-*"), None)
    if not installed:
        raise SystemExit("Installed Security Diff extension not found")
    tests = installed / "host.cjs"
    shutil.copyfile(Path(__file__).resolve().parents[1] / "test/host.cjs", tests)
    # The macOS bin/code shim detaches before test completion. Use the corresponding
    # signed app executable so its test runner's exit code reaches this process.
    app = Path(code).parents[3] / "MacOS/Code" if len(Path(code).parents) >= 4 else None
    if app and app.is_file() and Path(code).parents[3].name == "Contents":
        base[0] = str(app)
    else:
        base.append("--wait")
    # Both launches are restricted to this newly-created synthetic project and temporary
    # user profile. The user's workspace trust settings are never read or modified.
    for mode in ("restricted", "trusted"):
        flags = ["--disable-workspace-trust"] if mode == "trusted" else []
        run = subprocess.run([*base, "--extensionDevelopmentPath=" + str(installed), "--extensionTestsPath=" + str(tests),
                              "--skip-welcome", "--skip-release-notes", "--new-window", *flags, str(project)],
                             cwd=tmp, env=dict(env, SD_TEST_MODE=mode), timeout=120, capture_output=True)
        if run.returncode:
            print(run.stdout.decode("utf8", "replace")[-1300:])
            print(run.stderr.decode("utf8", "replace")[:4000])
            raise SystemExit(f"Editor tests failed in {mode} mode")
        if not (tmp / mode).exists():
            raise SystemExit(f"Host exited without exercising {mode} workspace")
    print("VS Code package, trust, clickable impact, chooser, Git diff, CodeLens, re-scan and panel handshake passed")
