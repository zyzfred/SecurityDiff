#!/usr/bin/env python3
"""Verify a user-level installation and reversible host changes in isolated homes."""

from pathlib import Path
import subprocess
import sys
import json
import tempfile
import os

script = Path(__file__).resolve().with_name("install.py")
with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp).resolve()
    home = tmp / "测试 user"
    cfg = home / ".codex"
    cfg.mkdir(parents=True)
    original = {
        "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "other"}]}]},
        "other": 42,
    }
    (cfg / "hooks.json").write_text(json.dumps(original))
    (cfg / "config.toml").write_text("keep-me")
    env = dict(
        os.environ,
        HOME=str(home),
        SECURITY_DIFF_HOME=str(home / ".security-diff"),
        CODEX_HOME=str(cfg),
        CLAUDE_CONFIG_DIR=str(home / ".claude"),
    )

    def install(*args):
        subprocess.run(
            [sys.executable, str(script), "--codex", "--claude", *args],
            env=env,
            check=True,
            capture_output=True,
        )

    app = home / "Applications" / "Security Diff.app"
    install("--no-menu")
    assert not app.exists()
    install()
    install()
    if sys.platform == "darwin" and (script.parents[1] / "dist" / app.name).is_dir():
        subprocess.run(
            ["/usr/bin/codesign", "--verify", "--deep", "--strict", app], check=True
        )
        installed = home / ".security-diff/bin/security-diff"
        bundled = app / "Contents/MacOS/security-diff"
        assert subprocess.check_output([installed, "version"]) == subprocess.check_output(
            [bundled, "version"]
        )
        assert not list(app.parent.glob(".sd-*"))
    setup = json.loads((cfg / "hooks.json").read_text())
    assert len(setup["hooks"]["Stop"]) == 2
    assert setup["hooks"]["Stop"][1]["hooks"][0]["async"] is True
    assert (cfg / "config.toml").read_text() == "keep-me"
    assert (cfg / "skills" / "security-diff" / "SKILL.md").is_file()
    repo = tmp / "gallery"
    repo.mkdir()
    file = repo / "access.json"
    file.write_text('{"preview":["member"],"download":["member"]}')
    for trigger in ("UserPromptSubmit", "Stop"):
        if trigger == "Stop":
            file.write_text(
                '{"preview":["member","link"],"download":["member","link"]}'
            )
        hook = setup["hooks"][trigger][-1]["hooks"][0]["command"]
        data = json.dumps(
            dict(
                hook_event_name=trigger,
                cwd=str(repo),
                session_id="local-test",
                turn_id="1",
                prompt="DO NOT RETAIN",
            )
        )
        res = subprocess.run(
            ["/bin/sh", "-c", hook + " --headless"],
            env=env,
            input=data,
            capture_output=True,
            text=True,
            check=True,
        )
        response = json.loads(res.stdout)
        assert "decision" not in response and "additionalContext" not in res.stdout
    assert "1 项" in response["systemMessage"], response
    reports = list((home / ".security-diff" / "projects").glob("*/latest.json"))
    assert len(reports) == 1
    assert "DO NOT RETAIN" not in reports[0].read_text()
    assert json.loads(reports[0].read_text())["Report"]["findings"][0]["preview"]
    assert "UserPromptSubmit" in (home / ".claude" / "settings.json").read_text()
    install("--detach")
    assert json.loads((cfg / "hooks.json").read_text()) == original
    assert not (cfg / "skills" / "security-diff" / "SKILL.md").exists()
    print(
        "Offline installer, isolated hosts, turn hooks, credential minimization and detach OK"
    )
