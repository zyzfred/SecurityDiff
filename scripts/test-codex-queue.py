#!/usr/bin/env python3
"""Optional offline macOS smoke test. No model turn or real conversation."""

import json
import subprocess
import tempfile
import signal
import sys
from pathlib import Path

binary = Path(__file__).resolve().parents[1] / "dist/security-diff"
codex = Path(
    "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
)
temporary = tempfile.TemporaryDirectory(prefix="sd-queue-")
d = Path(temporary.name).resolve()

repo = d / "project"
repo.mkdir()
home = d / "home"
home.mkdir()
cfg = d / "codex"
cfg.mkdir()
env = {
    "HOME": str(home),
    "CODEX_HOME": str(cfg),
    "SECURITY_DIFF_HOME": str(d / "cache"),
    "PATH": "/usr/bin:/bin",
    "LANG": "en_US.UTF-8",
    "HTTP_PROXY": "http://127.0.0.1:0",
    "HTTPS_PROXY": "http://127.0.0.1:0",
    "GIT_CONFIG_NOSYSTEM": "1",
    "TMPDIR": str(d),
}
cfg.joinpath("config.toml").write_text(
    'cli_auth_credentials_store = "file"\n[analytics]\nenabled = false\n[feedback]\nenabled = false\n'
)


def run(args, data=None):
    r = subprocess.run(
        [str(binary)] + args,
        input=json.dumps(data) if data else "",
        capture_output=True,
        text=True,
        cwd=repo,
        env=env,
        timeout=16,
    )
    if r.returncode:
        print(r.stderr[:180])
        sys.exit(1)
    return json.loads(r.stdout)


class Host:
    def __enter__(self):
        self.p = subprocess.Popen(
            [str(codex), "app-server", "--stdio"],
            cwd=repo,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        self.send(
            "initialize",
            {
                "clientInfo": {"name": "sd_offline_test", "version": "0.2.0"},
                "capabilities": {"experimentalApi": True},
            },
            1,
        )
        self.send("initialized", {}, None)
        return self

    def send(self, method, params, key):
        m = {"jsonrpc": "2.0", "method": method, "params": params}
        if key is not None:
            m["id"] = key
        self.p.stdin.write(json.dumps(m) + "\n")
        self.p.stdin.flush()
        if key is None:
            return
        for line in self.p.stdout:
            r = json.loads(line)
            if r.get("id") == key:
                if "error" in r:
                    raise RuntimeError(method + " " + str(r["error"])[:260])
                return r["result"]
        raise RuntimeError(method)

    def __exit__(self, *args):
        self.p.stdin.close()
        try:
            self.p.wait(timeout=4)
        except subprocess.TimeoutExpired:
            self.p.terminate()
            self.p.wait(timeout=3)


signal.alarm(44)
with Host() as h:
    th = h.send(
        "thread/start",
        {"cwd": str(repo), "sandbox": "read-only", "ephemeral": False},
        2,
    )["thread"]
    thread = th["id"]
    print("Created isolated empty test thread", len(thread), "id characters")
    h.send("thread/name/set", {"threadId": thread, "name": "Offline QA only"}, 3)
    assert not h.send("thread/queue/list", {"threadId": thread}, 4)["data"]
ev = {"cwd": str(repo), "session_id": thread, "turn_id": "isolated-qa"}
f = repo / "access.json"
f.write_text('{"preview":["member"],"download":["member"]}')
for name in ("UserPromptSubmit", "Stop"):
    if name == "Stop":
        f.write_text('{"preview":["member","link"],"download":["member","link"]}')
    res = run(["hook", "--headless", "--host", "codex"], dict(ev, hook_event_name=name))
    assert "decision" not in res
state = next((d / "cache/projects").glob("*/latest.json"))
r = json.loads(state.read_text())["Report"]
args = ["action", "--root", str(repo), "--report", r["reportPath"]]
request = {
    "action": "queue",
    "reportId": r["id"],
    "items": [{"id": r["findings"][0]["id"], "choice": "preview", "tests": True}],
}
out = run(args, request)
print("Queue confirmation", out)
if not out["ok"]:
    print("fixture has session files?", len(list(cfg.rglob("*.jsonl"))))
    sys.exit(2)
assert not run(args, request)["ok"]
with Host() as h:
    result = h.send("thread/queue/list", {"threadId": thread}, 5)
    print("Queued tasks", len(result["data"]))
    assert len(result["data"]) == 1 and "无法下载原件" in json.dumps(
        result, ensure_ascii=False
    )
    print("Host readback, isolation and duplicate protection PASS")
signal.alarm(0)
temporary.cleanup()
