#!/usr/bin/env python3
"""Read-only Codex host discovery. No chat, model run, or changes to trust."""

import argparse
import json
from pathlib import Path
import signal
import subprocess
import sys

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("--codex", default="codex")
args = ap.parse_args()
host = subprocess.Popen(
    [args.codex, "app-server", "--stdio"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.DEVNULL,
    text=True,
)


def send(op, data, i=None):
    msg = dict(jsonrpc="2.0", method=op, params=data)
    if i is not None:
        msg["id"] = i
    host.stdin.write(json.dumps(msg) + "\n")
    host.stdin.flush()
    if i is not None:
        for row in host.stdout:
            r = json.loads(row)
            if r.get("id") == i:
                if "error" in r:
                    raise RuntimeError("Unsupported or failed command " + op)
                return r["result"]
        raise RuntimeError("Host stopped unexpectedly")


def timeout(*_):
    raise TimeoutError("No response from local host")


if hasattr(signal, "SIGALRM"):
    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(25)
try:
    send(
        "initialize",
        {
            "clientInfo": {"name": "security_diff_status", "version": "0.2.0"},
            "capabilities": {"experimentalApi": True},
        },
        1,
    )
    send("initialized", {})
    params = {"cwds": [str(Path.cwd())]}
    rows = send("hooks/list", params, 2)["data"]
    visible = []
    for row in rows:
        if row.get("errors"):
            print("Host hook errors", len(row["errors"]))
        for h in row.get("hooks", []):
            if "security-diff" in json.dumps(h):
                visible.append((h["eventName"], h["enabled"], h["trustStatus"]))
    skills = send("skills/list", {**params, "forceReload": True}, 3)["data"]
    skill = any(
        s["name"] in ("security-diff", "security-diff:security-diff")
        for row in skills
        for s in row.get("skills", [])
    )
    print("Skill discovered:", skill)
    for name, enabled, trust in visible:
        print(name, "enabled=" + str(enabled), "trust=" + trust)
    names = {ev.lower() for ev, _, _ in visible}
    if not {"userpromptsubmit", "stop", "interrupt"}.issubset(names) or not skill:
        sys.exit(2)
    if any(not on or trust not in ("trusted", "managed") for _, on, trust in visible):
        print("Manual review required. Open /hooks to review Security Diff.")
        sys.exit(3)
finally:
    if hasattr(signal, "SIGALRM"):
        signal.alarm(0)
    host.stdin.close()
    try:
        host.wait(timeout=3)
    except subprocess.TimeoutExpired:
        host.terminate()
        host.wait(timeout=3)
