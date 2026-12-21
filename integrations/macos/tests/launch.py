"""Exercise LaunchServices with a dedicated test bundle and generated data only."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

root = Path(sys.argv[1]).resolve()
app = root / "Security Diff.app"
# LaunchServices has no implicit access to protected Desktop/Documents
# folders. Create synthetic reports only under the account's temporary area.
temporary = tempfile.TemporaryDirectory(prefix="security-diff-state-")
runtime = Path(temporary.name).resolve()
state = runtime / "state"
receipts = state / "receipt-events"
requests = state / "requests"
requests.mkdir(mode=0o700, parents=True, exist_ok=True)
env = {**os.environ, "SECURITY_DIFF_HOME": str(state)}
project = runtime / "fixture"
project.mkdir()
(project / "access.json").write_text('{"preview":["member","link"],"download":["member","link"]}')
subprocess.run([root / "security-diff", "scan", "--all", "--root", project, "--report", "auto"],
               env=env, check=True, capture_output=True)
entry, = json.loads(subprocess.check_output([root / "security-diff", "inbox", "--format", "json"], env=env))


def issue(**changes):
    name = requests / (secrets.token_hex(16) + ".sdreview")
    name.write_text(json.dumps({**entry, "toast": True, **changes}), encoding="utf-8")
    name.chmod(0o600)
    boot = ["--stderr", runtime / "app-errors", "--env", f"SECURITY_DIFF_TEST_STATE={runtime}"] if not receipts.exists() else []
    subprocess.run(["/usr/bin/open", *boot, "-g", "-a", app, name], check=True, timeout=5)
    return name


def wait_for(event, count):
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        if receipts.is_file():
            events = [line.split() for line in receipts.read_text().splitlines()]
            if len([kind for _, kind, _ in events if kind == event]) >= count:
                assert len({pid for pid, _, _ in events}) == 1, "more than one app instance"
                assert all(state == "background" for _, _, state in events), "app activated"
                return events
        time.sleep(0.05)
    if receipts.exists():
        print(receipts.read_text())
    if (runtime / "app-errors").exists():
        print((runtime / "app-errors").read_text()[-1200:])
    raise RuntimeError("missing LaunchServices receipt for " + event)


start = time.monotonic()
first = issue()
wait_for("notice", 1)
print("cold start elapsed", round(time.monotonic() - start, 3), "s")
assert not first.exists()
start = time.monotonic()
bad = issue(codex=True)
second = issue()
events = wait_for("notice", 2)
print("two additional requests elapsed", round(time.monotonic() - start, 3), "s")
assert not second.exists() and bad.exists()
assert not any(event == "manual" for _, event, _ in events), "passive event opened the viewer"
wait_for("badge-1", 1)
wait_for("impact", 1)
time.sleep(0.45)
assert "manual" not in receipts.read_text(), "passive reopen was not silent"
(project / "access.json").write_text('{"preview":["member","link"],"download":["member"]}')
subprocess.run([root / "security-diff", "scan", "--all", "--root", project, "--report", "auto"],
               env=env, check=True, capture_output=True)
entry, = json.loads(subprocess.check_output([root / "security-diff", "inbox", "--format", "json"], env=env))
assert entry["count"] == 0 and not entry["partial"]
marker = state / "projects" / "test.ref"
marker.with_suffix(".tmp").write_text("test")
marker.with_suffix(".tmp").replace(marker)
wait_for("badge-0", 1)
subprocess.run(["/usr/bin/open", "-g", "-a", app], check=True, timeout=5)
wait_for("manual", 1)
last = issue(toast=False)
events = wait_for("explicit", 1)
assert not last.exists() and bad.exists()
assert sum(event == "ready" for _, event, _ in events) == 1
time.sleep(0.5)
print("PASS · LaunchServices single PID, background ACK, visible menu impact, forged ticket refused, event-driven clean state, direct reopen")
