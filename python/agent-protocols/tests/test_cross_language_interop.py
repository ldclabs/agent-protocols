from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]


def test_repository_consistency_gate():
    env = dict(os.environ)
    env["PATH"] = "/opt/homebrew/bin:/usr/local/bin:" + env.get("PATH", "")
    res = subprocess.run(
        [sys.executable, str(ROOT / "scripts/check_consistency.py")],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"consistency gate failed:\n{res.stderr}\n{res.stdout}"


def test_python_typescript_live_protocol_and_snapshot_interop():
    env = dict(os.environ)
    env["PATH"] = "/opt/homebrew/bin:/usr/local/bin:" + env.get("PATH", "")
    res = subprocess.run(
        [sys.executable, str(ROOT / "tests/protocol_interop.py"), "--sdks", "Python,TypeScript"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"Python<->TypeScript interop failed:\n{res.stderr}\n{res.stdout}"
    assert "PASS: 4 cross-SDK full-protocol + snapshot verifications" in res.stdout
