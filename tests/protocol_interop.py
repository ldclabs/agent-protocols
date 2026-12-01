#!/usr/bin/env python3
"""Cross-SDK live protocol & persisted-snapshot interop harness."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SLOTS = {"Rust": 1, "Python": 2, "TypeScript": 3}


def adapter_command(language: str) -> list[str]:
    if language == "Rust":
        return [
            "cargo",
            "run",
            "--quiet",
            "-p",
            "agent-protocols",
            "--features",
            "local-connector",
            "--example",
            "protocol_interop",
        ]
    if language == "Python":
        return [sys.executable, "python/agent-protocols/tests/protocol_interop.py"]
    if language == "TypeScript":
        node_bin = shutil.which("node") or "/opt/homebrew/bin/node"
        return [node_bin, "--import", "tsx", "tests/protocol_interop.ts"]
    raise ValueError(f"unsupported SDK language: {language}")


def adapter_cwd(language: str) -> Path:
    return ROOT / "packages/agent-protocols" if language == "TypeScript" else ROOT


def invoke(language: str, request: dict) -> dict:
    env = dict(os.environ)
    env["PATH"] = "/opt/homebrew/bin:/usr/local/bin:" + env.get("PATH", "")
    result = subprocess.run(
        adapter_command(language),
        cwd=adapter_cwd(language),
        env=env,
        input=json.dumps(request),
        text=True,
        capture_output=True,
        timeout=240,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"{language} protocol_interop failed:\n{result.stderr}\n{result.stdout}")
    return json.loads(result.stdout)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdks", default="Rust,Python,TypeScript")
    args = parser.parse_args()
    sdks = [item.strip() for item in args.sdks.split(",") if item.strip()]
    if len(sdks) < 2:
        raise SystemExit("--sdks requires at least two SDK names")

    bundles = {}
    for sdk in sdks:
        bundles[sdk] = invoke(sdk, {"op": "produce", "slot": SLOTS[sdk]})
        print(f"{sdk}: produced signed protocol artifacts and state snapshots", flush=True)

    pairs = 0
    connector_pairs = 0
    for producer in sdks:
        for verifier in sdks:
            outcome = invoke(verifier, {"op": "verify", "bundle": bundles[producer]})
            if not outcome.get("ok"):
                raise AssertionError(f"{producer} -> {verifier} interop failed: {outcome}")
            pairs += 1
            if outcome.get("connector_checked"):
                connector_pairs += 1
            print(f"  verified {producer} -> {verifier}", flush=True)

    print(
        f"PASS: {pairs} cross-SDK full-protocol + snapshot verifications "
        f"({connector_pairs} LocalConnector snapshot verifications) across {', '.join(sdks)}."
    )


if __name__ == "__main__":
    main()
