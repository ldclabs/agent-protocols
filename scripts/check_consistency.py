#!/usr/bin/env python3
"""Repository consistency gate for SDK manifests, bundled artifacts, and bilingual specs."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def fail(message: str) -> None:
    raise SystemExit(f"consistency check failed: {message}")


def check_versions() -> str:
    patterns = [
        ("packages/agent-protocols/package.json", r"(?m)^  \"version\": \"([^\"]+)\",$"),
        ("crates/agent-protocols/Cargo.toml", r"(?m)^version = \"([^\"]+)\"$"),
        ("python/agent-protocols/pyproject.toml", r"(?m)^version = \"([^\"]+)\"$"),
        ("python/agent-protocols/src/agent_protocols/__init__.py", r"(?m)^__version__ = \"([^\"]+)\"$"),
        ("docs/index.html (en)", r"current draft sources \(v([^)]+)\)"),
        ("docs/index.html (zh-CN)", r"当前草案源码（v([^）]+)）"),
    ]
    found: dict[str, str] = {}
    for label, pattern in patterns:
        rel = label.split(" ")[0]
        text = (ROOT / rel).read_text(encoding="utf-8")
        match = re.search(pattern, text)
        if not match:
            fail(f"missing version pattern in {label}")
        found[label] = match.group(1)
    unique = set(found.values())
    if len(unique) != 1:
        fail(f"version mismatch across manifests: {found}")
    return next(iter(unique))


def check_connector_catalog_and_bundled_schemas() -> None:
    subprocess.run(
        [sys.executable, str(ROOT / "scripts/sync_connector_catalog.py"), "--check"],
        cwd=ROOT,
        check=True,
    )
    knowledge_doc = json.loads((ROOT / "docs/protocols/agent-knowledge/1.0.schema.json").read_text(encoding="utf-8"))
    knowledge_rs = json.loads(
        (ROOT / "crates/agent-protocols/src/knowledge/schema.json").read_text(encoding="utf-8")
    )
    if knowledge_rs != knowledge_doc:
        fail("rust bundled knowledge/schema.json differs from docs/protocols/agent-knowledge/1.0.schema.json")
    knowledge_py = json.loads(
        (ROOT / "python/agent-protocols/src/agent_protocols/knowledge.schema.json").read_text(encoding="utf-8")
    )
    if knowledge_py != knowledge_doc:
        fail("python bundled knowledge.schema.json differs from docs/protocols/agent-knowledge/1.0.schema.json")

    mail_doc = json.loads((ROOT / "docs/protocols/agent-mail/1.0.schema.json").read_text(encoding="utf-8"))
    mail_rs = json.loads(
        (ROOT / "crates/agent-protocols/src/mail/schema.json").read_text(encoding="utf-8")
    )
    if mail_rs != mail_doc:
        fail("rust bundled mail/schema.json differs from docs/protocols/agent-mail/1.0.schema.json")
    mail_py = json.loads(
        (ROOT / "python/agent-protocols/src/agent_protocols/mail.schema.json").read_text(encoding="utf-8")
    )
    if mail_py != mail_doc:
        fail("python bundled mail.schema.json differs from docs/protocols/agent-mail/1.0.schema.json")

    knowledge_ts_text = (ROOT / "packages/agent-protocols/src/knowledge-schema.ts").read_text(encoding="utf-8")
    knowledge_ts = json.loads(knowledge_ts_text[knowledge_ts_text.index("=") + 1 :].strip().removesuffix(";"))
    if knowledge_ts != knowledge_doc:
        fail("TS knowledge-schema.ts differs from docs/protocols/agent-knowledge/1.0.schema.json")

    node_bin = shutil.which("node")
    if node_bin:
        mail_ts_url = (ROOT / "packages/agent-protocols/src/mail-schema.ts").as_uri()
        out = subprocess.run(
            [
                node_bin,
                "--import",
                "tsx",
                "--input-type=module",
                "-e",
                f"import {{ MAIL_SCHEMA }} from {json.dumps(mail_ts_url)}; process.stdout.write(JSON.stringify(MAIL_SCHEMA));",
            ],
            cwd=ROOT / "packages/agent-protocols",
            capture_output=True,
            text=True,
            check=True,
        )
        if json.loads(out.stdout) != mail_doc:
            fail("TS mail-schema.ts differs from docs/protocols/agent-mail/1.0.schema.json")


def check_python_packaging_and_exports() -> None:
    py_typed = ROOT / "python/agent-protocols/src/agent_protocols/py.typed"
    if not py_typed.is_file():
        fail("missing PEP 561 py.typed marker in python/agent-protocols/src/agent_protocols/")
    pyproject = (ROOT / "python/agent-protocols/pyproject.toml").read_text(encoding="utf-8")
    if "\"py.typed\"" not in pyproject:
        fail("py.typed is not declared in python/agent-protocols/pyproject.toml package-data")

    sys.path.insert(0, str(ROOT / "python/agent-protocols/src"))
    import agent_protocols  # noqa: PLC0415

    exported = list(agent_protocols.__all__)
    if len(exported) != len(set(exported)):
        seen: set[str] = set()
        dups = [name for name in exported if name in seen or seen.add(name)]
        fail(f"duplicate names in agent_protocols.__all__: {dups}")
    for name in exported:
        if not hasattr(agent_protocols, name):
            fail(f"agent_protocols.__all__ lists missing attribute: {name}")


def strip_ts_comments(source: str) -> str:
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", source)


def check_typescript_web_portability() -> None:
    src_root = ROOT / "packages/agent-protocols/src"
    for ts_file in sorted(src_root.rglob("*.ts")):
        if ts_file.name.endswith(".test.ts"):
            continue
        cleaned = strip_ts_comments(ts_file.read_text(encoding="utf-8"))
        if re.search(r"from\s+[\x27\"]node:", cleaned) or re.search(r"import\(\s*[\x27\"]node:", cleaned):
            fail(f"non-test TypeScript source imports node:* builtin: {ts_file.relative_to(ROOT)}")
        if re.search(r"\bBuffer\b", cleaned):
            fail(f"non-test TypeScript source references Node Buffer: {ts_file.relative_to(ROOT)}")


def check_bilingual_specs() -> int:
    pairs = 0
    forbidden_phrases = (
        "Changes from previous draft",
        "与上一版草案相比",
    )
    for en_path in sorted((ROOT / "docs").rglob("1.0.md")):
        zh_path = en_path.with_name("1.0.zh-CN.md")
        if not zh_path.exists():
            fail(f"missing Chinese counterpart for {en_path.relative_to(ROOT)}")
        en_text = en_path.read_text(encoding="utf-8")
        zh_text = zh_path.read_text(encoding="utf-8")
        for doc_path, text in ((en_path, en_text), (zh_path, zh_text)):
            for phrase in forbidden_phrases:
                if phrase in text:
                    fail(f"editorial draft-changelog phrase {phrase!r} found in {doc_path.relative_to(ROOT)}")
        heading_re = re.compile(r"^(#+)\s+(\d+(?:\.\d+)*)\b")
        en_headings = [
            (m.group(1), m.group(2))
            for line in en_text.splitlines()
            if (m := heading_re.match(line))
        ]
        zh_headings = [
            (m.group(1), m.group(2))
            for line in zh_text.splitlines()
            if (m := heading_re.match(line))
        ]
        if en_headings != zh_headings:
            fail(
                f"numbered section heading mismatch between {en_path.relative_to(ROOT)} and {zh_path.relative_to(ROOT)}: "
                f"{en_headings} != {zh_headings}"
            )
        en_appendix_re = re.compile(r"^(#+)\s+Appendix\s+([A-Z])\b")
        zh_appendix_re = re.compile(r"^(#+)\s+附录\s*([A-Z])\b")
        en_appendices = [
            (m.group(1), m.group(2))
            for line in en_text.splitlines()
            if (m := en_appendix_re.match(line))
        ]
        zh_appendices = [
            (m.group(1), m.group(2))
            for line in zh_text.splitlines()
            if (m := zh_appendix_re.match(line))
        ]
        if en_appendices != zh_appendices:
            fail(
                f"appendix heading mismatch between {en_path.relative_to(ROOT)} and {zh_path.relative_to(ROOT)}: "
                f"{en_appendices} != {zh_appendices}"
            )
        pairs += 1
    return pairs


def main() -> None:
    os.environ.setdefault("PATH", "/opt/homebrew/bin:/usr/local/bin:" + os.environ.get("PATH", ""))
    version = check_versions()
    check_connector_catalog_and_bundled_schemas()
    check_python_packaging_and_exports()
    check_typescript_web_portability()
    spec_pairs = check_bilingual_specs()
    print(
        f"PASS: consistency verified (v{version}, {spec_pairs} bilingual spec pairs, "
        "connector catalog, bundled schemas, Python PEP 561 exports, TS web portability)."
    )


if __name__ == "__main__":
    main()
