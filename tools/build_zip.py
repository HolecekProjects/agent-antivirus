"""Build dist/agent-antivirus.zip – only the skill folder (SKILL.md, scripts/, references/), no tests.

The archive has a single top-level folder `agent-antivirus/` so it can be uploaded to the Claude apps
(Settings → Capabilities → Skills) or unpacked into ~/.claude/skills/. Timestamps are fixed, so the
same sources always give the same zip.

Usage: python -I tools/build_zip.py [output.zip]
"""
from __future__ import annotations

import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "plugins" / "agent-antivirus" / "skills" / "agent-antivirus"
FIXED_TIME = (2026, 1, 1, 0, 0, 0)
SKIP_DIRS = {"__pycache__", "tests", ".pytest_cache"}
SKIP_SUFFIXES = {".pyc", ".pyo"}


def files():
    for p in sorted(SKILL.rglob("*")):
        rel = p.relative_to(SKILL)
        if p.is_dir() or any(part in SKIP_DIRS for part in rel.parts) or p.suffix in SKIP_SUFFIXES:
            continue
        if p.is_symlink():
            raise SystemExit(f"symlink in skill folder: {rel}")
        yield p, rel


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "dist" / "agent-antivirus.zip"
    out.parent.mkdir(parents=True, exist_ok=True)
    names = []
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for p, rel in files():
            name = "agent-antivirus/" + rel.as_posix()
            info = zipfile.ZipInfo(name, FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, p.read_bytes())
            names.append(name)
    if "agent-antivirus/SKILL.md" not in names:
        raise SystemExit("SKILL.md missing")
    print(f"{out} ({out.stat().st_size} B)")
    for n in names:
        print("  " + n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
