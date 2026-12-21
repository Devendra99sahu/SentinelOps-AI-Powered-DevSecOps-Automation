"""Shared helpers: paths, report I/O, tool detection, severity maths."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
REPORTS = Path(os.environ.get("DEVSECOPS_REPORTS", ROOT / "reports"))
DIST = ROOT / "dist"
DATA = ROOT / "data"
SECURITY = ROOT / "security"

SEVERITY_ORDER = {"unknown": 0, "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def sev_rank(sev: str | None) -> int:
    return SEVERITY_ORDER.get((sev or "unknown").lower(), 0)


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def ensure_dirs() -> None:
    REPORTS.mkdir(parents=True, exist_ok=True)
    DIST.mkdir(parents=True, exist_ok=True)


def write_json(name: str, data: Any) -> Path:
    ensure_dirs()
    path = REPORTS / name
    path.write_text(json.dumps(data, indent=2, sort_keys=False), encoding="utf-8")
    return path


def read_json(name_or_path: str | Path, default: Any = None) -> Any:
    path = Path(name_or_path)
    if not path.is_absolute():
        path = REPORTS / path
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def tool_path(name: str) -> str | None:
    """Find a CLI on PATH or next to the running interpreter (an un-activated venv)."""
    return shutil.which(name) or shutil.which(name, path=os.path.dirname(sys.executable))


def have_tool(name: str) -> bool:
    return tool_path(name) is not None


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def log(stage: str, msg: str) -> None:
    print(f"[{stage:^10}] {msg}", flush=True)


def parse_requirements(path: Path) -> list[tuple[str, str]]:
    """Return [(name, version)] for pinned `name==version` lines."""
    out = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        if "==" in line:
            name, ver = line.split("==", 1)
            out.append((normalize_name(name.split("[")[0]), ver.strip()))
    return out


def normalize_name(name: str) -> str:
    return name.strip().lower().replace("_", "-").replace(".", "-")


def version_tuple(v: str) -> tuple:
    parts = []
    for p in v.split("."):
        num = "".join(ch for ch in p if ch.isdigit())
        parts.append(int(num) if num else 0)
    while len(parts) < 4:
        parts.append(0)
    return tuple(parts)
