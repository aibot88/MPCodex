from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable

from .models import SourceScan


IGNORE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".idea",
    ".gradle",
    ".mvn",
    ".venv",
    "node_modules",
    "target",
    "build",
    "dist",
    "out",
    "vendor",
    "__pycache__",
}


TEXT_SUFFIXES = {".java", ".kt", ".xml", ".sql"}


def _should_skip(path: Path) -> bool:
    return any(part in IGNORE_DIRS for part in path.parts)


def scan_codebase(codebase: str) -> SourceScan:
    root = Path(codebase).resolve()
    scan = SourceScan(codebase_path=str(root))
    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        dirnames[:] = [name for name in dirnames if name not in IGNORE_DIRS]
        if _should_skip(current):
            continue
        for name in filenames:
            path = current / name
            suffix = path.suffix.lower()
            if suffix not in TEXT_SUFFIXES:
                continue
            text = _safe_read_text(path)
            scan.file_texts[str(path)] = text
            if suffix == ".java":
                scan.java_files.append(str(path))
            elif suffix == ".kt":
                scan.kotlin_files.append(str(path))
            elif suffix == ".xml":
                scan.xml_files.append(str(path))
            elif suffix == ".sql":
                scan.sql_files.append(str(path))
    scan.java_files.sort()
    scan.kotlin_files.sort()
    scan.xml_files.sort()
    scan.sql_files.sort()
    return scan


def iter_code_files(scan: SourceScan) -> Iterable[str]:
    for path in scan.java_files:
        yield path
    for path in scan.kotlin_files:
        yield path


def _safe_read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""
