#!/usr/bin/env python3
"""Enforce pinned container base image tags (no :latest, no untagged images)."""

from __future__ import annotations

import re
import sys
from pathlib import Path

FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", re.IGNORECASE)


def check_dockerfile(path: Path) -> list[str]:
    errors: list[str] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        match = FROM_RE.match(line)
        if not match:
            continue
        image = match.group(1)
        if image.lower() == "scratch":
            continue
        if ":latest" in image.lower():
            errors.append(f"{path}:{lineno} -> Forbidden ':latest' base image: {image}")
        elif ":" not in image and "@sha256:" not in image:
            errors.append(f"{path}:{lineno} -> Unpinned base image without tag/digest: {image}")
    return errors


def main() -> int:
    paths = [Path(p) for p in sys.argv[1:]] or list(Path(".").rglob("Dockerfile*"))
    all_errors: list[str] = []
    for p in paths:
        if p.is_file():
            all_errors.extend(check_dockerfile(p))

    if all_errors:
        for err in all_errors:
            print(f"[BLOCK] {err}")
        return 1

    print(f"Pinned base image check PASSED across {len(paths)} Dockerfile(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
