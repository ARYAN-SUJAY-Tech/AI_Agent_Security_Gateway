"""Dependency lock review (CI gate, WP6.6).

Fails when:
* a direct dependency in pyproject.toml is not pinned with ``==``;
* a direct dependency is missing from constraints.txt or pinned differently;
* constraints.txt contains an unpinned, URL or editable requirement.

Run from the repository root: ``python scripts/check_dependency_lock.py``.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?==([^\s;]+)$")


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def main() -> int:
    errors: list[str] = []
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    direct = list(project["dependencies"])
    for extra in project.get("optional-dependencies", {}).values():
        direct.extend(extra)

    locked: dict[str, str] = {}
    for number, raw in enumerate(
        (ROOT / "constraints.txt").read_text(encoding="utf-8").splitlines(), 1
    ):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = REQUIREMENT.match(line)
        if match is None:
            errors.append(f"constraints.txt:{number}: not an exact pin: {line!r}")
            continue
        locked[normalize(match.group(1))] = match.group(3)

    for requirement in direct:
        match = REQUIREMENT.match(requirement.replace(" ", ""))
        if match is None:
            errors.append(f"pyproject.toml: direct dependency is not pinned with ==: {requirement}")
            continue
        name, version = normalize(match.group(1)), match.group(3)
        if locked.get(name) != version:
            errors.append(
                f"lock mismatch for {name}: pyproject {version}, constraints {locked.get(name)}"
            )

    for error in errors:
        print(f"ERROR {error}")
    print(f"{len(direct)} direct and {len(locked)} locked dependencies checked")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
