#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""scripts/lint_architecture.py.

Enforce package dependency direction, package namespace placement, and local import
validity for goose-edge production sources. See docs/module-map.md.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PACKAGES = (
    "config",
    "router",
    "state",
    "acme_mgr",
    "control",
    "dataplane",
    "gateway",
)

ALLOWED_DEPS = {
    "config": set(),
    "router": {"config"},
    "state": {"config"},
    "acme_mgr": {"config"},
    "control": {"config", "state"},
    "dataplane": {"config", "router", "state", "acme_mgr"},
    "gateway": {"config", "state", "control", "dataplane", "acme_mgr"},
}

NS_RE = re.compile(r"^\s*namespace\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
IMPORT_RE = re.compile(r"^\s*import\s+([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)\s*;")
REL_IMPORT_RE = re.compile(r"^\s*import\s+\.([A-Za-z_][A-Za-z0-9_]*)\s*;")


def package_of(path: Path) -> str:
    return path.relative_to(ROOT).parts[0]


def namespace_of(path: Path) -> str:
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = NS_RE.match(line)
        if m:
            return m.group(1)
    return ""


def local_module_exists(directory: Path, module: str) -> bool:
    if (directory / f"{module}.goose").exists():
        return True
    return (directory / module).is_dir()


def main() -> int:
    violations: list[str] = []
    files: list[Path] = []

    for pkg in PACKAGES:
        pkg_dir = ROOT / pkg
        if pkg_dir.is_dir():
            files.extend(sorted(pkg_dir.rglob("*.goose")))

    for path in files:
        pkg = package_of(path)
        rel = path.relative_to(ROOT).as_posix()
        stem = path.stem
        ns = namespace_of(path)
        if not ns:
            violations.append(f"{rel}: missing namespace declaration")
        elif stem.endswith("_internal"):
            expected = f"{pkg}_internal"
            if ns != expected:
                violations.append(f"{rel}: internal file must use namespace {expected}, got {ns}")
        elif ns != pkg:
            violations.append(f"{rel}: public file must use namespace {pkg}, got {ns}")

        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        for idx, line in enumerate(lines, 1):
            m = IMPORT_RE.match(line)
            if m:
                target_pkg, target_mod = m.group(1), m.group(2)
                if target_pkg not in PACKAGES:
                    continue
                if target_pkg not in ALLOWED_DEPS[pkg]:
                    violations.append(
                        f"{rel}:{idx}: {pkg} must not import package {target_pkg} "
                        f"({target_pkg}.{target_mod})"
                    )
                if target_pkg != pkg and target_mod.endswith("_internal"):
                    violations.append(
                        f"{rel}:{idx}: cross-package import of internal module "
                        f"{target_pkg}.{target_mod}"
                    )
                continue

            m = REL_IMPORT_RE.match(line)
            if m:
                target = m.group(1)
                if not local_module_exists(path.parent, target):
                    violations.append(f"{rel}:{idx}: relative import .{target} has no matching module")

    if violations:
        for v in violations:
            print(f"[ARCH] {v}")
        print(f"[ARCH REJECTED] {len(violations)} architecture violation(s).")
        return 1

    print(f"[ARCH PASSED] {len(files)} production files follow package and namespace rules.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
