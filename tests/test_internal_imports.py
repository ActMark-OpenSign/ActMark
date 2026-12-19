"""Every import of a name from this package resolves, including the lazy ones inside functions.

Lazy imports run only when their function does; a moved or renamed name would otherwise surface in production.
"""
from __future__ import annotations

import ast
import importlib
from pathlib import Path

import actmark

ROOT = Path(actmark.__file__).resolve().parent


def internal_imports():
    for path in sorted(ROOT.rglob("*.py")):
        module = "actmark." + ".".join(path.relative_to(ROOT).with_suffix("").parts)
        module = module.removesuffix(".__init__")
        package = module if path.name == "__init__.py" else module.rpartition(".")[0]
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.ImportFrom):
                continue
            if node.level:
                base = package.split(".")
                base = base[: len(base) - (node.level - 1)] if node.level > 1 else base
                target = ".".join(base + ([node.module] if node.module else []))
            elif node.module and (node.module == "actmark" or node.module.startswith("actmark.")):
                target = node.module
            else:
                continue
            for alias in node.names:
                yield f"{path.relative_to(ROOT)}:{node.lineno}", target, alias.name


def test_every_internal_import_resolves():
    broken = []
    for where, target, name in internal_imports():
        try:
            mod = importlib.import_module(target)
        except ImportError as exc:   # an optional third-party dependency of that module is missing: not our concern
            if "actmark" in str(exc):
                broken.append(f"{where}: {target} ({exc})")
            continue
        if name != "*" and not hasattr(mod, name):
            try:
                importlib.import_module(f"{target}.{name}")
            except ImportError:
                broken.append(f"{where}: {target} has no {name}")
    assert not broken, "\n".join(broken)
