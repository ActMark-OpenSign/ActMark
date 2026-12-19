"""ActMark - Self-Proving Agreements and Claims. Independently verifiable by anyone, anywhere."""

__version__ = "0.1.0"
PROTOCOL = "actmark"
PROTOCOL_VERSION = "1.0"


def source_digest(package: str = "actmark") -> str:
    """A fingerprint of an installed package's source: SHA-256 over its .py and .json files, by relative path and
    content, in path order (first 16 hex digits). The same code gives the same value wherever it runs, so a running
    service can say exactly which code it runs and anyone can compute it from a release."""
    import hashlib
    import importlib
    from pathlib import Path

    root = Path(importlib.import_module(package).__file__).parent
    h = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.suffix in (".py", ".json") and "__pycache__" not in p.parts):
        h.update(path.relative_to(root).as_posix().encode() + b"\0" + path.read_bytes() + b"\0")
    return h.hexdigest()[:16]
