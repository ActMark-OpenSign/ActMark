"""Assemble the verification page: Pyodide, the packages the verifier needs, and a wheel of this repository.

    python verifier-web/build.py [--out DIR]      # default: verifier-web/dist

The output is a static folder: serve it from any web server (or open it from a local one). At run time the page
loads only files from that folder; nothing the user selects leaves the browser.

Supply chain: the Pyodide core archive is checked against a pinned SHA-256; every package against the hash in
Pyodide's own lock file; the wheel is built from this checkout, and its SHA-256 is written to ``manifest.json``.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
VERSION = "0.27.7"
CORE_URL = f"https://github.com/pyodide/pyodide/releases/download/{VERSION}/pyodide-core-{VERSION}.tar.bz2"
CORE_SHA256 = "9bc8f127db6c590b191b9aee754022cb41b1a36c7bac233776c11c5ecb541be8"
PACKAGES_URL = f"https://cdn.jsdelivr.net/pyodide/v{VERSION}/full/"
# Pyodide packages, and what they depend on per its lock file. pycryptodome stands in for the pycryptodomex that
# opentimestamps imports (same API under another name; the page aliases it).
NEEDED = ["cryptography", "jsonschema", "pycryptodome"]
# Pure-Python wheels from PyPI, pinned by SHA-256: checking RFC 3161 time stamps (asn1crypto) and Bitcoin anchors
# (opentimestamps, python-bitcoinlib) in the browser too.
PYPI = "https://files.pythonhosted.org/packages/"
EXTRA_WHEELS = [
    ("asn1crypto-1.5.1-py2.py3-none-any.whl",
     PYPI + "c9/7f/09065fd9e27da0eda08b4d6897f1c13535066174cc023af248fc2a8d5e5a/asn1crypto-1.5.1-py2.py3-none-any.whl",
     "db4e40728b728508912cbb3d44f19ce188f218e9eba635821bb4b68564f8fd67"),
    ("opentimestamps-0.4.5-py3-none-any.whl",
     PYPI + "58/ff/59b7c642695afabf3ce92e311bff7a3bdcf8b9e420d0749f756763988db0/opentimestamps-0.4.5-py3-none-any.whl",
     "a4912b3bd1b612a3ef5fac925b9137889e6c5cb91cc9e76c8202a2bf8abe26b5"),
    ("python_bitcoinlib-0.12.2-py3-none-any.whl",
     PYPI + "75/46/b388d0885cf799f5bc66ca9995c83e5b7e17cb737f812a7c2591aa789ea6/python_bitcoinlib-0.12.2-py3-none-any.whl",
     "2f29a9f475f21c12169b3a6cc8820f34f11362d7ff1200a5703dce3e4e903a44"),
]
CORE_FILES = ["pyodide.js", "pyodide.asm.js", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json"]
PAGE_FILES = ["index.html", "verify.js", "favicon.ico", "favicon.svg", "apple-touch-icon.png"]


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as resp:
        return resp.read()


def build(out: Path) -> dict:
    engine = out / "engine"
    engine.mkdir(parents=True, exist_ok=True)
    core = fetch(CORE_URL)
    if hashlib.sha256(core).hexdigest() != CORE_SHA256:
        raise SystemExit(f"Pyodide core does not match the pinned hash: {CORE_URL}")
    with tarfile.open(fileobj=io.BytesIO(core), mode="r:bz2") as tar:
        for name in CORE_FILES:
            (engine / name).write_bytes(tar.extractfile(f"pyodide/{name}").read())  # type: ignore[union-attr]
    lock = json.loads((engine / "pyodide-lock.json").read_text())["packages"]
    wanted: set[str] = set()

    def add(name: str) -> None:
        name = name if name in lock else name.replace("_", "-")     # the lock spells some dependencies both ways
        if name not in wanted:
            wanted.add(name)
            for dep in lock[name]["depends"]:
                add(dep)

    for name in NEEDED:
        add(name)
    for name in sorted(wanted):
        info = lock[name]
        data = fetch(PACKAGES_URL + info["file_name"])
        if hashlib.sha256(data).hexdigest() != info["sha256"]:
            raise SystemExit(f"{info['file_name']} does not match Pyodide's lock file")
        (engine / info["file_name"]).write_bytes(data)
    for name, url, sha256 in EXTRA_WHEELS:
        data = fetch(url)
        if hashlib.sha256(data).hexdigest() != sha256:
            raise SystemExit(f"{name} does not match its pinned hash")
        (engine / name).write_bytes(data)
    with tempfile.TemporaryDirectory() as tmp:
        # build from a copy, so that the checkout gets no build/ or egg-info leftovers
        src = Path(tmp) / "src"
        shutil.copytree(REPO, src, ignore=shutil.ignore_patterns(".git", "build", "dist", "node_modules", "__pycache__",
                                                                  "*.egg-info", ".hypothesis", ".pytest_cache", ".venv"))
        subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "--quiet", "-w", tmp,
                        str(src)], check=True)
        wheel = next(Path(tmp).glob("actmark-*.whl"))
        for old in engine.glob("actmark-*.whl"):
            old.unlink()
        shutil.copy(wheel, engine / wheel.name)
    for name in PAGE_FILES:
        shutil.copy(HERE / name, out / name)
    manifest = {"pyodide": VERSION, "packages": sorted(wanted), "actmark_wheel": wheel.name,
                "wheels": [{"file": name, "sha256": sha256} for name, _, sha256 in EXTRA_WHEELS],
                "actmark_wheel_sha256": hashlib.sha256((engine / wheel.name).read_bytes()).hexdigest(),
                "total_bytes": sum(f.stat().st_size for f in engine.iterdir() if f.is_file())}
    (engine / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=HERE / "dist")
    print(json.dumps(build(parser.parse_args().out), indent=1))
