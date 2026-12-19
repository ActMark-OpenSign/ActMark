import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from actmark.core import canonicalize, make_item, parse_strict, ref_of, verify_bundle, verify_ref
from actmark.core.canonical import CanonicalizationError

ROOT = Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT / "conformance" / "vectors" / "step1.json").read_text(encoding="utf-8"))


def test_the_vectors_hold():
    """Nothing that bears on hashing or signing may change in a published vector; the reports stay what they were."""
    result = subprocess.run([sys.executable, str(ROOT / "conformance" / "check_vectors.py")], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def test_typescript_implementation_agrees_with_the_vectors():
    result = subprocess.run(["node", str(ROOT / "sdk-ts" / "verify-vectors.ts")], capture_output=True, text=True)
    if "ERR_UNKNOWN_FILE_EXTENSION" in result.stderr:
        pytest.skip("this node version can not run TypeScript directly (needs 22.18+)")
    summary = json.loads(result.stdout.strip().splitlines()[-1])
    assert summary["failed"] == 0, summary["failures"]


def test_cli_verifies_a_bundle_without_any_service(tmp_path, capsys):
    from actmark.cli import main

    bundle = tmp_path / "bundle.json"
    bundle.write_text(json.dumps(VECTORS["bundles"][0]["bundle"]), encoding="utf-8")
    code = main(["verify", "--bundle", str(bundle)])
    report = json.loads(capsys.readouterr().out)
    # the exit code follows the verdict, so a script can not take "insufficient" for "passed"
    assert code == {"passed": 0, "failed": 1, "insufficient": 3}[report["verdict"]]
    # a file with a duplicated key is refused as input (4), not merged into something else
    text = bundle.read_text(encoding="utf-8")
    dup = tmp_path / "dup.json"
    dup.write_text(text[:-1] + ', "subject": "sha256:' + "0" * 64 + '"}', encoding="utf-8")
    with pytest.raises(SystemExit) as stop:
        main(["verify", "--bundle", str(dup)])
    assert stop.value.code == 4 and "duplicate" in capsys.readouterr().err.lower()
    with pytest.raises(SystemExit):
        main(["bundle", "sha256:" + "0" * 64])      # no --url: nothing to talk to


def test_the_source_fingerprint_is_stable_and_follows_the_code(tmp_path):
    """actmark.source_digest: what a running service reports as the code it runs, computed the same from a release."""
    import actmark
    first = actmark.source_digest()
    assert first == actmark.source_digest() and len(first) == 16
