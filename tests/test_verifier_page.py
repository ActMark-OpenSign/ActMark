"""The verifier page, as a reader meets it: built, opened cold in a real browser, a file chosen.

Runs when ACTMARK_VERIFIER_DIST names a page built with verifier-web/build.py and Playwright with Chromium is
installed; skipped otherwise (the build fetches Pyodide, which a plain test run should not)."""
import functools
import http.server
import json
import os
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DIST = os.environ.get("ACTMARK_VERIFIER_DIST")
playwright = pytest.importorskip("playwright.sync_api") if DIST else None
pytestmark = pytest.mark.skipif(not DIST, reason="set ACTMARK_VERIFIER_DIST to a built verifier page")

CASES = {  # check vector -> the verdict line the page must reach
    "two checkpoints, consistent": "Partly established",
    "checkpointed: the whole key history": "Not verified",
    "checkpointed: the revocation left out": "Partly established",
    "step1: content changed after signing": "Not verified",
}


SLOW = "sha256:" + "5" * 64      # a record whose bundle arrives late
SLOW_BUNDLE: dict = {}
SLOW_FAILS = "sha256:" + "7" * 64   # a lookup that fails late


class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith(f"/v1/objects/{SLOW_FAILS}/bundle"):
            import time
            time.sleep(4)
            self.send_response(502)
            self.send_header("content-length", "0")
            self.end_headers()
            return
        if self.path.startswith(f"/v1/objects/{SLOW}/bundle"):
            import time
            time.sleep(4)
            body = json.dumps(SLOW_BUNDLE).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        return super().do_GET()

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def site():
    handler = functools.partial(Handler, directory=DIST)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/"
    server.shutdown()


def test_the_page_reaches_a_verdict_from_a_cold_start(site, tmp_path):
    vectors = {c["name"]: c for c in json.loads((ROOT / "conformance/vectors/checks.json").read_text("utf-8"))["cases"]}
    missing = [name for name in CASES if name not in vectors]
    assert not missing, missing
    with playwright.sync_playwright() as pw:
        browser = pw.chromium.launch()
        context = browser.new_context()   # a fresh profile: nothing cached
        page = context.new_page()
        errors: list[str] = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(site)
        for name, verdict in CASES.items():
            path = tmp_path / (name.replace(" ", "_").replace(":", "") + ".json")
            path.write_text(json.dumps(vectors[name]["bundle"]), encoding="utf-8")
            page.set_input_files("#bundle", str(path))
            # the page's CSP allows no eval, so wait on a selector rather than a script
            page.wait_for_selector(f'#verdict:text-matches("^{verdict}")', timeout=240_000)
        # a package with a duplicated key is refused, and nothing of the package before it is used again
        good = tmp_path / "two_checkpoints,_consistent.json"
        dup = tmp_path / "dup.json"
        text = good.read_text(encoding="utf-8")
        dup.write_text(text[:-1] + ', "subject": "sha256:' + "0" * 64 + '"}', encoding="utf-8")
        page.set_input_files("#bundle", str(dup))
        page.wait_for_selector('#verdict:text-matches("^Could not verify")', timeout=60_000)
        assert "duplicate" in page.inner_text("#result").lower()
        original = tmp_path / "original.txt"
        original.write_text("some file")
        page.set_input_files("#original", str(original))
        page.wait_for_timeout(1000)
        assert "original file" not in page.inner_text("#result")
        page.set_input_files("#bundle", str(good))
        page.wait_for_selector("#result p:has-text('The original file does not match any fingerprint')", timeout=60_000)
        # a record that can not be fetched (404) clears the result before it, and choosing an
        # original afterwards brings no earlier conclusion back
        page.fill("#log-url", site.rstrip("/"))
        page.fill("#record-id", "sha256:" + "0" * 64)
        page.click("#fetch")
        page.wait_for_selector('#verdict:text-matches("No public record|answered 404")', timeout=60_000)
        assert "Each check" not in page.inner_text("#result") and "original file" not in page.inner_text("#result")
        page.set_input_files("#original", str(tmp_path / "dup.json"))
        page.wait_for_timeout(1000)
        assert "original file" not in page.inner_text("#result") and "Partly" not in page.inner_text("#verdict")
        # overlapping lookups: the first answers late with a good record, the second at once with 404; only the
        # second, the one the page now names, may decide what is shown
        SLOW_BUNDLE.update(json.loads(good.read_text(encoding="utf-8")))
        page.fill("#record-id", SLOW)
        page.click("#fetch")
        page.wait_for_timeout(300)
        page.fill("#record-id", "sha256:" + "6" * 64)
        page.click("#fetch")
        page.wait_for_selector('#verdict:text-matches("No public record|answered 404")', timeout=60_000)
        page.wait_for_timeout(6000)                       # the late answer has arrived by now
        assert "Partly" not in page.inner_text("#verdict") and "Each check" not in page.inner_text("#result")
        assert page.input_value("#record-id") == "sha256:" + "6" * 64
        # a lookup still on its way, then a package chosen from disk: the file decides, whether the lookup later
        # succeeds (slow success) or fails (slow failure)
        changed = tmp_path / "step1_content_changed_after_signing.json"
        for late in (SLOW, SLOW_FAILS):
            page.set_input_files("#bundle", [])
            page.fill("#record-id", late)
            page.click("#fetch")
            page.wait_for_timeout(300)
            page.set_input_files("#bundle", str(changed))
            page.wait_for_selector('#verdict:text-matches("^Not verified")', timeout=60_000)
            page.wait_for_timeout(6000)                   # the late answer has arrived by now
            assert page.inner_text("#verdict").startswith("Not verified"), (late, page.inner_text("#verdict"))
            assert "502" not in page.inner_text("#result") and "Partly" not in page.inner_text("#verdict"), late
        browser.close()
    assert errors == []
