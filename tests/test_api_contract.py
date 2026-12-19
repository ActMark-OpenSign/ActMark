"""The reference node serves every route of the API contract (spec/api.yaml), and nothing the contract lacks."""
from __future__ import annotations

import re
import threading
from pathlib import Path

import httpx
import pytest

from actmark.core import generate_keypair
from actmark.node import LogNode, Store
from actmark.node.http import serve

SPEC = Path(__file__).resolve().parents[1] / "spec" / "api.yaml"
REF = "sha256:" + "ab" * 32


def contract() -> list[tuple[str, str]]:
    """(method, path) pairs from api.yaml, read without a YAML library: paths are two-space keys, methods four."""
    out, path = [], None
    for line in SPEC.read_text(encoding="utf-8").splitlines():
        if m := re.match(r"^  (/v1/\S+):\s*$", line):
            path = m.group(1)
        elif path and (m := re.match(r"^    (get|post|put|delete):\s*$", line)):
            out.append((m.group(1).upper(), path))
        elif re.match(r"^\S", line):
            path = None
    return out


@pytest.fixture()
def url(tmp_path):
    key, _ = generate_keypair()
    server = serve(LogNode(Store(str(tmp_path / "n.db")), key), "amn_t", "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def test_the_contract_lists_the_core_routes():
    routes = contract()
    assert ("POST", "/v1/submit") in routes and ("GET", "/v1/objects/{ref}/bundle") in routes
    assert len(routes) == 13


def test_the_node_has_no_route_the_contract_lacks():
    from actmark.node import http

    source = Path(http.__file__).read_text(encoding="utf-8")
    served = {(m, p.replace("{REF}", "{ref}")) for m, p in re.findall(r'\("(GET|POST)", re\.compile\(rf?"\^([^$"]+)\$"\)', source)}
    served.discard(("GET", "/healthz"))
    assert served == set(contract())


def test_the_node_serves_every_route_in_the_contract(url):
    for method, path in contract():
        concrete = path.replace("{ref}", REF)
        params = {"first": 1, "second": 1} if path.endswith("/consistency") else None
        resp = httpx.request(method, url + concrete, params=params, json={} if method == "POST" else None,
                             headers={"Authorization": "Bearer amn_t"})
        body = resp.json()
        message = (body.get("error") or {}).get("message", "") if isinstance(body, dict) else ""
        assert message not in ("no such route", "method not allowed"), f"{method} {path}: {resp.status_code} {message}"
