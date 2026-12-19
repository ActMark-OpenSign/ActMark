"""HTTP interface of the reference log node. Standard library only.

The routes are those of ``spec/api.yaml``, so ``actmark.sdk.Client.http``
works against a node unchanged. Errors are ``{"error": {"message": ...}}`` with a matching status code.

Writes need the node token (``Authorization: Bearer <token>``). With the token, reads cover everything; without
it, only what the protocol makes public.
"""
from __future__ import annotations

import hmac
import json
import re
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

from ..core.canonical import CanonicalizationError, parse_strict
from .service import OPERATOR, PUBLIC, Erased, LogNode, NotFound, Reader, Rejected

MAX_BODY_BYTES = 4 * 1024 * 1024
REF = r"(sha256:[0-9a-f]{64})"


class ApiError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status, self.message = status, message


Route = tuple[str, "re.Pattern[str]", Callable[..., Any]]


def make_handler(node: LogNode, token: str | None, *, lock: threading.Lock | None = None) -> type[BaseHTTPRequestHandler]:
    """A request handler class bound to ``node``. ``token``: the node token; None makes the node read-only."""
    lock = lock or threading.Lock()   # one writer at a time; SQLite serialises anyway, this keeps errors clean

    def reader_of(headers: Any) -> Reader:
        given = headers.get("Authorization", "")
        if token and given.startswith("Bearer ") and hmac.compare_digest(given[7:].encode(), token.encode()):
            return OPERATOR
        if given:
            raise ApiError(401, "unknown token")
        return PUBLIC

    def submit(reader: Reader, body: Any, query: dict[str, str]) -> tuple[int, Any]:
        if reader is not OPERATOR:
            raise ApiError(401, "writing needs the node token" if token else "this node is read-only")
        if not isinstance(body, dict) or not isinstance(body.get("items"), list):
            raise ApiError(422, "expected {\"items\": [...]}")
        if body.get("withheld"):
            raise ApiError(422, "this node does not hold withheld content; submit content in the clear or keep it to yourself")
        with lock:
            return 201, node.submit(body["items"])

    def checkpoint(reader: Reader, body: Any, query: dict[str, str]) -> tuple[int, Any]:
        return 200, node.latest_checkpoint() or {"checkpoint_ref": None, "log_size": node.store.count()}

    def consistency(reader: Reader, body: Any, query: dict[str, str]) -> tuple[int, Any]:
        try:
            first, second = int(query.get("first", "")), int(query.get("second", ""))
        except ValueError:
            raise ApiError(422, "first and second are whole numbers") from None
        return 200, node.consistency_proof(first, second)

    routes: list[Route] = [
        ("GET", re.compile(r"^/healthz$"), lambda r, b, q: (200, {"ok": True})),
        ("GET", re.compile(r"^/v1/info$"), lambda r, b, q: (200, node.info())),
        ("POST", re.compile(r"^/v1/submit$"), submit),
        ("GET", re.compile(rf"^/v1/objects/{REF}$"), lambda r, b, q, ref: (200, node.get(ref, r))),
        ("GET", re.compile(rf"^/v1/objects/{REF}/state$"), lambda r, b, q, ref: (200, node.state(ref, r))),
        ("GET", re.compile(rf"^/v1/objects/{REF}/history$"), lambda r, b, q, ref: (200, {"history": node.history(ref, r)})),
        ("GET", re.compile(rf"^/v1/objects/{REF}/records$"), lambda r, b, q, ref: (200, {"records": node.records(ref, r)})),
        ("GET", re.compile(rf"^/v1/objects/{REF}/proofs$"), lambda r, b, q, ref: (200, {"proofs": node.proofs(ref, r)})),
        ("GET", re.compile(rf"^/v1/objects/{REF}/bundle$"), lambda r, b, q, ref: (200, node.bundle(ref, r))),
        ("GET", re.compile(rf"^/v1/objects/{REF}/versions$"), lambda r, b, q, ref: (200, node.versions(ref, r))),
        ("POST", re.compile(r"^/v1/verify$"), lambda r, b, q: (200, verify(r, b))),
        ("GET", re.compile(r"^/v1/log/checkpoint$"), checkpoint),
        ("GET", re.compile(r"^/v1/log/consistency$"), consistency),
        ("GET", re.compile(rf"^/v1/log/proof/{REF}$"), lambda r, b, q, ref: (200, node.inclusion_proof(ref))),
    ]

    def verify(reader: Reader, body: Any) -> Any:
        from ..core.timeutil import now_utc
        from ..core.verify import verify_bundle
        if isinstance(body, dict) and isinstance(body.get("ref"), str):
            return node.verify(body["ref"], reader)
        if isinstance(body, dict) and isinstance(body.get("bundle"), dict):
            return verify_bundle(body["bundle"], as_of=now_utc())
        raise ApiError(422, "expected {\"ref\": ...} or {\"bundle\": {...}}")

    class Handler(BaseHTTPRequestHandler):
        server_version = "actmark-node"
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # keep tokens and paths out of stderr by default
            return

        def _send(self, status: int, payload: Any) -> None:
            body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            if self.command == "GET":
                # Public reads may be fetched by a verification page on another origin. Only simple GETs: a request
                # carrying the token needs a preflight, which this server does not answer, so a browser never sends it.
                self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _dispatch(self, method: str) -> None:
            try:
                url = urlsplit(self.path)
                query = {k: v[0] for k, v in parse_qs(url.query).items()}
                body: Any = None
                length = int(self.headers.get("Content-Length") or 0)
                if length > MAX_BODY_BYTES:
                    raise ApiError(413, f"request body larger than {MAX_BODY_BYTES} bytes")
                if length:
                    try:
                        body = parse_strict(self.rfile.read(length))
                    except CanonicalizationError as exc:
                        raise ApiError(400, f"body: {exc}") from None
                reader = reader_of(self.headers)
                matched = False
                for verb, pattern, fn in routes:
                    m = pattern.match(url.path)
                    if not m:
                        continue
                    matched = True
                    if verb != method:
                        continue
                    status, payload = fn(reader, body, query, *m.groups())
                    self._send(status, payload)
                    return
                raise ApiError(405 if matched else 404, "method not allowed" if matched else "no such route")
            except ApiError as exc:
                self._send(exc.status, {"error": {"message": exc.message}})
            except Rejected as exc:
                self._send(422, {"error": {"message": str(exc)}})
            except NotFound:
                self._send(404, {"error": {"message": "not found"}})
            except Erased:
                self._send(410, {"error": {"message": "the content was erased; its identifier and history remain"}})
            except Exception as exc:  # never leak a traceback to the caller
                self._send(500, {"error": {"message": f"internal error ({type(exc).__name__})"}})

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

    return Handler


def serve(node: LogNode, token: str | None, host: str = "127.0.0.1", port: int = 8700) -> ThreadingHTTPServer:
    """An HTTP server for ``node`` (not started: call ``serve_forever`` or run it in a thread)."""
    server = ThreadingHTTPServer((host, port), make_handler(node, token))
    server.daemon_threads = True
    return server


__all__ = ["serve", "make_handler", "HTTPStatus"]
