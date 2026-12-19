"""Reference log node: a single-operator ActMark log in one SQLite file, with the HTTP API.

    from actmark.node import LogNode, Store
    node = LogNode(Store("node.db"), operator_private_key)
    node.submit(items); node.run_cycle(); bundle = node.bundle(ref)

Run it with ``actmark-node init`` and ``actmark-node serve``. It depends only on ``actmark.core`` and
``actmark.timestamp``; nothing here decides a verification result.
"""
from .service import OPERATOR, PUBLIC, Erased, LogNode, NotFound, Reader, Rejected
from .store import Store

__all__ = ["OPERATOR", "PUBLIC", "Erased", "LogNode", "NotFound", "Reader", "Rejected", "Store"]
