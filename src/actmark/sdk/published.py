"""Comparing the checkpoints in a bundle with the history a log operator published."""
from __future__ import annotations

import json
from typing import Any, Iterable

STATUSES = ("matched", "not_covered", "conflict", "input_error")


def check_published(bundle: dict[str, Any], published: str | Iterable[str]) -> dict[str, Any]:
    """Compare the checkpoints in a proof package with a published history.

    ``published``: the text of a JSON-lines file a log operator appended to a public place, one checkpoint per line,
    or several such texts (one per file; each is read on its own, so two files never run into one line).

    Four outcomes, told apart: ``input_error`` (a line that is not a JSON object; nothing is
    concluded), ``not_covered`` (a checkpoint of the bundle is not in the history: nothing is concluded about it),
    ``conflict`` (the history names another root for the same log and size: if the file is the operator's own, the
    operator has shown two different logs) and ``matched`` (every checkpoint is there with its size and root).
    """
    texts = [published] if isinstance(published, str) else list(published)
    lines: list[dict[str, Any]] = []
    input_errors: list[str] = []
    for n, text in enumerate(texts, start=1):
        for i, raw in enumerate(text.splitlines(), start=1):
            if not raw.strip():
                continue
            try:
                line = json.loads(raw)
            except ValueError:
                line = None
            if not isinstance(line, dict) or not isinstance(line.get("tree_size"), int) or not line.get("root_hash"):
                input_errors.append(f"file {n}, line {i}: not a checkpoint line (JSON with tree_size and root_hash)")
                continue
            lines.append(line)
    if input_errors:
        return {"status": "input_error", "ok": False, "problems": input_errors, "matched": [], "not_covered": [],
                "conflicts": []}
    objects = {e["id"]: e["data"] for e in bundle.get("items", []) if e.get("kind") == "object"}
    matched, not_covered, conflicts, contradictions = [], [], [], []
    for entry in bundle.get("log", []) or []:
        ref = entry.get("checkpoint_ref")
        checkpoint = objects.get(ref)
        if checkpoint is None:
            continue
        content = checkpoint["content"]
        size, root, log = content["tree_size"], content["root_hash"], content.get("issuer_ref")
        # the same log: a line that names its log must name this one; a line that does not is taken as this log's,
        # since the file is given as this operator's history
        same_log = [line for line in lines if line.get("issuer_ref") in (None, log)]
        # a line for this very checkpoint that names another operator: the input contradicts itself
        if any(line.get("checkpoint_ref") == ref and line.get("issuer_ref") not in (None, log) for line in lines):
            contradictions.append(f"checkpoint {ref[:19]}… is listed under another log operator than the one that "
                                  "signed it: this is not that operator's history")
            continue
        others = sorted({line["root_hash"] for line in same_log if line["tree_size"] == size and line["root_hash"] != root})
        line = next((x for x in same_log if x.get("checkpoint_ref") == ref), None)
        if others or (line is not None and (line.get("tree_size") != size or line.get("root_hash") != root)):
            conflicts.append({"checkpoint_ref": ref, "tree_size": size, "root_hash": root,
                              "published_roots": others or [line.get("root_hash")]})
        elif line is None:
            not_covered.append({"checkpoint_ref": ref, "tree_size": size})
        else:
            matched.append({"checkpoint_ref": ref, "tree_size": size, "published_received_at": line.get("received_at")})
    if contradictions:
        return {"status": "input_error", "ok": False, "problems": contradictions, "matched": [], "not_covered": [],
                "conflicts": []}
    problems = [f"the published history gives another root for log size {c['tree_size']}: if it is the operator's own, "
                "the operator has shown two different logs" for c in conflicts]
    problems += [f"checkpoint {c['checkpoint_ref'][:19]}… (log size {c['tree_size']}) is not in the published history"
                 for c in not_covered]
    status = "conflict" if conflicts else "not_covered" if not_covered or not matched else "matched"
    return {"status": status, "ok": status == "matched", "problems": problems, "matched": matched,
            "not_covered": not_covered, "conflicts": conflicts}
