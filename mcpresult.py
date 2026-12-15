"""Turning an MCP tool result into plain JSON data.

The policy engine is handed plain data and knows nothing about MCP result
objects; making that data is the gateway's job.
"""

from __future__ import annotations

import json
from typing import Any



def serialize_result(result: Any) -> Any:
    """Turn a CallToolResult / ToolResult / plain value into JSON-friendly data.

    Used both for the ledger and for prerequisite-clause evaluation, so the
    shapes seen on the dispatcher path and the middleware path should agree:
    a single-key {"result": ...} envelope (fastmcp's wrapper for non-object
    returns) is unwrapped.
    """
    if result is None or isinstance(result, (str, int, float, bool, list, dict)):
        return result
    data = getattr(result, "data", None)
    if data is not None:
        return data
    structured = getattr(result, "structured_content", None)
    if structured is not None:
        if isinstance(structured, dict) and set(structured.keys()) == {"result"}:
            return structured["result"]
        return structured
    blocks = getattr(result, "content", None) or []
    texts = [t for t in (getattr(b, "text", None) for b in blocks) if t is not None]
    if texts:
        text = "\n".join(texts)
        # Upstreams that return JSON as a text block (no structured_content,
        # e.g. a toolserver that returns JSON as text) would otherwise be stored as a string,
        # and dot-path lookups (inject_args, requires, redaction) find nothing.
        if text.lstrip()[:1] in ("{", "["):
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                pass
        return text
    return {"is_error": getattr(result, "is_error", False)}
