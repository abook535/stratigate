"""Human-readable output helpers for sgctl."""

from __future__ import annotations

import json
import sys
from typing import Any


def emit(data: Any, *, as_json: bool, stream=None) -> None:
    stream = stream or sys.stdout
    if as_json:
        json.dump(data, stream, indent=2, default=str)
        stream.write("\n")
        return
    text = render(data)
    stream.write(text)
    if not text.endswith("\n"):
        stream.write("\n")


def render(data: Any) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        return data if data.endswith("\n") else data + "\n"
    if isinstance(data, list):
        return _render_list(data)
    if isinstance(data, dict):
        return _render_dict(data)
    return json.dumps(data, indent=2, default=str) + "\n"


def _render_list(rows: list) -> str:
    if not rows:
        return "(none)\n"
    if all(isinstance(r, dict) for r in rows):
        keys = _column_keys(rows)
        if keys:
            return _table(rows, keys)
    return "\n".join(json.dumps(r, default=str) for r in rows) + "\n"


def _render_dict(data: dict) -> str:
    # profiles list wrapper
    if list(data.keys()) == ["profiles"] and isinstance(data["profiles"], list):
        return _render_list(data["profiles"])
    # N3 upstreams report
    if "upstreams" in data and isinstance(data["upstreams"], list):
        header = []
        if data.get("profile"):
            header.append(f"profile: {data['profile']}")
        if "narrowed" in data:
            header.append(f"narrowed: {'yes' if data['narrowed'] else 'no'}")
        if data.get("select") is not None:
            header.append(f"select: {data['select']}")
        body = _render_list(data["upstreams"])
        return ("\n".join(header) + ("\n" if header else "") + body)
    # admin policy dump — emit the in-force document as YAML (N2)
    if "policy" in data and isinstance(data.get("policy"), (dict, list)):
        try:
            import yaml
            header = []
            if data.get("version_id"):
                header.append(f"# version_id: {data['version_id']}")
            if data.get("source"):
                header.append(f"# source: {data['source']}")
            if data.get("gated") is False:
                return (data.get("message") or "plain proxy — no policy") + "\n"
            body = yaml.safe_dump(data["policy"], sort_keys=False,
                                  default_flow_style=False)
            return ("\n".join(header) + ("\n" if header else "") + body)
        except Exception:
            pass
    if "policy" in data and isinstance(data["policy"], str) and len(data) <= 3:
        return data["policy"] if data["policy"].endswith("\n") else data["policy"] + "\n"
    lines = []
    for key, val in data.items():
        if isinstance(val, (dict, list)):
            lines.append(f"{key}:")
            dumped = json.dumps(val, indent=2, default=str)
            lines.extend("  " + ln for ln in dumped.splitlines())
        else:
            lines.append(f"{key}: {val}")
    return "\n".join(lines) + "\n"


def _column_keys(rows: list[dict]) -> list[str]:
    preferred = [
        "name", "path", "healthy", "state", "gated",
        "policy_version", "source_sha256", "error",
        "mode", "tools", "advertised_tools", "transport", "url",
    ]
    seen: list[str] = []
    for key in preferred:
        if any(key in r for r in rows):
            seen.append(key)
    if seen:
        return seen
    # fall back to union of keys, stable order from first row
    keys: list[str] = []
    for r in rows:
        for k in r:
            if k not in keys:
                keys.append(k)
    return keys[:6]


def _table(rows: list[dict], keys: list[str]) -> str:
    cells = [[_cell(r.get(k)) for k in keys] for r in rows]
    widths = [len(k) for k in keys]
    for row in cells:
        for i, c in enumerate(row):
            widths[i] = max(widths[i], len(c))
    header = "  ".join(k.ljust(widths[i]) for i, k in enumerate(keys))
    sep = "  ".join("-" * widths[i] for i in range(len(keys)))
    body = [
        "  ".join(row[i].ljust(widths[i]) for i in range(len(keys)))
        for row in cells
    ]
    return "\n".join([header, sep, *body]) + "\n"


def _cell(val: Any) -> str:
    if val is None:
        return "—"
    if isinstance(val, bool):
        return "yes" if val else "no"
    s = str(val)
    if len(s) > 40:
        return s[:37] + "…"
    return s
