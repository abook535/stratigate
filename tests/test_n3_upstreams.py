"""Epic N / N3: UpstreamView.admin_list respects profile narrowing."""

from __future__ import annotations

from types import SimpleNamespace

import upstreams
from upstreams import Surface, UpstreamHandle, UpstreamView


def _tool(name: str):
    return SimpleNamespace(name=name)


def test_admin_list_full_pool_when_unnarrowed(monkeypatch):
    monkeypatch.setattr(upstreams, "UPSTREAM_STATUS", [
        {"name": "a", "mode": "passthrough", "transport": "sse",
         "url": "http://a", "error": None, "already_lazy": False,
         "tool_count": 1},
        {"name": "b", "mode": "wrapped", "transport": "sse",
         "url": "http://b", "error": None, "already_lazy": False,
         "tool_count": 2},
    ])
    monkeypatch.setattr(upstreams, "WRAPPED_UPSTREAMS", [
        UpstreamHandle(name="b", client=object(),
                       tools=[_tool("y"), _tool("z")], mode="wrapped"),
    ])
    monkeypatch.setattr(upstreams, "PASSTHROUGH_HANDLES", [
        UpstreamHandle(name="a", client=object(), tools=[_tool("x")],
                       mode="passthrough"),
    ])
    monkeypatch.setattr(upstreams, "UPSTREAM_TOOLS", {"a": ["x"], "b": ["y", "z"]})

    report = UpstreamView().admin_report()
    assert report["narrowed"] is False
    assert report["select"] is None
    names = [u["name"] for u in report["upstreams"]]
    assert names == ["a", "b"]


def test_admin_list_respects_select(monkeypatch):
    monkeypatch.setattr(upstreams, "UPSTREAM_STATUS", [
        {"name": "a", "mode": "passthrough", "transport": "sse",
         "url": "http://a", "error": None, "already_lazy": False,
         "tool_count": 1},
        {"name": "b", "mode": "wrapped", "transport": "sse",
         "url": "http://b", "error": None, "already_lazy": False,
         "tool_count": 2},
    ])
    monkeypatch.setattr(upstreams, "WRAPPED_UPSTREAMS", [
        UpstreamHandle(name="b", client=object(),
                       tools=[_tool("y"), _tool("z")], mode="wrapped"),
    ])
    monkeypatch.setattr(upstreams, "PASSTHROUGH_HANDLES", [
        UpstreamHandle(name="a", client=object(), tools=[_tool("x")],
                       mode="passthrough"),
    ])
    monkeypatch.setattr(upstreams, "UPSTREAM_TOOLS", {"a": ["x"], "b": ["y", "z"]})

    report = UpstreamView(select=["b"]).admin_report()
    assert report["select"] == ["b"]
    assert [u["name"] for u in report["upstreams"]] == ["b"]


def test_admin_list_respects_surface(monkeypatch):
    monkeypatch.setattr(upstreams, "UPSTREAM_STATUS", [
        {"name": "a", "mode": "passthrough", "transport": "sse",
         "url": "http://a", "error": None, "already_lazy": False,
         "tool_count": 1},
        {"name": "b", "mode": "wrapped", "transport": "sse",
         "url": "http://b", "error": None, "already_lazy": False,
         "tool_count": 2},
    ])
    monkeypatch.setattr(upstreams, "WRAPPED_UPSTREAMS", [])
    monkeypatch.setattr(upstreams, "PASSTHROUGH_HANDLES", [
        UpstreamHandle(name="a", client=object(), tools=[_tool("x")],
                       mode="passthrough"),
        UpstreamHandle(name="b", client=object(),
                       tools=[_tool("y"), _tool("z")], mode="passthrough"),
    ])
    monkeypatch.setattr(upstreams, "UPSTREAM_TOOLS", {"a": ["x"], "b": ["y", "z"]})

    # Surface that only covers upstream a (whole namespace).
    surface = Surface(upstreams=frozenset({"a"}), patterns=())
    report = UpstreamView(surface=surface).admin_report()
    assert report["narrowed"] is True
    assert [u["name"] for u in report["upstreams"]] == ["a"]
