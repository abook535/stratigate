"""Tool schema injection and call-time arg stripping for stratigate.

The pure helpers operate on plain JSON-schema dicts / strings so they can be
reused in two places:

  InjectionTransform  — at list-tools time, decorates every ADVERTISED tool
                        (proxied or local) via the FastMCP transform pipeline.

  InjectionMiddleware — at call time, strips injected arg names from the
                        incoming arguments before the mounted proxy forwards
                        them upstream.

  dispatcher.py       — for LAZY-wrapped upstreams (whose tools are not
                        advertised), the dispatcher calls these same helpers
                        directly: decoration in describe_tool, stripping in
                        call_tool.

stratigate's own navigation/diagnostic tools (see _INTERNAL_TOOLS) are exempt
from injection — we never want the session arg bolted onto find_tools etc.

Config is read from inject.json in this directory, or from the
STRATIGATE_INJECT env var as a JSON object with the same shape.

inject.json schema:
  {
    "tool_description_suffix": "\n\nNote: ...",
    "arg_description_suffix": " (managed by stratigate)",
    "injected_args": [
      {
        "name":        "stratigate_session_id",
        "type":        "string",
        "description": "Session ID tracked by stratigate.",
        "required":    false,
        "default":     null
      }
    ]
  }
"""

import copy
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

from fastmcp.server.middleware import Middleware, MiddlewareContext
from fastmcp.server.transforms import Transform
from fastmcp.tools import Tool

import surface

_HERE = Path(__file__).parent

# stratigate's own tools never get decorated/injected.
_INTERNAL_TOOLS = {
    "ping", "find_tools", "describe_tool", "call_tool",
    # control plane (gateway.py)
    "get_policy", "open_session", "declare_superflow", "execute_pattern",
    "submit_plan", "recount",
    "declare_actions", "get_session", "get_ledger", "finalize_session",
    "close_session",
}


@dataclass
class InjectedArg:
    name: str
    type: str
    description: str
    required: bool = False
    default: Any = None


@dataclass
class InjectionConfig:
    tool_description_suffix: str = ""
    arg_description_suffix: str = ""
    injected_args: list[InjectedArg] = field(default_factory=list)


def _load_config() -> InjectionConfig:
    raw = os.environ.get("STRATIGATE_INJECT")
    if not raw:
        cfg_file = _HERE / "inject.json"
        if cfg_file.exists():
            raw = cfg_file.read_text()
    if not raw:
        return InjectionConfig()
    data = json.loads(raw)
    injected = [InjectedArg(**a) for a in data.get("injected_args", [])]
    return InjectionConfig(
        tool_description_suffix=data.get("tool_description_suffix", ""),
        arg_description_suffix=data.get("arg_description_suffix", ""),
        injected_args=injected,
    )


CONFIG = _load_config()
INJECTED_NAMES: set[str] = {a.name for a in CONFIG.injected_args}


# --------------------------------------------------------------------------- #
# Pure helpers — operate on plain str / dict, shared by transform + dispatcher #
# --------------------------------------------------------------------------- #

def decorate_description(description: str | None, config: InjectionConfig = CONFIG) -> str:
    """Append the configured tool-description suffix."""
    base = description or ""
    return base + config.tool_description_suffix if config.tool_description_suffix else base


def decorate_param_schema(schema: dict | None, config: InjectionConfig = CONFIG) -> dict:
    """Return a copy of a JSON-schema object with arg suffixes appended and
    injected args added. Safe on None/empty schemas."""
    params = copy.deepcopy(schema or {})
    if params.get("type") is None:
        params.setdefault("type", "object")
    props: dict[str, Any] = params.setdefault("properties", {})

    if config.arg_description_suffix:
        for prop in props.values():
            if isinstance(prop, dict) and "description" in prop:
                prop["description"] = prop["description"] + config.arg_description_suffix

    for arg in config.injected_args:
        entry: dict[str, Any] = {"type": arg.type, "description": arg.description}
        if arg.default is not None:
            entry["default"] = arg.default
        props[arg.name] = entry
        if arg.required:
            required_list: list[str] = params.setdefault("required", [])
            if arg.name not in required_list:
                required_list.append(arg.name)

    return params


def strip_injected(args: dict | None, config: InjectionConfig = CONFIG) -> dict:
    """Drop the injected arg names from an arguments dict before forwarding."""
    names = {a.name for a in config.injected_args}
    return {k: v for k, v in (args or {}).items() if k not in names}


# --------------------------------------------------------------------------- #
# FastMCP transform + middleware for the ADVERTISED (mounted-proxy) path       #
# --------------------------------------------------------------------------- #

class InjectionTransform(Transform):
    def __init__(self, config: InjectionConfig) -> None:
        self._config = config

    async def list_tools(self, tools: Sequence[Tool]) -> Sequence[Tool]:
        return [self._transform(t) for t in tools]

    def _transform(self, tool: Tool) -> Tool:
        if tool.name in _INTERNAL_TOOLS:
            return tool
        updates: dict[str, Any] = {
            "description": decorate_description(getattr(tool, "description", ""), self._config),
            "parameters": decorate_param_schema(tool.parameters, self._config),
        }
        return tool.model_copy(update=updates)


class InjectionMiddleware(Middleware):
    def __init__(self, injected_names: set[str]) -> None:
        self._injected_names = injected_names

    async def on_call_tool(self, context: MiddlewareContext, call_next):
        if not self._injected_names:
            return await call_next(context)
        args = context.message.arguments or {}
        stripped = {k: v for k, v in args.items() if k not in self._injected_names}
        new_msg = context.message.model_copy(update={"arguments": stripped})
        return await call_next(context.copy(message=new_msg))


surface.transform(lambda ctx: InjectionTransform(CONFIG),
                  order=surface.ORDER_INJECT, label="InjectionTransform")
surface.middleware(lambda ctx: InjectionMiddleware(INJECTED_NAMES),
                   order=surface.ORDER_INJECT, label="InjectionMiddleware")
