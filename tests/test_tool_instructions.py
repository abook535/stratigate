"""Top-level `instructions:` — per-tool `pre`/`post` text wrapped around the
advertised description, on the advertised path (GateTransform) and the lazy
path (describe_tool), for every advertised classification. Compiled into a
lookup when the policy loads."""

import pytest
import pytest_asyncio
import yaml
from fastmcp import Client, FastMCP
from fastmcp.server import create_proxy
from pydantic import ValidationError

from conftest import TEST_POLICY_YAML, unwrap
from gate import GateMiddleware, GateTransform
from policy import Policy, fingerprint


def with_instructions(engine, instructions: dict, **overrides) -> None:
    """Swap in the test policy plus an `instructions:` section, the way a
    reload would (the lookup is built at load, so mutating in place won't do)."""
    raw = yaml.safe_load(TEST_POLICY_YAML)
    raw["instructions"] = instructions
    for path, value in overrides.items():
        section, key = path.split(".")
        raw.setdefault(section, {})[key] = value
    engine.set_policy(Policy.model_validate(raw))


@pytest_asyncio.fixture
async def pass_client(engine, toy_mcp):
    gw = FastMCP("gw-instructions")
    gw.mount(create_proxy(Client(toy_mcp), name="toy"), namespace="toy_")
    gw.add_transform(GateTransform())
    gw.add_middleware(GateMiddleware())
    async with Client(gw) as c:
        yield c


async def advertised(pass_client) -> dict:
    return {t.name: t for t in await pass_client.list_tools()}


async def original_descriptions(toy_mcp) -> dict:
    return {t.name: t.description for t in await toy_mcp.list_tools()}


async def test_pre_and_post_wrap_the_upstream_description(pass_client, engine, toy_mcp):
    with_instructions(engine, {"toy__get_status": {"pre": "PRE-TEXT", "post": "POST-TEXT"}})
    upstream = (await original_descriptions(toy_mcp))["get_status"]
    desc = (await advertised(pass_client))["toy__get_status"].description
    assert desc.startswith("PRE-TEXT\n\n" + upstream + "\n\nPOST-TEXT")
    # post sits before the gate's own suffix
    assert desc.index("POST-TEXT") < desc.index("[stratigate] GATED")


async def test_pre_only_and_post_only(pass_client, engine, toy_mcp):
    with_instructions(engine, {"toy__get_status": {"pre": "ONLY-PRE"},
                               "toy__list_alerts": {"post": "ONLY-POST"}})
    upstream = await original_descriptions(toy_mcp)
    tools = await advertised(pass_client)
    assert tools["toy__get_status"].description.startswith(
        "ONLY-PRE\n\n" + upstream["get_status"])
    assert tools["toy__list_alerts"].description.startswith(
        upstream["list_alerts"] + "\n\nONLY-POST")


async def test_matching_keys_combine_in_policy_order(pass_client, engine):
    with_instructions(engine, {
        "toy__*": {"pre": "PRE-1", "post": "POST-1"},
        "toy__get_status": {"pre": "PRE-2", "post": "POST-2"},
    })
    desc = (await advertised(pass_client))["toy__get_status"].description
    order = [desc.index(t) for t in ("PRE-1", "PRE-2", "POST-1", "POST-2")]
    assert order == sorted(order)


async def test_open_and_blocked_tools_get_instructions(pass_client, engine):
    with_instructions(engine, {
        "toy__list_alerts": {"post": "Filter by severity."},
        "toy__delete_volume": {"pre": "Use toy_archive instead."},
    }, **{"classification.open": ["toy__list_alerts"]})
    tools = await advertised(pass_client)
    assert "Filter by severity." in tools["toy__list_alerts"].description
    assert "GATED" not in tools["toy__list_alerts"].description
    assert tools["toy__delete_volume"].description.startswith("Use toy_archive instead.")
    assert "execution_id" not in \
        (tools["toy__delete_volume"].inputSchema or {}).get("properties", {})


async def test_hide_blocked_still_hides(pass_client, engine):
    with_instructions(engine, {"toy__delete_volume": {"pre": "x"}},
                      **{"classification.hide_blocked": True})
    assert "toy__delete_volume" not in await advertised(pass_client)


async def test_unmatched_tool_is_untouched(pass_client, engine, toy_mcp):
    with_instructions(engine, {"toy__get_status": {"pre": "x"}},
                      **{"classification.open": ["toy__list_alerts"]})
    assert (await advertised(pass_client))["toy__list_alerts"].description == \
        (await original_descriptions(toy_mcp))["list_alerts"]


async def test_lazy_describe_tool_carries_instructions(client, engine):
    with_instructions(engine, {"toy__get_status": {"pre": "LAZY-PRE", "post": "LAZY-POST"}})
    desc = unwrap(await client.call_tool(
        "describe_tool", {"name": "toy__get_status"}))["description"]
    assert desc.startswith("LAZY-PRE\n\n")
    assert desc.index("LAZY-POST") < desc.index("[stratigate] GATED")


# ------------------------------------------------------------- policy model


def load(instructions: dict, **extra) -> Policy:
    return Policy.model_validate({"version": 3, "instructions": instructions, **extra})


def test_lookup_is_compiled_at_load():
    pol = load({"ops__*": {"pre": "A"}, "ops__restart": {"post": "B"}})
    exact, globs = pol._instruction_index
    assert set(exact) == {"ops__restart"} and [k for _, k, _ in globs] == ["ops__*"]
    assert pol.instructions_for("ops__restart") == (["A"], ["B"])
    assert pol.instructions_for("ops__status") == (["A"], [])
    assert pol.instructions_for("other__x") == ([], [])


def test_tag_keys_expand():
    pol = load({"tag:writes": {"post": "Writes are audited."}},
               tags={"writes": ["ops__restart", "ops__deploy"]})
    assert set(pol.instructions) == {"ops__restart", "ops__deploy"}
    assert pol.instructions_for("ops__deploy") == ([], ["Writes are audited."])


def test_tag_key_colliding_with_explicit_key_is_refused():
    with pytest.raises(ValidationError, match="already defines"):
        load({"ops__restart": {"pre": "a"}, "tag:writes": {"pre": "b"}},
             tags={"writes": ["ops__restart"]})


@pytest.mark.parametrize("entry", [{}, {"pre": "  ", "post": ""}])
def test_empty_entry_is_refused(entry):
    with pytest.raises(ValidationError, match="needs `pre`, `post`"):
        load({"ops__restart": entry})


def test_unknown_entry_key_is_refused():
    with pytest.raises(ValidationError):
        load({"ops__restart": {"before": "x"}})


def test_text_is_stripped():
    pol = load({"ops__restart": {"pre": "  Read the runbook.  \n"}})
    assert pol.instructions["ops__restart"].pre == "Read the runbook."


def test_absent_section_leaves_fingerprint_unchanged():
    raw = yaml.safe_load(TEST_POLICY_YAML)
    base = fingerprint(Policy.model_validate(raw))
    assert fingerprint(Policy.model_validate({**raw, "instructions": {}})) == base
    assert fingerprint(Policy.model_validate(
        {**raw, "instructions": {"toy__x": {"pre": "a"}}})) != base
