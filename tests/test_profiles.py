"""Connection profiles (profiles.py): one gate, several tool surfaces, chosen
by how the client connected rather than by anything the LLM can say.

The load-bearing case is the LAZY dispatcher. Wrapped upstream tools are
deliberately absent from the advertised tool list, so a profile applied only
to that list leaves the whole lazy surface enumerable via find_tools and
callable via call_tool — the model can name its way out. These tests pin that
shut on both paths.
"""

from contextlib import asynccontextmanager

import pytest
import pytest_asyncio
from fastmcp import Client
from fastmcp.exceptions import ToolError

import profiles
import upstreams
from conftest import app_mcp
from conftest import unwrap

TOY_READS = "toy__get_status"


@pytest.fixture
def configured(monkeypatch):
    """Two profiles over the toy upstream: one whole-upstream, one narrow."""
    monkeypatch.setattr(profiles, "PROFILES", profiles._build({
        "all_toy": {"upstreams": ["toy"]},
        "reads": {"tools": [TOY_READS]},
        "tagged": {"tags": ["safe"]},
    }))
    return profiles.PROFILES


@pytest.fixture
def on_profile(configured):
    """Bind a profile for a SYNCHRONOUS test, as the binder would."""
    tokens = []

    def _bind(name):
        tokens.append(profiles.bind_profile(name))

    yield _bind
    for token in reversed(tokens):
        profiles.unbind_profile(token)


@asynccontextmanager
async def _connect_as(profile: str | None):
    """Open an in-memory client with a profile already bound.

    The bind must happen BEFORE the client is created: the server session runs
    in its own task, and a task copies the context at creation time — so a
    binding made afterwards would be invisible to it. In production the
    ProfileBinder middleware binds inside the request itself, which is why it
    does not have this ordering constraint.
    """
    token = profiles.bind_profile(profile)
    try:
        async with Client(app_mcp) as client:
            yield client
    finally:
        profiles.unbind_profile(token)


# --------------------------------------------------------------------------- #
# Resolution — which profile a request lands on                                #
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("path,expected", [
    ("/mcp", None),                       # root endpoint = full surface
    ("/sse", None),
    ("/healthz", None),
    ("/reads/mcp", "reads"),
    ("/reads/sse", "reads"),
    ("/reads/messages/", "reads"),        # SSE posts follow-ups here
    ("/nope/mcp", profiles.UNKNOWN),      # unknown name must NOT open up
])
def test_profile_from_path(configured, path, expected):
    assert profiles.profile_from_path(path) == expected


@pytest.mark.parametrize("host,expected", [
    ("reads.gates.example.com", "reads"),
    ("g1-reads.gates.example.com", "reads"),   # {gate}-{profile}
    ("g1-reads.gates.example.com:8082", "reads"),
    ("g1.gates.example.com", None),            # the gate's own host
    ("", None),
])
def test_profile_from_host(configured, host, expected):
    assert profiles.profile_from_host(host) == expected


def test_resolution_prefers_an_explicit_path_prefix(configured):
    assert profiles.resolve("/reads/mcp", "g1-all_toy.example.com") == "reads"


def test_resolution_falls_back_to_host_for_subdomain_deployments(configured):
    """Subdomain routing carries no path prefix — requests arrive at /mcp (or
    /messages/ on SSE), so Host is the only signal."""
    assert profiles.resolve("/mcp", "g1-reads.example.com") == "reads"
    assert profiles.resolve("/messages/", "g1-reads.example.com") == "reads"


def test_a_wrong_path_prefix_is_not_rescued_by_the_host(configured):
    """Addressing a profile that does not exist fails closed, even when the
    Host names a real one."""
    assert profiles.resolve("/nosuch/mcp",
                            "g1-reads.example.com") is profiles.UNKNOWN


def test_neither_signal_is_the_full_surface(configured):
    assert profiles.resolve("/mcp", "g1.example.com") is None


def test_unknown_profile_fails_closed(configured, on_profile):
    on_profile(profiles.UNKNOWN)
    assert not profiles.profile_allows("toy__get_status")


def test_no_profile_is_the_full_surface(configured, on_profile):
    on_profile(None)
    assert profiles.profile_allows("toy__delete_volume")


# --------------------------------------------------------------------------- #
# Selectors                                                                    #
# --------------------------------------------------------------------------- #

def test_upstream_selector_takes_the_whole_mcp(on_profile):
    on_profile("all_toy")
    assert profiles.profile_allows("toy__get_status")
    assert profiles.profile_allows("toy__delete_volume")
    assert not profiles.profile_allows("other__anything")


def test_tool_selector_takes_a_subset_of_one_mcp(on_profile):
    on_profile("reads")
    assert profiles.profile_allows(TOY_READS)
    assert not profiles.profile_allows("toy__delete_volume")


def test_tool_selector_supports_fnmatch(monkeypatch, on_profile):
    monkeypatch.setattr(profiles, "PROFILES",
                        profiles._build({"globbed": {"tools": ["toy__get_*"]}}))
    on_profile("globbed")
    assert profiles.profile_allows("toy__get_status")
    assert not profiles.profile_allows("toy__restart_service")


def test_tag_selector_reads_the_live_policy(engine, on_profile):
    """tags resolve against the CURRENT policy, so a reload applies without a
    restart. The test policy defines no 'safe' tag -> selects nothing."""
    on_profile("tagged")
    assert not profiles.profile_allows("toy__get_status")
    engine.policy.tags["safe"] = ["toy__get_status"]
    assert profiles.profile_allows("toy__get_status")
    assert not profiles.profile_allows("toy__delete_volume")


def test_a_tag_can_name_a_WHOLE_upstream_by_glob(engine, monkeypatch,
                                                  on_profile):
    """Tag members are fnmatch patterns over canonical names, so "svcA__*"
    tags an entire MCP server — the policy-side equivalent of the profile's
    `upstreams` selector, and reusable by rules/steps too."""
    engine.policy.tags["all_toy"] = ["toy__*"]
    monkeypatch.setattr(profiles, "PROFILES",
                        profiles._build({"p": {"tags": ["all_toy"]}}))
    on_profile("p")
    assert profiles.profile_allows("toy__get_status")
    assert profiles.profile_allows("toy__delete_volume")
    assert not profiles.profile_allows("other__tool")


def test_a_tag_can_mix_a_whole_upstream_and_single_tools(engine, monkeypatch,
                                                        on_profile):
    engine.policy.tags["mixed"] = ["toy__*", "other__just_this"]
    monkeypatch.setattr(profiles, "PROFILES",
                        profiles._build({"p": {"tags": ["mixed"]}}))
    on_profile("p")
    assert profiles.profile_allows("toy__restart_service")
    assert profiles.profile_allows("other__just_this")
    assert not profiles.profile_allows("other__something_else")


def test_selectors_union(engine, monkeypatch, on_profile):
    """upstreams + tools + tags are OR'd — a profile is the union."""
    engine.policy.tags["extra"] = ["third__*"]
    monkeypatch.setattr(profiles, "PROFILES", profiles._build({
        "p": {"upstreams": ["toy"], "tools": ["other__one"], "tags": ["extra"]},
    }))
    on_profile("p")
    assert profiles.profile_allows("toy__delete_volume")   # via upstreams
    assert profiles.profile_allows("other__one")           # via tools
    assert profiles.profile_allows("third__anything")      # via tags
    assert not profiles.profile_allows("other__two")


def test_an_unknown_tag_reference_selects_nothing(engine, monkeypatch,
                                                  on_profile):
    """A typo'd tag must never widen the surface — it contributes no
    patterns rather than matching everything."""
    monkeypatch.setattr(profiles, "PROFILES",
                        profiles._build({"p": {"tags": ["no_such_tag"]}}))
    on_profile("p")
    assert not profiles.profile_allows("toy__get_status")


def test_stratigate_own_tools_are_never_restricted(on_profile):
    """Profiles carve the UPSTREAM surface; the session loop must keep working
    on every connection."""
    on_profile("reads")
    assert profiles.profile_allows(None)


# --------------------------------------------------------------------------- #
# Config validation                                                            #
# --------------------------------------------------------------------------- #

def test_reserved_names_are_rejected():
    # `root` joins them in Epic K: it names the subgateway served at "/",
    # so a profile of that name would either shadow it or invent a second
    # URL for the same profile.
    for name in ("mcp", "sse", "admin", "healthz", "root"):
        with pytest.raises(ValueError, match="reserved"):
            profiles._build({name: {"upstreams": ["toy"]}})


def test_a_profile_selecting_nothing_is_rejected():
    with pytest.raises(ValueError, match="selects nothing"):
        profiles._build({"empty": {}})


def test_unknown_key_is_rejected():
    with pytest.raises(ValueError, match="unknown key"):
        profiles._build({"x": {"upstream": ["toy"]}})   # typo: missing 's'


# --------------------------------------------------------------------------- #
# The lazy dispatcher — the path a middleware-only profile would miss          #
# --------------------------------------------------------------------------- #

async def _found(client) -> set[str]:
    return {e["name"] for e in unwrap(
        await client.call_tool("find_tools", {"query": "", "limit": 50}))}


async def test_find_tools_hides_out_of_profile_tools(engine, toy_handle,
                                                     configured):
    async with _connect_as("reads") as c:
        assert await _found(c) == {TOY_READS}


async def test_find_tools_unfiltered_without_a_profile(engine, toy_handle,
                                                       configured):
    async with _connect_as(None) as c:
        names = await _found(c)
    assert TOY_READS in names and "toy__restart_service" in names


async def test_call_tool_refuses_an_out_of_profile_tool(engine, toy_handle,
                                                        configured):
    """The exact leak: the LLM naming a tool outside its surface as a STRING
    argument to call_tool, bypassing the advertised list entirely."""
    async with _connect_as("reads") as c:
        with pytest.raises(ToolError, match="Unknown tool"):
            await c.call_tool("call_tool",
                              {"name": "toy__restart_service",
                               "args": {"service": "db"}})


async def test_call_tool_still_reaches_an_in_profile_tool(engine, toy_handle,
                                                          configured):
    """An in-profile GATED tool is refused for the usual reason (no active
    execution) — proving the profile let it through to the gate."""
    async with _connect_as("reads") as c:
        with pytest.raises(ToolError, match="NO_EXECUTION"):
            await c.call_tool("call_tool",
                              {"name": TOY_READS, "args": {"service": "db"}})


async def test_describe_tool_does_not_disclose_other_profiles(engine, toy_handle,
                                                              configured):
    async with _connect_as("reads") as c:
        with pytest.raises(ToolError, match="Unknown tool"):
            await c.call_tool("describe_tool",
                              {"name": "toy__restart_service"})
        # ...but the in-profile one still describes fine
        described = unwrap(await c.call_tool("describe_tool",
                                             {"name": TOY_READS}))
        assert described["name"] == TOY_READS


async def test_unknown_name_error_does_not_enumerate_other_profiles(
        engine, toy_handle, configured):
    """The 'did you mean' list is itself a listing — it must respect the
    profile too."""
    async with _connect_as("reads") as c:
        with pytest.raises(ToolError) as excinfo:
            await c.call_tool("call_tool", {"name": "no_such_tool"})
    assert "toy__restart_service" not in str(excinfo.value)


# --------------------------------------------------------------------------- #
# The advertised (mounted-proxy) path                                          #
# --------------------------------------------------------------------------- #

@pytest_asyncio.fixture
async def passthrough_handle(toy_mcp):
    async with Client(toy_mcp) as probe:
        tools = await probe.list_tools()
    handle = upstreams.UpstreamHandle(name="toy", client=Client(toy_mcp),
                                      tools=tools, mode="passthrough")
    upstreams.PASSTHROUGH_HANDLES.append(handle)
    yield handle
    upstreams.PASSTHROUGH_HANDLES.remove(handle)


async def test_call_tool_fallback_respects_the_profile(engine,
                                                       passthrough_handle,
                                                       configured):
    """call_tool also reaches PASSTHROUGH upstreams as a fallback — that route
    is profile-checked as well."""
    async with _connect_as("reads") as c:
        with pytest.raises(ToolError, match="Unknown tool"):
            await c.call_tool("call_tool",
                              {"name": "toy__restart_service",
                               "args": {"service": "db"}})


async def test_advertised_list_respects_the_profile(engine, passthrough_handle,
                                                    configured, toy_mcp):
    """The advertised (mounted-proxy) path filters too — this is the half a
    naive implementation gets right."""
    from fastmcp.server import create_proxy

    app_mcp.mount(create_proxy(Client(toy_mcp), name="toy"), namespace="toy_")
    async with _connect_as("reads") as c:
        names = {t.name for t in await c.list_tools()}
    assert "toy__get_status" in names
    assert "toy__restart_service" not in names


# --------------------------------------------------------------------------- #
# Epic K / K6: the control plane delivers profiles as a FILE (profiles.json in
# the gate's ConfigMap), on the same chain as the policy itself.
# --------------------------------------------------------------------------- #

def test_profiles_file_env_is_a_config_source(monkeypatch, tmp_path):
    f = tmp_path / "profiles.json"
    f.write_text('{"ops": {"upstreams": ["toy"], "policy": "/x/ops.yaml"}}')
    monkeypatch.delenv("STRATIGATE_PROFILES", raising=False)
    monkeypatch.setenv("STRATIGATE_PROFILES_FILE", str(f))
    built = profiles._build(profiles._load_config())
    assert set(built) == {"ops"}
    assert built["ops"].policy == "/x/ops.yaml"


def test_inline_env_wins_over_the_file(monkeypatch, tmp_path):
    f = tmp_path / "profiles.json"
    f.write_text('{"from_file": {"upstreams": ["toy"]}}')
    monkeypatch.setenv("STRATIGATE_PROFILES", '{"inline": {"upstreams": ["toy"]}}')
    monkeypatch.setenv("STRATIGATE_PROFILES_FILE", str(f))
    assert set(profiles._build(profiles._load_config())) == {"inline"}


def test_a_missing_or_empty_profiles_file_means_no_profiles(monkeypatch, tmp_path):
    """Fail closed as 'root only', never as an error: a mount that is not
    there yet must not crash the pod, and must not widen anything."""
    monkeypatch.delenv("STRATIGATE_PROFILES", raising=False)
    monkeypatch.setenv("STRATIGATE_PROFILES_FILE", str(tmp_path / "nope.json"))
    assert profiles._build(profiles._load_config()) == {}
    empty = tmp_path / "empty.json"
    empty.write_text("")
    monkeypatch.setenv("STRATIGATE_PROFILES_FILE", str(empty))
    assert profiles._build(profiles._load_config()) == {}
    empty.write_text("{}")
    assert profiles._build(profiles._load_config()) == {}


def test_profile_credential_config_is_validated(tmp_path):
    """K4: `auth_token_file` (the Secret-mount shape) or inline
    `auth_tokens`; malformed values are refused at build, not discovered as
    an open profile at request time."""
    built = profiles._build({
        "ops": {"upstreams": ["toy"], "auth_tokens": [" a ", "b"]},
        "reads": {"upstreams": ["toy"], "auth_token_file": "/run/secret/reads"},
        "plain": {"upstreams": ["toy"]},
    })
    assert built["ops"].auth_tokens == ["a", "b"]
    assert built["ops"].credential_scoped is True
    assert built["reads"].auth_token_file == "/run/secret/reads"
    assert built["reads"].credential_scoped is True
    assert built["plain"].credential_scoped is False
    import pytest as _pytest
    with _pytest.raises(ValueError, match="auth_tokens"):
        profiles._build({"x": {"upstreams": ["toy"], "auth_tokens": "not-a-list"}})
    with _pytest.raises(ValueError, match="auth_tokens"):
        profiles._build({"x": {"upstreams": ["toy"], "auth_tokens": ["", "ok"]}})
    with _pytest.raises(ValueError, match="auth_token_file"):
        profiles._build({"x": {"upstreams": ["toy"], "auth_token_file": 3}})
