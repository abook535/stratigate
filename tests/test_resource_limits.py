"""Sessions without end, and a readiness check that reads them all
(security review 2026-12-08, finding 27g).

Two things were done: the store's probe costs the same however much is
recorded, and one gate has a limit on how many sessions are open at once.
Not done, by decision: closed sessions and their calls are still kept, in
memory and in the store, until the gateway restarts.
"""

import json

import pytest
from fastmcp.exceptions import ToolError

import gateway
from conftest import policy_version, unwrap


async def _open(client, version, n=0) -> str:
    out = unwrap(await client.call_tool("open_session", {
        "goal": f"goal {n}", "reason": "r", "policy_version": version}))
    return out["gate_session_id"]


async def _refusal(client, version) -> dict:
    with pytest.raises(ToolError) as caught:
        await _open(client, version)
    return json.loads(str(caught.value))


# ---- how many sessions may be open ---------------------------------------------

async def test_open_session_is_refused_at_the_limit(client, engine, monkeypatch):
    monkeypatch.setenv("STRATIGATE_MAX_OPEN_SESSIONS", "3")
    version = await policy_version(client)
    for n in range(3):
        await _open(client, version, n)
    refusal = await _refusal(client, version)
    assert refusal["stratigate_refusal"] == "SESSION_LIMIT"
    assert (refusal["open_sessions"], refusal["limit"]) == (3, 3)
    assert "close_session" in refusal["recovery"]
    assert "retry" in refusal["recovery"]
    assert engine.open_sessions() == 3          # nothing was opened


async def test_closing_a_session_frees_a_place(client, engine, monkeypatch):
    monkeypatch.setenv("STRATIGATE_MAX_OPEN_SESSIONS", "2")
    version = await policy_version(client)
    first = await _open(client, version, 1)
    await _open(client, version, 2)
    assert (await _refusal(client, version))["stratigate_refusal"] == "SESSION_LIMIT"
    await client.call_tool("close_session", {"gate_session_id": first,
                                             "reason": "done"})
    await _open(client, version, 3)
    assert engine.open_sessions() == 2
    assert (await _refusal(client, version))["stratigate_refusal"] == "SESSION_LIMIT"


async def test_a_refused_open_session_is_not_counted(client, engine, monkeypatch):
    """A wrong policy version is refused by the engine and opens nothing."""
    monkeypatch.setenv("STRATIGATE_MAX_OPEN_SESSIONS", "1")
    for _ in range(3):
        with pytest.raises(ToolError, match="POLICY_STALE"):
            await _open(client, "pv-wrong")
    assert engine.open_sessions() == 0
    await _open(client, await policy_version(client))


async def test_zero_means_no_limit(client, engine, monkeypatch):
    monkeypatch.setenv("STRATIGATE_MAX_OPEN_SESSIONS", "0")
    version = await policy_version(client)
    for n in range(12):
        await _open(client, version, n)
    assert engine.open_sessions() == 12


def test_the_default_and_what_a_bad_value_means(monkeypatch, capsys):
    monkeypatch.delenv("STRATIGATE_MAX_OPEN_SESSIONS", raising=False)
    assert gateway.max_open_sessions() == 200
    for value, limit in (("", 200), ("  ", 200), ("50", 50), (" 7 ", 7), ("0", 0)):
        monkeypatch.setenv("STRATIGATE_MAX_OPEN_SESSIONS", value)
        assert gateway.max_open_sessions() == limit
    assert capsys.readouterr().err == ""
    # a mistake is never read as "no limit"
    for value in ("none", "unlimited", "-1", "1.5", "ten"):
        monkeypatch.setenv("STRATIGATE_MAX_OPEN_SESSIONS", value)
        assert gateway.max_open_sessions() == 200
        assert "is not a whole number" in capsys.readouterr().err


def test_the_refusal_is_in_the_gateway_s_catalogue():
    from gwrefusals import GATEWAY_REFUSALS
    assert "SESSION_LIMIT" in GATEWAY_REFUSALS


# ---- the probe behind /readyz ---------------------------------------------------

async def test_the_probe_reads_no_records(client, engine, monkeypatch):
    """It used to load and parse every session of the run, each time
    readiness was polled."""
    version = await policy_version(client)
    for n in range(5):
        await _open(client, version, n)

    def must_not(*a, **kw):
        raise AssertionError("the probe read the records")

    for name in ("fetch_sessions", "fetch_executions", "fetch_calls",
                 "fetch_policy_versions", "_docs"):
        monkeypatch.setattr(engine.store, name, must_not)
    engine.probe_store()


def test_the_probe_asks_one_fixed_question(engine):
    asked = []
    engine.store._conn.set_trace_callback(asked.append)
    try:
        engine.probe_store()
    finally:
        engine.store._conn.set_trace_callback(None)
    assert asked == ["SELECT 1"]


def test_the_probe_still_raises_when_the_store_will_not_answer(engine):
    engine.store._conn.close()
    with pytest.raises(Exception):
        engine.probe_store()
