"""Stratigate's environment variables choose the store the gateway runs with."""

import store as store_mod


def test_dev_mode_uses_in_memory_store(monkeypatch, tmp_path):
    monkeypatch.setenv("STRATIGATE_DEV", "1")
    store = store_mod.make_store()
    assert store.path == ":memory:"
    store.save_session({"id": "s1", "goal": "goal", "status": "open"})
    assert store.fetch_sessions()[0]["id"] == "s1"
    store.close()
    monkeypatch.delenv("STRATIGATE_DEV")
    monkeypatch.setenv("STRATIGATE_DB", str(tmp_path / "real.db"))
    durable = store_mod.make_store()
    assert durable.path.endswith("real.db")
    durable.close()
