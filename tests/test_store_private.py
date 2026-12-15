"""The call record is an audit log of real values, so its file is private
(security review 2026-12-08, finding 4)."""

import os
import stat

from store import Store


def _mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def test_a_new_database_file_is_readable_by_its_owner_only(tmp_path):
    path = tmp_path / "gate.db"
    old = os.umask(0o000)                 # the loosest umask changes nothing
    try:
        store = Store(path)
    finally:
        os.umask(old)
    try:
        assert _mode(path) == 0o600
        for extra in ("-wal", "-shm"):    # SQLite's side files follow it
            side = tmp_path / ("gate.db" + extra)
            if side.exists():
                assert _mode(side) == 0o600
    finally:
        store.close()


def test_a_database_left_readable_by_others_is_made_private_when_opened(tmp_path):
    path = tmp_path / "gate.db"
    Store(path).close()
    os.chmod(path, 0o644)
    store = Store(path)
    try:
        assert _mode(path) == 0o600
    finally:
        store.close()


def test_an_in_memory_database_has_no_file_to_protect():
    Store(":memory:").close()


def test_a_file_that_cannot_be_made_private_is_used_and_reported(
        tmp_path, monkeypatch, capsys):
    path = tmp_path / "gate.db"
    Store(path).close()
    os.chmod(path, 0o644)

    def refuse(*_a, **_k):
        raise PermissionError("not yours")
    monkeypatch.setattr(os, "chmod", refuse)
    store = Store(path)
    try:
        assert "could not be made private" in capsys.readouterr().err
    finally:
        store.close()
