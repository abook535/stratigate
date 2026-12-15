"""The administrative event log (admin.log).

Two things are being pinned here, and they are different in kind.

The FORMAT is a product decision: administrative events are for a person
scanning for a change, so each one is a visual block — a banner line, a
timestamped event name, aligned fields, and a blank line after — rather than
one dense line among thousands of probe requests.

The BEHAVIOUR is a safety decision: this log records who connected, what
policy arrived, and what was refused. An event must never be lost because the
file could not be opened, and an unwritable log must never take the gate down.
"""

import adminlog
import enrollment
import policy as policy_mod


def test_an_event_is_a_block_not_a_line():
    out = adminlog.format_event("cp.connected", {
        "control_plane": "https://cp.test", "gate": "gt-abc"})

    lines = out.split("\n")
    assert lines[0] == "*" * 72              # unmistakable against the noise
    assert "cp.connected" in lines[1]
    assert "  control_plane  https://cp.test" in out
    # …and one blank line separating it from whatever comes next.
    assert out.endswith("\n\n")


def test_fields_are_aligned_so_a_column_can_be_scanned():
    out = adminlog.format_event("policy.applied", {
        "profile": "root", "content_sha256": "abc123"})
    body = [l for l in out.split("\n") if l.startswith("  ")]
    # Both values start in the same column, whatever the key lengths.
    assert len({line.index(line.strip().split()[1]) for line in body}) == 1


def test_empty_fields_are_dropped_rather_than_printed_blank():
    """An absent field is noise, not information."""
    out = adminlog.format_event("cp.connected", {
        "gate": "gt-abc", "instance": "", "detail": None})
    assert "gate" in out
    assert "instance" not in out and "detail" not in out


def test_events_append_rather_than_replace(tmp_path, monkeypatch):
    log = tmp_path / "admin.log"
    monkeypatch.setenv(adminlog.ADMIN_LOG_ENV, str(log))

    adminlog.record("cp.connected", gate="gt-abc")
    adminlog.record("policy.applied", version="1.0.0")

    text = log.read_text()
    assert text.count(adminlog.BANNER) == 2
    assert "cp.connected" in text and "policy.applied" in text
    # Blocks stay separated when they accumulate.
    assert "\n\n" + adminlog.BANNER in text


def test_an_unwritable_log_falls_back_instead_of_losing_the_event(
        tmp_path, monkeypatch, capsys):
    """A silent audit log is worse than an ugly one — and "the log could not
    be written" is itself something the operator needs to see."""
    monkeypatch.setenv(adminlog.ADMIN_LOG_ENV,
                       str(tmp_path / "nope" / "admin.log"))

    adminlog.record("cp.refused", gate="gt-abc", detail="bad credential")

    err = capsys.readouterr().err
    assert "cp.refused" in err and "bad credential" in err
    assert "unwritable" in err


def test_an_unwritable_log_never_raises(tmp_path, monkeypatch):
    monkeypatch.setenv(adminlog.ADMIN_LOG_ENV, str(tmp_path))   # a directory
    adminlog.record("cp.connected", gate="gt-abc")               # must not raise


def test_it_defaults_beside_the_policy_cache(monkeypatch, tmp_path):
    """Same durability question as the pull cache and the identity file, so
    the same place — and the same env override for a read-only container."""
    monkeypatch.delenv(adminlog.ADMIN_LOG_ENV, raising=False)
    monkeypatch.setenv("STRATIGATE_POLICY_CACHE", str(tmp_path / "cache.yaml"))
    assert adminlog.log_path() == tmp_path / "admin.log"


# ------------------------------------------------- the events that matter ----

def test_connecting_to_a_control_plane_is_recorded(tmp_path, monkeypatch):
    """(A) The moment this process became remotely governable."""
    log = tmp_path / "admin.log"
    monkeypatch.setenv(adminlog.ADMIN_LOG_ENV, str(log))

    class _Client:
        base = "https://cp.test"
        gate_id = "gt-abc"

        def register(self, *a, **kw):
            return {}

    state = enrollment.PullState("i-1")
    enrollment._ensure_registered(_Client(), state)

    text = log.read_text()
    assert "cp.connected" in text
    assert "https://cp.test" in text and "gt-abc" in text and "i-1" in text
