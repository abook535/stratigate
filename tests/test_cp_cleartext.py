"""The control-plane address must be protected (security review 2026-12-08,
finding 10).

Over plain http to another machine the join and enrolment credentials cross
the network in clear, and whoever can change the traffic can hand the
gateway any policy: the hash a policy is checked against comes over the same
connection. That is refused unless STRATIGATE_CP_INSECURE=1 says the
connection is protected some other way.
"""

import httpx
import pytest

import cpclient
import enrollment
import netguard
from cpclient import ControlPlaneClient, CPError

PLAIN = ["http://cp.internal:8090", "http://10.0.0.5:8090",
         "http://stratigate-controlplane.stratigate-system.svc:8090",
         "http://0.0.0.0:8090", "http://localhost.evil.test",
         "http://127.0.0.1.evil.test", "cp.internal:8090", "ftp://cp.internal"]
SAFE = ["https://cp.example.com", "https://10.0.0.5:8443",
        "http://localhost:8090", "http://127.0.0.1:8090", "http://[::1]:8090"]


class Seen:
    """A control plane that records every request it is sent."""

    def __init__(self):
        self.requests: list[httpx.Request] = []

    def transport(self) -> httpx.MockTransport:
        def handle(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            return httpx.Response(200, json={
                "gate_id": "gt-1", "credential": "sge_x", "joined": True,
                "policy": None, "version": None})
        return httpx.MockTransport(handle)


@pytest.fixture(autouse=True)
def _no_override(monkeypatch):
    monkeypatch.delenv(cpclient.INSECURE_ENV, raising=False)


@pytest.mark.parametrize("url", PLAIN)
def test_which_addresses_are_refused(url):
    assert netguard.cleartext_to_another_machine(url)
    problem = cpclient.cleartext_problem(url)
    assert "is not https and is not this machine" in problem
    assert cpclient.INSECURE_ENV in problem


@pytest.mark.parametrize("url", SAFE)
def test_which_addresses_are_used_as_they_are(url):
    assert cpclient.cleartext_problem(url) is None


@pytest.mark.parametrize("url", PLAIN[:4])
def test_joining_sends_nothing_over_plain_http(url):
    cp = Seen()
    with pytest.raises(CPError) as caught:
        cpclient.join(url, "sgj_secret", gate_key="k", transport=cp.transport())
    assert caught.value.code == "CP_CLEARTEXT"
    assert cp.requests == []                    # the join credential stayed here


@pytest.mark.parametrize("url", PLAIN[:4])
def test_an_enrolled_gate_sends_nothing_over_plain_http(url):
    cp = Seen()
    client = ControlPlaneClient(url, "gt-1", auth_token="sge_secret",
                                transport=cp.transport())
    for call in (lambda: client._request("GET", "policy"),
                 lambda: client._request("POST", "policy/ack", json={})):
        with pytest.raises(CPError) as caught:
            call()
        assert caught.value.code == "CP_CLEARTEXT"
    assert cp.requests == []


@pytest.mark.parametrize("url", SAFE)
def test_a_protected_address_is_called_as_before(url):
    cp = Seen()
    cpclient.join(url, "sgj_secret", gate_key="k", transport=cp.transport())
    ControlPlaneClient(url, "gt-1", auth_token="sge_secret",
                       transport=cp.transport())._request("GET", "policy")
    assert [r.headers["authorization"] for r in cp.requests] == [
        "Bearer sgj_secret", "Bearer sge_secret"]


def test_the_puller_does_not_start_and_says_why(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("STRATIGATE_CP_URL", "http://cp.internal:8090")
    monkeypatch.setenv(enrollment.IDENTITY_ENV, str(tmp_path / "id.json"))
    monkeypatch.setenv(enrollment.JOIN_TOKEN_ENV, "sgj_secret")
    cp = Seen()
    assert enrollment.start_puller(transport=cp.transport()) is None
    err = capsys.readouterr().err
    assert "NOT enrolling" in err and "is not https" in err
    assert "sgj_secret" not in err
    assert cp.requests == []
    # still a managed gateway: it does not fall back to serving ungated
    assert enrollment.configured() is True
    assert "is not https" in (enrollment.status().get("last_error") or "")


@pytest.mark.parametrize("value,allowed", [("1", True), ("true", True),
                                           ("0", False), ("false", False),
                                           ("", False), ("off", False)])
def test_the_override(monkeypatch, value, allowed):
    monkeypatch.setenv(cpclient.INSECURE_ENV, value)
    assert (cpclient.cleartext_problem("http://cp.internal:8090") is None) is allowed


def test_with_the_override_it_goes_ahead_and_warns(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv(cpclient.INSECURE_ENV, "1")
    cp = Seen()
    cpclient.join("http://cp.internal:8090", "sgj_secret", gate_key="k",
                  transport=cp.transport())
    assert len(cp.requests) == 1

    monkeypatch.setenv("STRATIGATE_CP_URL", "http://cp.internal:8090")
    monkeypatch.setenv(enrollment.IDENTITY_ENV, str(tmp_path / "id.json"))
    monkeypatch.setenv("STRATIGATE_CP_POLL", "3600")
    thread = enrollment.start_puller(transport=cp.transport())
    assert thread is not None
    err = capsys.readouterr().err
    assert "WARNING: talking to the control plane" in err and "plain http" in err


def test_no_warning_for_a_protected_address(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("STRATIGATE_CP_URL", "https://cp.example.com")
    monkeypatch.setenv(enrollment.IDENTITY_ENV, str(tmp_path / "id.json"))
    monkeypatch.setenv("STRATIGATE_CP_POLL", "3600")
    assert enrollment.start_puller(transport=Seen().transport()) is not None
    assert "WARNING" not in capsys.readouterr().err
