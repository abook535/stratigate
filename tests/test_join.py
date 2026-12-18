"""Self-enrollment: a gateway pointed at a control plane creates itself there
(ROADMAP M3).

The gate arrives holding only a TENANT join credential — it cannot hold a
gate-scoped one, because the gate does not exist yet — and the control plane
answers with the identity it minted plus that gate's own `sge_…`. Everything
afterwards uses the second credential and never touches the first.

The properties pinned here are the ones that bite in production rather than in
a demo: a re-join must be recognised (or a restarting pod grows a phantom gate
on every boot), a control plane that is down must cost a retry rather than a
boot, a credential must not be readable by other users on the host, and a gate
re-pointed at a different control plane must not present the old one's
credential to it.
"""

import json
import os

import httpx
import pytest

import cpclient
import enrollment


class FakeJoinCP:
    """A control plane that accepts one join credential."""

    def __init__(self, credential="sgj_good"):
        self.credential = credential
        self.calls: list[dict] = []
        self.known: dict[str, str] = {}      # gate_key -> gate_id
        self.fail_status: int | None = None
        self.unreachable = False

    def transport(self) -> httpx.MockTransport:
        def handle(request: httpx.Request) -> httpx.Response:
            if self.unreachable:
                raise httpx.ConnectError("no route to host")
            body = json.loads(request.content)
            self.calls.append(
                {**body, "auth": request.headers.get("authorization", "")})
            if self.fail_status:
                return httpx.Response(
                    self.fail_status,
                    json={"detail": {"code": "JOIN_DENIED",
                                     "message": "join credential not accepted"}})
            if request.headers.get("authorization") != f"Bearer {self.credential}":
                return httpx.Response(
                    401, json={"detail": {"code": "JOIN_DENIED",
                                          "message": "not accepted"}})
            key = body["gate_key"]
            is_new = key not in self.known
            if is_new:
                self.known[key] = f"gt-{len(self.known) + 1}"
            return httpx.Response(200, json={
                "gate_id": self.known[key], "tenant_id": "tn-1",
                "name": body.get("name") or "gateway", "state": "unadopted",
                "credential": f"sge_for_{self.known[key]}", "joined": is_new,
                "poll_interval": 30})
        return httpx.MockTransport(handle)


@pytest.fixture
def cp():
    return FakeJoinCP()


@pytest.fixture
def env(monkeypatch, tmp_path):
    """A gate pointed at a control plane, holding a join credential, with its
    identity file somewhere the test owns."""
    monkeypatch.setenv("STRATIGATE_CP_URL", "https://cp.test")
    monkeypatch.setenv(enrollment.IDENTITY_ENV, str(tmp_path / "id.json"))
    monkeypatch.setenv(enrollment.JOIN_TOKEN_ENV, "sgj_good")
    monkeypatch.delenv(enrollment.GATE_ID_ENV, raising=False)
    monkeypatch.delenv(enrollment.ENROLL_TOKEN_ENV, raising=False)
    monkeypatch.delenv(enrollment.GATE_KEY_ENV, raising=False)
    return tmp_path / "id.json"


# ------------------------------------------------------------- joining ----

def test_a_gateway_pointed_at_a_control_plane_creates_itself(env, cp, capsys):
    client = enrollment.build_client(join=True, transport=cp.transport())

    assert client is not None
    assert client.gate_id == "gt-1"
    # From here on it authenticates as ITSELF — the join credential is done.
    assert client._headers() == {"Authorization": "Bearer sge_for_gt-1"}
    assert cp.calls[0]["auth"] == "Bearer sgj_good"

    # An unadopted gate serves nothing, and says so where an operator looks.
    err = capsys.readouterr().err
    assert "UNADOPTED" in err


def test_the_assignment_is_persisted_and_reused_without_re_joining(env, cp):
    """A restart must NOT be a second join: the control plane would be within
    its rights to treat that as a new gate."""
    enrollment.build_client(join=True, transport=cp.transport())
    assert len(cp.calls) == 1

    again = enrollment.build_client(transport=cp.transport())
    assert again.gate_id == "gt-1"
    assert again._headers() == {"Authorization": "Bearer sge_for_gt-1"}
    assert len(cp.calls) == 1            # no second join


def test_a_lost_identity_re_joins_under_the_same_key(env, cp, monkeypatch):
    """The phantom-gate failure mode. A pod on ephemeral storage loses the
    identity file; with an operator-set gate key the control plane recognises
    it as the SAME gate instead of growing a new one on every restart."""
    monkeypatch.setenv(enrollment.GATE_KEY_ENV, "prod-gateway-1")
    enrollment.build_client(join=True, transport=cp.transport())
    os.unlink(env)                                   # storage thrown away

    client = enrollment.build_client(join=True, transport=cp.transport())

    assert client.gate_id == "gt-1"                  # same gate, not gt-2
    assert cp.known == {"prod-gateway-1": "gt-1"}
    assert [c["gate_key"] for c in cp.calls] == ["prod-gateway-1"] * 2


def test_a_generated_key_is_kept_so_it_survives_a_restart(env, cp):
    enrollment.build_client(join=True, transport=cp.transport())
    stored = json.loads(env.read_text())
    assert stored["gate_key"].startswith("k-")
    assert stored["gate_id"] == "gt-1"
    assert stored["control_plane"] == "https://cp.test"


def test_the_identity_file_is_not_world_readable(env, cp):
    """It holds a credential."""
    enrollment.build_client(join=True, transport=cp.transport())
    assert oct(env.stat().st_mode)[-3:] == "600"


def test_an_operator_supplied_name_is_offered_to_the_control_plane(
        env, cp, monkeypatch):
    monkeypatch.setenv("STRATIGATE_GATE_NAME", "checkout-gw")
    enrollment.build_client(join=True, transport=cp.transport())
    assert cp.calls[0]["name"] == "checkout-gw"


# ------------------------------------------------------------- refusals ----

def test_a_control_plane_that_is_down_costs_a_retry_not_a_boot(env, cp, capsys):
    cp.unreachable = True
    assert enrollment.build_client(join=True, transport=cp.transport()) is None
    assert "could not join" in capsys.readouterr().err
    # Still a pull-mode gate: `/readyz` reports unready, it does not run open.
    assert enrollment.configured() is True


def test_a_refused_join_does_not_persist_anything(env, cp):
    """Nothing half-written: the next boot must retry cleanly rather than
    read back an identity it never actually got."""
    cp.fail_status = 401
    assert enrollment.build_client(join=True, transport=cp.transport()) is None
    assert not env.exists()


def test_a_wrong_join_credential_is_refused(env, cp, monkeypatch):
    monkeypatch.setenv(enrollment.JOIN_TOKEN_ENV, "sgj_wrong")
    assert enrollment.build_client(join=True, transport=cp.transport()) is None


def test_an_identity_from_another_control_plane_is_not_presented(
        env, cp, monkeypatch):
    """Re-pointing a gate at a different control plane must not send the old
    one's credential to the new one — it would leak a credential to a party
    that has no business holding it, and could not work anyway."""
    enrollment.build_client(join=True, transport=cp.transport())
    monkeypatch.setenv("STRATIGATE_CP_URL", "https://other.test")

    assert enrollment.build_client(transport=cp.transport()) is None

    fresh = enrollment.build_client(join=True, transport=cp.transport())
    assert fresh is not None and fresh.base == "https://other.test"
    assert json.loads(env.read_text())["control_plane"] == "https://other.test"


def test_a_corrupt_identity_file_costs_a_re_join_not_a_boot(env, cp):
    env.write_text("{not json")
    assert enrollment.load_identity() == {}
    assert enrollment.build_client(join=True,
                                   transport=cp.transport()) is not None


# --------------------------------------------------- credentials on disk ----

def test_credentials_can_come_from_mounted_files(monkeypatch, tmp_path, cp):
    """A k8s Secret is a file, not an env var — and a file beats an env var
    so a rotation can land without rewriting the pod spec."""
    token = tmp_path / "join-token"
    token.write_text("sgj_good\n")                   # trailing newline on purpose
    monkeypatch.setenv("STRATIGATE_CP_URL", "https://cp.test")
    monkeypatch.setenv(enrollment.IDENTITY_ENV, str(tmp_path / "id.json"))
    monkeypatch.setenv(enrollment.JOIN_TOKEN_FILE_ENV, str(token))
    monkeypatch.setenv(enrollment.JOIN_TOKEN_ENV, "sgj_ignored")
    monkeypatch.delenv(enrollment.GATE_ID_ENV, raising=False)
    monkeypatch.delenv(enrollment.GATE_KEY_ENV, raising=False)

    assert enrollment.build_client(join=True,
                                   transport=cp.transport()) is not None
    assert cp.calls[0]["auth"] == "Bearer sgj_good"


def test_join_reports_what_the_control_plane_said(cp):
    """The transport-level call, straight: this is the one request a gateway
    makes before it has any identity at all."""
    answer = cpclient.join("https://cp.test/", "sgj_good", gate_key="k1",
                           name="edge", transport=cp.transport())
    assert answer["gate_id"] == "gt-1" and answer["joined"] is True
    assert answer["credential"] == "sge_for_gt-1"

    with pytest.raises(cpclient.CPError) as exc:
        cpclient.join("https://cp.test", "sgj_bad", gate_key="k2",
                      transport=cp.transport())
    assert exc.value.code == "JOIN_DENIED" and exc.value.status == 401


# ------------------------------------------------ M4: credential rotation ----

def test_a_rotated_credential_is_picked_up_without_a_restart(monkeypatch,
                                                             tmp_path, cp):
    """Found LIVE, not in tests. The client used to capture the credential at
    construction, so rotating a gate's Secret left the running gate presenting
    the old one — every call 401'd, and `check_once` maps errors to
    "unreachable", so it happened in complete silence. The gate looked dead to
    the control plane and perfectly healthy to everyone else, until somebody
    restarted the pod.

    A mounted Secret changes in place, so the token has to be read per call.
    """
    token_file = tmp_path / "enroll-token"
    token_file.write_text("sge_first\n")
    monkeypatch.setenv("STRATIGATE_CP_URL", "https://cp.test")
    monkeypatch.setenv(enrollment.IDENTITY_ENV, str(tmp_path / "id.json"))
    monkeypatch.setenv(enrollment.GATE_ID_ENV, "gt-abc")
    monkeypatch.setenv(enrollment.ENROLL_TOKEN_FILE_ENV, str(token_file))

    client = enrollment.build_client()
    assert client._headers() == {"Authorization": "Bearer sge_first"}

    token_file.write_text("sge_rotated\n")          # the Secret is replaced

    assert client._headers() == {"Authorization": "Bearer sge_rotated"}


def test_a_refusal_is_reported_not_swallowed(monkeypatch, capsys, tmp_path):
    """Being REFUSED is not the same as being unable to reach it, and it does
    not fix itself. Silence is what turned a rotated credential into a gate
    that read as dead for hours."""
    import cpclient as cpc

    def refuse(request):
        return httpx.Response(401, json={"detail": {"code": "ENROLL_DENIED",
                                                    "message": "nope"}})

    client = cpc.ControlPlaneClient("https://cp.test", "gt-abc",
                                    auth_token="sge_stale",
                                    transport=httpx.MockTransport(refuse))
    state = enrollment.PullState("inst-1")

    assert enrollment.check_once(client, state) == "refused"
    assert "REFUSED" in capsys.readouterr().err
