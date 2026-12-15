"""Pulling policy from the control plane, into a profile.

Driven against a scripted control plane (httpx.MockTransport) so every branch
of the loop — including the ones a real control plane makes hard to produce,
like a corrupted body — is reachable.

Policy lives under a profile, so every test here publishes to one: `ops`,
whose engine is the suite's (`ops` fixture). Root holds no policy; what a
control plane publishes to root is ignored (test_a_policy_published_to_root_
is_ignored). Booting from what was saved is in tests/test_profile_pull.py.
"""

import json

import httpx
import pytest
import yaml

import cpclient
import enrollment
from cpclient import ControlPlaneClient, content_sha256

GOOD = """
version: 1
description: pulled policy
classification:
  default: gated
patterns:
  - name: pulled-pattern
    description: from the control plane
    steps:
      - name: only
        tools: [toy__get_status]
        min_calls: 1
"""

BROKEN = "version: 1\npatterns: [{name: x}]\n"   # a pattern with no steps


class FakeCP:
    """A scripted control plane. For each profile it holds the metadata it
    advertises and the `yaml` it actually serves — deliberately separable, so
    a mangled transfer can be simulated. `published` / `body` are the same
    two things for ROOT, which a control plane may still publish to."""

    def __init__(self, published=None, body=None):
        self.published = published
        self.body = body
        self.acks: list[dict] = []
        self.registered: list[dict] = []
        self.heartbeats: list[dict] = []
        self.fail_with: dict | None = None      # {"status":…, "code":…}
        # The profiles — name -> {version, content_sha256, yaml}
        self.profiles: dict[str, dict] = {}
        # M7: whether answers carry a possession challenge (an older control
        # plane does not). Nonces are predictable here so tests can recompute
        # the expected proof: register hands out nonce-0, beat N hands out
        # nonce-N.
        self.challenges = True

    def publish(self, policy_yaml: str, version: str = "1.0.0",
                *, advertise_hash: str | None = None,
                profile: str = "ops") -> None:
        """Publish to a profile (`ops` unless named)."""
        self.profiles[profile] = {
            "version": version,
            "content_sha256": advertise_hash or content_sha256(policy_yaml),
            "yaml": policy_yaml}

    def publish_profile(self, name: str, policy_yaml: str,
                     version: str = "1.0.0") -> None:
        self.publish(policy_yaml, version, profile=name)

    def publish_root(self, policy_yaml: str, version: str = "1.0.0") -> None:
        """What a control plane that still thinks root holds a policy does."""
        self.body = policy_yaml
        self.published = {
            "version": version,
            "content_sha256": content_sha256(policy_yaml),
            "published_at": "2026-08-28T00:00:00Z"}

    def _profiles(self, body: bool) -> list[dict]:
        """The pull SET as the control plane serves it: root first."""
        out = [{"profile": "root", "path": "/",
                "version": (self.published or {}).get("version"),
                "content_sha256": (self.published or {}).get("content_sha256")}]
        if body:
            out[0]["yaml"] = self.body
        for name, d in self.profiles.items():
            row = {"profile": name, "path": f"/{name}",
                   "version": d["version"],
                   "content_sha256": d["content_sha256"]}
            if body:
                row["yaml"] = d["yaml"]
            out.append(row)
        return out

    def transport(self) -> httpx.MockTransport:
        def handle(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if self.fail_with:
                return httpx.Response(
                    self.fail_with["status"],
                    json={"detail": {"code": self.fail_with["code"],
                                     "message": "scripted failure"}})
            if path.endswith("/register"):
                self.registered.append(json.loads(request.content))
                out = {"instance": {}, "poll_interval": 30,
                       "published": self.published,
                       "profiles": self._profiles(False)}
                if self.challenges:
                    out["challenge"] = {"nonce": "nonce-0"}
                return httpx.Response(200, json=out)
            if path.endswith("/heartbeat"):
                self.heartbeats.append(json.loads(request.content))
                out = {"instance": {}, "poll_interval": 30,
                       "published": self.published,
                       "profiles": self._profiles(False)}
                if self.challenges:
                    out["challenge"] = {"nonce": f"nonce-{len(self.heartbeats)}"}
                return httpx.Response(200, json=out)
            if path.endswith("/policy/published"):
                body = request.url.params.get("body") == "true"
                out = {"published": self.published,
                       "profiles": self._profiles(body)}
                if body:
                    out["policy"] = self.body
                return httpx.Response(200, json=out)
            if path.endswith("/policy/ack"):
                self.acks.append(json.loads(request.content))
                return httpx.Response(200, json={"instance": {},
                                                 "convergence": "success"})
            return httpx.Response(404, json={"detail": {"code": "NO_ROUTE",
                                                        "message": path}})
        return httpx.MockTransport(handle)


@pytest.fixture
def cp():
    return FakeCP()


@pytest.fixture
def client(cp):
    return ControlPlaneClient("https://cp.test", "gt-abc",
                              transport=cp.transport())


@pytest.fixture
def state():
    return enrollment.PullState("inst-1")


@pytest.fixture
def ops(engine):
    """The profile the control plane publishes to in these tests: `ops`,
    served by this process, with the suite's engine as its own."""
    import build
    import router
    gate = build.Gate(name="stratigate/ops", mcp=None, engine=engine,
                      store=engine.store, view=None, profile="ops")
    sub = router.Subgateway("ops", "/ops", gate=gate)
    router.SUBGATEWAYS["ops"] = sub
    return sub


def held(state, profile="ops") -> dict:
    """What the pull state says `profile` is running."""
    return state.profiles.get(profile, {})


# ------------------------------------------------------------- happy path ----

def test_pulls_verifies_lints_applies_and_acks(engine, ops, cp, client, state):
    cp.publish(GOOD, "1.2.0")
    assert enrollment.check_once(client, state) == "applied"

    # The engine really swapped, and minted a D1 version for it.
    assert engine.policy.patterns[0].name == "pulled-pattern"
    assert engine.policy_version_id.startswith("pv-")
    assert held(state)["active_version"] == "1.2.0"
    assert held(state)["policy_version"] == engine.policy_version_id
    assert state.profile_outcomes == {"ops": "applied"}

    ack = cp.acks[-1]
    assert ack["status"] == "applied" and ack["profile"] == "ops"
    assert ack["version"] == "1.2.0"
    # The hash IS the confirmation — an ack without it cannot prove anything.
    assert ack["content_sha256"] == content_sha256(GOOD)
    assert ack["policy_version"] == engine.policy_version_id


def test_a_second_tick_is_a_no_op(engine, ops, cp, client, state):
    cp.publish(GOOD, "1.2.0")
    enrollment.check_once(client, state)
    before = engine.policy_version_id

    assert enrollment.check_once(client, state) == "unchanged"
    assert engine.policy_version_id == before
    assert len(cp.acks) == 1              # steady state costs one heartbeat


def test_nothing_published_leaves_the_gate_gating(engine, ops, cp, client, state):
    before = engine.policy_version_id
    assert enrollment.check_once(client, state) == "nothing_published"
    # Never fall back to ungated because the control plane has nothing to say.
    assert engine.policy_version_id == before
    assert engine.policy is not None


# ---------------------------------------------------------- the failures ----

def test_a_mangled_body_is_refused_BEFORE_parsing(engine, ops, cp, client, state):
    # The control plane advertises the hash of GOOD but serves something else.
    cp.publish(GOOD, "1.3.0")
    cp.profiles["ops"]["yaml"] = GOOD.replace("pulled-pattern",
                                               "tampered-pattern")
    before = engine.policy_version_id

    assert enrollment.check_once(client, state) == "transfer_failed"
    assert engine.policy_version_id == before          # untouched
    ack = cp.acks[-1]
    assert ack["status"] == "rejected" and ack["phase"] == "transfer"
    assert "mismatch" in ack["error"]
    # The tampered policy was never even parsed, let alone applied.
    assert engine.policy.patterns[0].name != "tampered-pattern"


def test_a_bad_policy_is_rejected_at_lint_and_the_old_one_survives(
        engine, ops, cp, client, state):
    cp.publish(BROKEN, "1.4.0")
    before = engine.policy_version_id

    assert enrollment.check_once(client, state) == "lint_failed"
    assert engine.policy_version_id == before
    ack = cp.acks[-1]
    assert ack["status"] == "rejected" and ack["phase"] == "lint"
    assert ack["error"]                    # carries the author's actual fix


def test_an_engine_failure_is_reported_as_apply_not_lint(
        engine, ops, cp, client, state, monkeypatch):
    # Lint passes, the engine cannot install it. Different phase, because a
    # broken GATE and a broken POLICY need different people to act.
    cp.publish(GOOD, "1.5.0")

    def boom(*a, **kw):
        raise RuntimeError("store is read-only")
    monkeypatch.setattr(engine, "set_policy", boom)

    assert enrollment.check_once(client, state) == "apply_failed"
    ack = cp.acks[-1]
    assert ack["status"] == "rejected" and ack["phase"] == "apply"
    assert "read-only" in ack["error"]


def test_a_rejected_version_is_retried_on_the_next_tick(
        engine, ops, cp, client, state):
    cp.publish(BROKEN, "1.6.0")
    assert enrollment.check_once(client, state) == "lint_failed"
    # It never became our active version, so we do not think we are converged.
    assert held(state) == {}
    # And when the author fixes it, the same version number still lands.
    cp.publish(GOOD, "1.6.1")
    assert enrollment.check_once(client, state) == "applied"


def test_an_unreachable_control_plane_is_survivable(engine, client, state):
    def refuse(request):
        raise httpx.ConnectError("no route to host")
    dead = ControlPlaneClient("https://cp.test", "gt-abc",
                              transport=httpx.MockTransport(refuse))
    before = engine.policy_version_id
    assert enrollment.check_once(dead, state) == "unreachable"
    assert engine.policy_version_id == before      # still gating, unbothered


def test_a_plain_proxy_profile_cannot_be_gated_remotely(cp, client, state):
    """A profile the operator built with NO policy (`policy: null`) is a
    deliberate plain proxy. A published policy must not switch it into a
    gated profile from behind: nothing is fetched, applied or acknowledged."""
    import build
    import router
    gate = build.Gate(name="stratigate/ops", mcp=None, engine=None,
                      store=None, view=None, profile="ops")
    router.SUBGATEWAYS["ops"] = router.Subgateway("ops", "/ops", gate=gate)
    cp.publish(GOOD, "1.0.0")
    assert enrollment.check_once(client, state) == "nothing_published"
    assert state.profile_outcomes == {"ops": "plain_proxy"}
    assert cp.acks == [] and held(state) == {}


def test_a_policy_published_to_root_is_ignored(engine, ops, cp, client, state,
                                               capsys):
    """Root holds no policy. A control plane that still publishes one to root
    gets no fetch, no apply and no ack for it, and the operator is told once
    why nothing changed."""
    cp.publish_root(GOOD, "9.9.9")
    before = engine.policy_version_id
    assert enrollment.check_once(client, state) == "nothing_published"
    assert engine.policy_version_id == before
    assert cp.acks == []
    assert "keeps no policy at root" in capsys.readouterr().err
    enrollment.check_once(client, state)
    assert "keeps no policy at root" not in capsys.readouterr().err   # once
    # The heartbeat claims nothing for root.
    beat = cp.heartbeats[-1]
    assert beat["active_version"] == "" and beat["content_sha256"] == ""


def test_a_lost_control_plane_triggers_re_registration(engine, ops, cp, client, state):
    cp.fail_with = {"status": 404, "code": "INSTANCE_NOT_FOUND"}
    state.registered = True
    assert enrollment.check_once(client, state) == "not_registered"
    assert state.registered is False       # re-registers on the next tick

    cp.fail_with = None
    cp.publish(GOOD, "2.0.0")
    assert enrollment.check_once(client, state) == "applied"
    assert len(cp.registered) == 1


def test_a_lost_ack_does_not_undo_the_apply(engine, ops, cp, client, state):
    """Failure mode D: the policy IS live; only the confirmation was lost."""
    cp.publish(GOOD, "1.7.0")
    real_ack = client.ack

    def drop(*a, **kw):
        raise cpclient.CPError("ack lost in transit")
    client.ack = drop

    assert enrollment.check_once(client, state) == "applied"
    assert engine.policy.patterns[0].name == "pulled-pattern"
    assert held(state)["active_version"] == "1.7.0"

    # The next heartbeat carries what we are running, so the control plane
    # reconciles without the ack ever arriving.
    client.ack = real_ack
    enrollment.check_once(client, state)
    reported = {p["profile"]: p for p in cp.heartbeats[-1]["profiles"]}
    assert reported["ops"]["active_version"] == "1.7.0"
    assert reported["ops"]["content_sha256"] == content_sha256(GOOD)


# ---------------------------------------------------------- configuration ----

def test_unconfigured_gates_are_completely_unaffected(monkeypatch, tmp_path):
    monkeypatch.delenv("STRATIGATE_CP_URL", raising=False)
    monkeypatch.delenv(enrollment.GATE_ID_ENV, raising=False)
    monkeypatch.setenv(enrollment.IDENTITY_ENV, str(tmp_path / "id.json"))
    assert enrollment.build_client() is None
    assert enrollment.start_puller() is None


def test_a_url_with_no_way_to_enrol_disables_pull_loudly(monkeypatch, capsys,
                                                         tmp_path):
    """M3: a control-plane URL and nothing else. Silently doing nothing would
    be the wrong failure — and so would running ungated."""
    monkeypatch.setenv("STRATIGATE_CP_URL", "https://cp.test")
    monkeypatch.setenv(enrollment.IDENTITY_ENV, str(tmp_path / "id.json"))
    monkeypatch.delenv(enrollment.GATE_ID_ENV, raising=False)
    monkeypatch.delenv(enrollment.JOIN_TOKEN_ENV, raising=False)
    assert enrollment.build_client(join=True) is None
    assert enrollment.JOIN_TOKEN_ENV in capsys.readouterr().err
    # But it is still a PULL-MODE gate, so `/readyz` must report unready
    # rather than letting it pass for a deliberate plain proxy.
    assert enrollment.configured() is True


def test_a_gate_id_without_a_credential_is_refused_loudly(monkeypatch, capsys,
                                                          tmp_path):
    """M3: the channel is authenticated now, so an id alone would 401 on
    every call. Fail loudly at boot instead of looping on a refusal."""
    monkeypatch.setenv("STRATIGATE_CP_URL", "https://cp.test")
    monkeypatch.setenv(enrollment.IDENTITY_ENV, str(tmp_path / "id.json"))
    monkeypatch.setenv(enrollment.GATE_ID_ENV, "gt-abc")
    monkeypatch.delenv(enrollment.ENROLL_TOKEN_ENV, raising=False)
    assert enrollment.build_client(join=True) is None
    assert enrollment.ENROLL_TOKEN_ENV in capsys.readouterr().err


def test_configured_gates_build_a_client(monkeypatch, tmp_path):
    monkeypatch.setenv("STRATIGATE_CP_URL", "https://cp.test/")
    monkeypatch.setenv(enrollment.IDENTITY_ENV, str(tmp_path / "id.json"))
    monkeypatch.setenv(enrollment.GATE_ID_ENV, "gt-abc")
    monkeypatch.setenv(enrollment.ENROLL_TOKEN_ENV, "sge_secret")
    client = enrollment.build_client()
    assert client.base == "https://cp.test"          # trailing slash trimmed
    assert client._url("policy/ack") == \
        "https://cp.test/v1/gateway/gt-abc/policy/ack"
    # M3: every call on the channel carries this gate's own credential.
    assert client._headers() == {"Authorization": "Bearer sge_secret"}


# --------------------------------------------------------- K9b: the pull SET --

def test_profiles_are_pulled_into_their_own_engines_and_acked_by_name(
        engine, cp, client, state):
    """Every profile the control plane has a document for is brought to its
    published version through the same verify → lint → apply → ack steps,
    into ITS OWN engine, acked BY NAME, and a bad document rejects alone. A
    document published to root rides along and is ignored."""
    import build
    import router
    import upstreams
    from store import Store
    ops_yaml = GOOD.replace("pulled-pattern", "ops-pattern")
    ops_gate = build.build_gate(policy=engine.policy, store=Store(":memory:"),
                                upstreams=upstreams.ROOT_VIEW,
                                name="stratigate/ops", profile="ops")
    sub = router.Subgateway("ops", "/ops", gate=ops_gate)
    router.SUBGATEWAYS["ops"] = sub
    cp.publish_root(GOOD, "1.2.0")                  # ignored
    cp.publish_profile("ops", ops_yaml, "1.0.0")
    cp.publish_profile("ghost", GOOD, "1.0.0")         # not served by this process
    try:
        assert enrollment.check_once(client, state) == "applied"
        assert state.profile_outcomes == {"ops": "applied", "ghost": "no_such_profile"}
        assert ops_gate.engine.policy.patterns[0].name == "ops-pattern"
        assert engine.policy.patterns[0].name != "pulled-pattern"   # root's: ignored
        profile_acks = [a for a in cp.acks if a.get("profile") == "ops"]
        assert profile_acks[-1]["status"] == "applied"
        assert profile_acks[-1]["content_sha256"] == content_sha256(ops_yaml)
        assert not [a for a in cp.acks if a.get("profile") == "root"]
        assert state.profiles["ops"]["active_version"] == "1.0.0"
        assert sub.source_sha256 == content_sha256(ops_yaml)

        # Steady state: the heartbeat carries the profile's ground truth and
        # nothing is re-pulled.
        assert enrollment.check_once(client, state) == "unchanged"
        assert state.profile_outcomes["ops"] == "unchanged"
        reported = {p["profile"]: p for p in cp.heartbeats[-1]["profiles"]}
        assert reported["ops"]["active_version"] == "1.0.0"
        assert reported["ops"]["content_sha256"] == content_sha256(ops_yaml)
        # M7: the profile's bytes are proven under the challenge. Root holds
        # none, so it proves none.
        proof = cp.heartbeats[-1]["proof"]
        assert proof["nonce"] == "nonce-1"
        assert proof["profiles"]["ops"] == cpclient.possession_proof(
            "nonce-1", ops_yaml)
        assert "root" not in proof

        # A bad profile document rejects ALONE, with the profile and phase named;
        # the profile keeps its previous policy.
        cp.publish_profile("ops", BROKEN, "1.0.1")
        assert enrollment.check_once(client, state) == "lint_failed"
        assert state.profile_outcomes["ops"] == "lint_failed"
        assert ops_gate.engine.policy.patterns[0].name == "ops-pattern"
        assert cp.acks[-1]["profile"] == "ops" and cp.acks[-1]["phase"] == "lint"
        assert sub.reload_error
    finally:
        ops_gate.close()


# ------------------------------------------------- M7: proof of possession ----

def test_the_gate_answers_the_challenge_with_the_bytes_it_holds(
        engine, ops, cp, client, state):
    """Each answer from the control plane carries a nonce; the next beat
    returns HMAC(nonce, bytes) for every profile this process holds. Keyed by
    the nonce, so remembering a digest is not enough — the bytes must be in
    hand, which is what the `body` kept per profile exists for."""
    cp.publish(GOOD, "1.2.0")
    assert enrollment.check_once(client, state) == "applied"
    first = cp.heartbeats[0]
    # The first beat answers the register-time challenge — holding nothing
    # yet, so it names no profile — and consumes the nonce on time.
    assert first["proof"] == {"nonce": "nonce-0", "profiles": {}}
    assert held(state)["body"] == GOOD

    assert enrollment.check_once(client, state) == "unchanged"
    second = cp.heartbeats[1]
    assert second["proof"]["nonce"] == "nonce-1"
    assert second["proof"]["profiles"]["ops"] == \
        cpclient.possession_proof("nonce-1", GOOD)
    assert state.challenge == "nonce-2"

    # A new version: the proof follows the bytes, not the old digest.
    newer = GOOD.replace("pulled-pattern", "newer-pattern")
    cp.publish(newer, "1.3.0")
    assert enrollment.check_once(client, state) == "applied"
    assert enrollment.check_once(client, state) == "unchanged"
    assert cp.heartbeats[-1]["proof"]["profiles"]["ops"] == \
        cpclient.possession_proof("nonce-3", newer)


def test_a_control_plane_that_issues_no_challenge_gets_no_proof(
        engine, ops, cp, client, state):
    """An older control plane: no nonce in its answers, so the gate sends no
    `proof` field at all rather than an empty one."""
    cp.challenges = False
    cp.publish(GOOD, "1.2.0")
    assert enrollment.check_once(client, state) == "applied"
    assert enrollment.check_once(client, state) == "unchanged"
    assert all("proof" not in b for b in cp.heartbeats)
    assert state.challenge == ""


# ------------------------------------------------- the administrative log ----
# What an operator reading admin.log needs from a policy change, without
# scrolling: was it accepted, what was running before (by sha, so "did the
# bytes change" is an eyeball comparison), and if not, why not.

@pytest.fixture
def admin_log(monkeypatch, tmp_path):
    import adminlog
    log = tmp_path / "admin.log"
    monkeypatch.setenv(adminlog.ADMIN_LOG_ENV, str(log))
    return log


def _events(log) -> list[tuple[str, dict]]:
    """Each block as (event name, {field: value}) — the format is pinned in
    test_adminlog; here only the CONTENT matters."""
    import adminlog
    out = []
    for block in log.read_text().split(adminlog.BANNER):
        lines = [l for l in block.split("\n") if l.strip()]
        if not lines:
            continue
        name = lines[0].split()[-1]
        fields = {}
        for line in lines[1:]:
            key, _, value = line.strip().partition("  ")
            fields[key] = value.strip()
        out.append((name, fields))
    return out


def _last(log, event: str) -> dict:
    return [f for n, f in _events(log) if n == event][-1]


def test_an_accepted_policy_is_logged_with_the_sha_it_replaced(
        engine, ops, cp, client, state, admin_log):
    cp.publish(GOOD, "1.0.0")
    enrollment.check_once(client, state)
    edited = GOOD.replace("pulled policy", "pulled policy, edited")
    cp.publish(edited, "1.1.0")
    enrollment.check_once(client, state)

    applied = _last(admin_log, "policy.applied")
    assert applied["outcome"] == "accepted"
    assert applied["content_sha256"] == content_sha256(edited)
    assert applied["previous_sha256"] == content_sha256(GOOD)
    assert applied["previous_version"] == "1.0.0"

    published = _last(admin_log, "policy.published")
    assert published["running_sha256"] == content_sha256(GOOD)
    assert "note" not in published               # the bytes DID change


def test_a_relabelled_policy_says_the_bytes_did_not_change(
        engine, ops, cp, client, state, admin_log):
    cp.publish(GOOD, "1.0.0")
    enrollment.check_once(client, state)
    cp.publish(GOOD, "1.0.1")                     # same document, new label
    enrollment.check_once(client, state)

    published = _last(admin_log, "policy.published")
    assert "same bytes as the running policy" in published["note"]


def test_a_refused_policy_is_logged_with_a_reason_and_what_still_runs(
        engine, ops, cp, client, state, admin_log):
    cp.publish(GOOD, "1.0.0")
    enrollment.check_once(client, state)
    cp.publish(BROKEN, "1.4.0")
    enrollment.check_once(client, state)

    refused = _last(admin_log, "policy.refused")
    assert refused["outcome"] == "rejected"
    assert refused["phase"] == "lint"
    assert refused["reason"]                      # the author's actual fix
    assert refused["running_version"] == "1.0.0"
    assert refused["running_sha256"] == content_sha256(GOOD)
    # And no accept was logged for it.
    assert not any(f.get("version") == "1.4.0"
                   for n, f in _events(admin_log) if n == "policy.applied")


def test_a_first_policy_names_no_predecessor(engine, ops, cp, client, state,
                                             admin_log):
    cp.publish(GOOD, "1.0.0")
    enrollment.check_once(client, state)
    applied = _last(admin_log, "policy.applied")
    assert applied["previous_sha256"] == "(none)"
    assert applied["previous_version"] == "(none)"
