"""Pull policy from the control plane, one profile at a time.

Policy lives under a profile. Root holds none, so nothing is ever pulled for
root: whatever a control plane publishes to "root" is noted once and ignored.

BOOT DOES NOT WAIT FOR THE CONTROL PLANE. A managed gateway builds each
profile from the policy it saved last time (`policyfiles.load_saved`, under
the state directory, which is meant to be a volume) and starts serving. The
loop below then runs in a background thread: it joins if this gateway has no
identity yet, and asks for anything newer. A control plane that is down at
boot, goes away mid-life or is slow costs a stale policy, never a late start.

A profile with nothing saved (a first boot, no volume, a volume from another
gateway) has no policy and REFUSES every request on its path until its first
policy arrives. It is then built in place, with no restart.

The loop, per tick:

  1. HEARTBEAT: report what each profile is running. The response names every
     profile the control plane has a document for: `{profile, version,
     content_sha256}`. This IS the poll.
  2. COMPARE: same version AND same hash as what that profile runs? Done.
     This is the steady state and must stay cheap.
  3. FETCH: pull the bodies.
  4. VERIFY: hash the RECEIVED BYTES against the hash the control plane
     declared, BEFORE parsing. Never hand unverified input to the parser.
  5. LINT: `policy.resolve_raw`: migrate, validate, lint. Exactly the bar a
     file-watched policy is held to.
  6. APPLY: into that profile's own engine (`set_policy`: in-flight sessions
     keep their pins, identical content dedupes), or, for a profile that was
     waiting for its first policy, by building the profile.
  7. SAVE: the verified bytes, under the state directory, with who published
     them. This is what the next boot starts from.
  8. ACK: applied (with the hash, which IS the confirmation) or rejected WITH
     ITS PHASE.

A rejection at any step leaves the running policy alone. That is the whole
safety property: a bad publish costs a stale policy, never an ungated profile.

A saved policy is only ever used by the gateway it was published to: the
control plane's address and the gate id are kept beside it and checked at
boot, along with the hash of the file. Anything else is treated as nothing
saved.
"""

import json
import os
import sys
import threading
import time
import uuid
from pathlib import Path

import yaml

import adminlog
import cpclient
import netguard
import policy as policy_mod
from current import current_engine

# The gate must know which gate it IS — the control plane keys everything on
# this and cannot infer it from a connection.
GATE_ID_ENV = "STRATIGATE_GATE_ID"

# The profile at "/". Spelled here rather than imported from `profiles` so this
# module keeps working in the single-app case and in the tests that drive it
# without a router.
ROOT_PROFILE = "root"


# M3 — self-enrollment. A gateway is POINTED AT a control plane and creates
# itself there; the control plane assigns the identity.
JOIN_TOKEN_ENV = "STRATIGATE_JOIN_TOKEN"
JOIN_TOKEN_FILE_ENV = "STRATIGATE_JOIN_TOKEN_FILE"
ENROLL_TOKEN_ENV = "STRATIGATE_ENROLL_TOKEN"
ENROLL_TOKEN_FILE_ENV = "STRATIGATE_ENROLL_TOKEN_FILE"
GATE_KEY_ENV = "STRATIGATE_GATE_KEY"
IDENTITY_ENV = "STRATIGATE_IDENTITY_FILE"


def configured() -> bool:
    """True when this gate is MEANT to take its policy from a control plane,
    whether or not it has an identity yet.

    Distinct from `build_client()` on purpose: a gate holding a join token
    and nothing else is a pull-mode gate that has not enrolled, and `/readyz`
    must report it unready rather than `ok, gated: false` — the fail-open
    hole I4 closed must not reopen in the gap before a gate joins.
    """
    return bool((os.environ.get("STRATIGATE_CP_URL") or "").strip())


def managed() -> bool:
    """True when this gateway's profiles take their policy from a control
    plane: one is configured, and the operator has not said to run with no
    policy (`STRATIGATE_POLICY=""`)."""
    return configured() and not deliberately_ungated()


def known_identity() -> tuple[str, str] | None:
    """(control plane address, gate id) as this gateway knows them WITHOUT
    asking anyone: from the environment, or from the identity it saved. None
    when it has never joined. Used at boot to decide whether a saved policy
    is this gateway's, so it must never touch the network."""
    base = (os.environ.get("STRATIGATE_CP_URL") or "").strip()
    if not base:
        return None
    gate_id = (os.environ.get(GATE_ID_ENV) or "").strip()
    if not gate_id:
        identity = load_identity()
        if identity.get("control_plane") == base:
            gate_id = identity.get("gate_id") or ""
    return (base, gate_id) if gate_id else None


def saved_policy(profile: str) -> dict | None:
    """The policy saved for `profile` that this gateway may boot on, or None
    (see `policyfiles.load_saved` for what makes one usable)."""
    who = known_identity()
    if who is None:
        return None
    return policy_mod.load_saved(profile, control_plane=who[0], gate_id=who[1])


def identity_path() -> Path:
    """Where this gate remembers who the control plane said it is.

    In the state directory, beside the saved policies, because they have
    exactly the same durability requirement: lose either and a restart is not
    the same gate coming back. On ephemeral storage (an emptyDir, a fresh
    container) set `STRATIGATE_GATE_KEY` so a re-join is still recognised —
    that is what keeps a restart from growing a phantom gate.
    """
    override = os.environ.get(IDENTITY_ENV)
    if override:
        return Path(override)
    return policy_mod.state_dir() / ".gate-identity.json"


def load_identity() -> dict:
    """What we last learned about ourselves, or {} — never an exception: an
    unreadable or corrupt identity file must cost a re-join, not a boot."""
    try:
        data = json.loads(identity_path().read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_identity(data: dict) -> None:
    """Persist atomically and 0600 — this file holds a credential."""
    path = identity_path()
    try:
        # Created 0600 under an unpredictable name, then renamed: the
        # credential is never readable by anyone else, even briefly.
        import policyfiles
        policyfiles._write_private(path, json.dumps(data, indent=1,
                                                    sort_keys=True))
    except OSError as exc:
        print(f"stratigate: could not persist the gate identity to {path}: "
              f"{exc} — this gate will re-join on its next restart",
              file=sys.stderr)


def _secret(value_env: str, file_env: str) -> str:
    """A credential from a file (mounted Secret) or an env var; file wins."""
    path = os.environ.get(file_env)
    if path:
        try:
            return Path(path).read_text().strip()
        except OSError as exc:
            print(f"stratigate: could not read {file_env}={path}: {exc}",
                  file=sys.stderr)
            return ""
    return (os.environ.get(value_env) or "").strip()


def _enroll_token() -> str:
    """This gate's enrollment credential, READ NOW.

    Handed to the client as a callable rather than a value so a rotated
    Secret is picked up on the next call. A mounted Secret updates in place
    (kubelet syncs it within about a minute), and the alternative — capturing
    it at boot — means an operator rotating a credential silently severs the
    control link until the pod is restarted.
    """
    return _secret(ENROLL_TOKEN_ENV, ENROLL_TOKEN_FILE_ENV)


def _gate_key(identity: dict) -> str:
    """This gateway's stable self-identifier.

    An operator-set `STRATIGATE_GATE_KEY` always wins — that is the one that
    survives storage being thrown away, which is why a k8s Deployment should
    always set it. Otherwise generate once and keep it in the identity file
    alongside the assignment it earned.
    """
    explicit = (os.environ.get(GATE_KEY_ENV) or "").strip()
    if explicit:
        return explicit
    return identity.get("gate_key") or f"k-{uuid.uuid4().hex}"


def ensure_identity(base: str, *, transport=None) -> tuple[str, str] | None:
    """(gate_id, enroll_credential) for this gate, JOINING if it has none.

    Order matters, and it is least-surprising-first:

      1. an explicitly configured gate id + enroll credential (what the
         operator injects for a gate it provisioned — M4);
      2. a persisted assignment from a previous boot, but only if it came
         from THIS control plane — a gate re-pointed at a different one must
         not present another control plane's credential to it;
      3. a join, if we hold a join credential.

    None means "not enrolled and cannot enrol", which is a configuration
    problem and is reported as one. It never means "run ungated".
    """
    env_id = (os.environ.get(GATE_ID_ENV) or "").strip()
    env_token = _secret(ENROLL_TOKEN_ENV, ENROLL_TOKEN_FILE_ENV)
    if env_id and env_token:
        return env_id, env_token
    if env_id and not env_token:
        print(f"stratigate: {GATE_ID_ENV} is set without an enrollment "
              f"credential ({ENROLL_TOKEN_ENV}/{ENROLL_TOKEN_FILE_ENV}) — the "
              f"control plane will refuse every call. Pull is DISABLED.",
              file=sys.stderr)
        return None

    identity = load_identity()
    if identity.get("gate_id") and identity.get("credential") \
            and identity.get("control_plane") == base:
        return identity["gate_id"], identity["credential"]

    join_token = _secret(JOIN_TOKEN_ENV, JOIN_TOKEN_FILE_ENV)
    if not join_token:
        print(f"stratigate: no gate identity and no join credential "
              f"({JOIN_TOKEN_ENV}/{JOIN_TOKEN_FILE_ENV}) — cannot enrol with "
              f"{base}. Pull is DISABLED.", file=sys.stderr)
        return None

    key = _gate_key(identity)
    try:
        answer = cpclient.join(base, join_token, gate_key=key,
                               name=(os.environ.get("STRATIGATE_GATE_NAME")
                                     or "").strip(),
                               transport=transport)
    except cpclient.CPError as exc:
        # A control plane that is down or refuses us costs a retry, never a
        # boot: the gate comes up ungated-and-UNREADY and tries again.
        print(f"stratigate: could not join {base}: {exc}", file=sys.stderr)
        return None

    save_identity({"gate_id": answer.get("gate_id", ""),
                   "credential": answer.get("credential", ""),
                   "control_plane": base, "gate_key": key,
                   "tenant_id": answer.get("tenant_id", ""),
                   "name": answer.get("name", "")})
    print(f"stratigate: {'joined' if answer.get('joined') else 'rejoined'} "
          f"{base} as gate {answer.get('gate_id')} "
          f"({answer.get('name')}, state={answer.get('state')})",
          file=sys.stderr)
    adminlog.record("cp.joined" if answer.get("joined") else "cp.rejoined",
                    control_plane=base, gate=answer.get("gate_id"),
                    name=answer.get("name"), tenant=answer.get("tenant_id"),
                    state=answer.get("state"), gate_key=key)
    if answer.get("state") == "unadopted":
        print("stratigate: this gate is UNADOPTED — nothing is published to "
              "it, so it will serve nothing until an operator adopts it and "
              "publishes a policy.", file=sys.stderr)
    return answer.get("gate_id", ""), answer.get("credential", "")


def _subgateways() -> dict:
    """The profiles this process serves, or {} in single-app mode. Imported
    lazily for the same reason `watch.py` does it: `router` is only ever
    built by `server.py`, and this module must keep working for the
    single-gate case and for the tests that drive it directly."""
    try:
        import router
    except ImportError:
        return {}
    return router.SUBGATEWAYS


class PullState:
    """What this process believes it is running. Kept explicit rather than in
    module globals so `check_once` is directly testable."""

    def __init__(self, instance_id: str):
        self.instance_id = instance_id
        self.registered = False
        # Root holds no policy, so these stay empty. They remain because the
        # control plane's protocol still has top-level fields for root, and
        # "" is the truthful thing to report in them.
        self.active_version = ""
        self.active_hash = ""
        self.policy_version = ""
        self.active_body = ""
        # Per profile this process serves: `active_version` (the operator's
        # label), `active_hash` (content_sha256 of the exact bytes),
        # `policy_version` (the gate's own pv-…) and `body` (M7: the bytes
        # themselves, kept so the process can PROVE it still holds them).
        self.profiles: dict[str, dict] = {}
        # The version last seen published to ROOT and ignored, so that is
        # recorded once and not on every tick.
        self.ignored_root_version = ""
        # M7: the control plane's outstanding challenge, answered on the next
        # beat. "" = none received yet (first beat, or an older CP).
        self.challenge = ""
        # The last tick's per-profile outcome tokens (for operators and tests).
        self.profile_outcomes: dict[str, str] = {}

    def proof(self) -> dict | None:
        """M7: the answer to the outstanding challenge, or None when there is
        none — HMAC(nonce, bytes) for every profile this process holds bytes
        for. A profile with nothing applied yet is simply absent: it claims no
        version, so there is nothing for the control plane to check."""
        if not self.challenge:
            return None
        out: dict = {"nonce": self.challenge, "profiles": {}}
        if self.active_body:
            out["root"] = cpclient.possession_proof(self.challenge,
                                                    self.active_body)
        for name, held in self.profiles.items():
            if held.get("body"):
                out["profiles"][name] = cpclient.possession_proof(
                    self.challenge, held["body"])
        return out

    def take_challenge(self, beat: dict) -> None:
        """Remember the nonce the control plane wants answered next."""
        ch = beat.get("challenge") if isinstance(beat, dict) else None
        self.challenge = str((ch or {}).get("nonce") or "")

    def profile_report(self) -> list[dict]:
        """One entry per profile this process SERVES — root included — carrying
        BOTH axes (ROADMAP M1).

        DELIVERY (`active_version`, `content_sha256`, `policy_version`) is
        which document this profile holds. HEALTH (`state`, `reason`) is whether
        it is serving at all. They are genuinely independent: a profile can be
        perfectly healthy two versions behind, and a profile can hold exactly
        the published bytes with a wedged store.

        Every served profile is reported, INCLUDING one with nothing published
        to it yet — that is what lets the control plane tell "serving, but
        you have published nothing to it" from "not deployed on this
        instance", which is the ABSENCE of an entry and is derived there.

        Root rides the same list as every other profile. The control plane also
        reads root's delivery from the top-level scalars today, and drops
        fields it does not know (the profile rows are whitelisted field by
        field), so sending this ahead of the CP learning to read it is safe
        by construction — no lockstep deploy.

        M2 adds a THIRD thing, nested per profile rather than beside it:
        `upstreams` (per-upstream reachability) and `upstream_health` (its
        counts). Per profile because upstream reachability genuinely IS
        per-profile-visible — a profile's view contains only its own upstreams, so
        "which upstreams are down" has no single process-wide answer that
        means anything to the operator of one profile. It is kept OUT of the
        profile's `state`: a profile whose upstream is dead is still gating
        exactly as published, and folding the two together would make an
        upstream outage read as a policy-delivery failure.

        (The control plane does not ingest these fields yet — the rows are
        whitelisted there — and that is deliberate: the gate side ships
        first, the CP learns to read it in its own lane.)
        """
        import upstreams as upstreams_mod
        profiles = _subgateways()
        # Empty = single-app mode: one profile, root, and no `Subgateway` to ask.
        names = list(profiles) or [ROOT_PROFILE]
        out = []
        for name in names:
            if name == ROOT_PROFILE:
                held = {"active_version": self.active_version,
                        "active_hash": self.active_hash,
                        "policy_version": self.policy_version}
            else:
                held = self.profiles.get(name, {})
            sub = profiles.get(name)
            if sub is not None:
                state, reason = sub.health()
            else:
                import router
                state, reason = router.engine_health(
                    current_engine(), pull_configured=True)
            # The profile's OWN view when it has one; the full pool for root in
            # single-app mode, which is exactly what root contains there.
            view = (sub.gate.view
                    if sub is not None and sub.gate is not None
                    and sub.gate.view is not None
                    else upstreams_mod.ROOT_VIEW)
            out.append({"profile": name,
                        "active_version": held.get("active_version", ""),
                        "content_sha256": held.get("active_hash", ""),
                        "policy_version": held.get("policy_version", ""),
                        "state": state, "reason": reason,
                        "upstreams": view.health_report(),
                        "upstream_health": view.health_summary()})
        return out


def _instance_id() -> str:
    """One per PROCESS, not per gate: replicas register separately, and a
    restart is a genuinely new instance."""
    return os.environ.get("STRATIGATE_INSTANCE_ID") or f"i-{uuid.uuid4().hex[:12]}"


def _ensure_registered(client: cpclient.ControlPlaneClient,
                       state: PullState) -> None:
    if state.registered:
        return
    answer = client.register(state.instance_id,
                             active_version=state.active_version,
                             content_hash=state.active_hash,
                             policy_version=state.policy_version)
    state.registered = True
    # M7: registering already hands us a challenge, answered on the very
    # first beat (holding nothing yet, it proves nothing — but it consumes
    # the nonce on time rather than leaving one outstanding).
    state.take_challenge(answer)
    # (A) Connecting is the moment this process became remotely governable,
    # and the first thing anyone asks about when a gate will not converge.
    adminlog.record("cp.connected",
                    control_plane=client.base,
                    gate=client.gate_id,
                    instance=state.instance_id,
                    running_version=state.active_version or "(none yet)")


def check_once(client: cpclient.ControlPlaneClient, state: PullState) -> str:
    """One tick. Returns one token for the whole tick, in the vocabulary the
    control plane records, so callers and tests can assert on it:

      not_registered / unreachable / refused     the control plane itself
      nothing_published                          no profile here has a document
      unchanged                                  every profile is current
      transfer_failed / lint_failed / apply_failed   at least one profile's
                                                 document was refused
      applied                                    at least one was applied, and
                                                 none was refused

    What happened to EACH profile is in `state.profile_outcomes`.
    """
    try:
        _ensure_registered(client, state)
        beat = client.heartbeat(state.instance_id,
                                profiles=state.profile_report(),
                                proof=state.proof())
    except cpclient.CPError as exc:
        if exc.code == "INSTANCE_NOT_FOUND":
            state.registered = False
            return "not_registered"
        if exc.status == 401:
            # (D) Denial of this gate's own credential. Without this line a
            # rotated or revoked credential is indistinguishable from "the
            # control plane is down" — and it is the one failure of the two
            # that waiting will never fix.
            print(f"stratigate: control plane REFUSED this gate's credential "
                  f"({exc}) — the enrollment credential is wrong or was "
                  f"rotated out from under us", file=sys.stderr)
            adminlog.record("cp.refused",
                            control_plane=client.base, gate=client.gate_id,
                            instance=state.instance_id, detail=str(exc))
            state.registered = False
            return "refused"
        return "unreachable"

    state.take_challenge(beat)
    _note_root_publication(beat, state)
    state.profile_outcomes = _pull_profiles(client, state, beat)
    return _tick_outcome(state.profile_outcomes)


def _note_root_publication(beat: dict, state: PullState) -> None:
    """A control plane may still publish a document to "root". This gateway
    keeps no policy there, so it is not fetched, not applied and not
    acknowledged. Said once per version, because an operator who published to
    root and sees nothing change needs to be told why."""
    published = beat.get("published") or {}
    version = published.get("version") or ""
    if not version or version == state.ignored_root_version:
        return
    state.ignored_root_version = version
    print(f"stratigate: the control plane publishes policy {version} to "
          "\"root\"; this gateway keeps no policy at root and ignores it. "
          "Publish to a profile.", file=sys.stderr)
    adminlog.record("gateway.change_not_applied", source="control plane",
                    profile=ROOT_PROFILE, version=version,
                    detail="a policy was published to root, which holds none",
                    note="policy lives under a profile; publish it to one")


_REFUSED_OUTCOMES = ("transfer_failed", "lint_failed", "apply_failed",
                     "unreachable")


def _tick_outcome(outcomes: dict[str, str]) -> str:
    values = set(outcomes.values())
    for bad in _REFUSED_OUTCOMES:
        if bad in values:
            return bad
    if "applied" in values:
        return "applied"
    if "unchanged" in values:
        return "unchanged"
    return "nothing_published"


def _keep(client: cpclient.ControlPlaneClient, name: str, body: str,
          version: str, content_sha256: str) -> None:
    """Save a policy that has just been verified, for the next boot."""
    policy_mod.save_policy(name, body, control_plane=client.base,
                           gate_id=client.gate_id, version=version,
                           content_sha256=content_sha256)


def _pull_profiles(client: cpclient.ControlPlaneClient, state: PullState,
                beat: dict) -> dict[str, str]:
    """K9b: the pull SET. `beat["profiles"]` names every profile the control
    plane has a document for; each one this process serves as a subgateway
    is brought to its published version through the SAME verify → lint →
    apply → ack steps as root, into that profile's own engine."""
    entries = beat.get("profiles") or []
    if not entries:
        return {}
    try:
        import router
    except ImportError:
        return {}
    outcomes: dict[str, str] = {}
    bodies: dict[str, str] | None = None
    for entry in entries:
        name = (entry or {}).get("profile") or ""
        if not name or name == "root":
            continue
        sub = router.SUBGATEWAYS.get(name)
        if sub is not None and sub.healthy and sub.engine is None:
            # A profile the operator built to have no policy (`policy: null`,
            # or STRATIGATE_POLICY=""). It is never given one remotely.
            outcomes[name] = "plain_proxy"
            continue
        if sub is None:
            # A profile the control plane knows and this process does not
            # serve (not deployed here yet): nothing to apply into. The CP's
            # convergence view says `missing`.
            # (E) The control plane changed something about this gateway
            # that the running process cannot honour — a profile was published
            # to that this instance does not serve. Not an error here (the
            # CP's convergence view calls it `missing`), but an operator
            # looking for "why is my new profile not live" needs this line.
            adminlog.record("gateway.change_not_applied",
                            source="control plane", profile=name,
                            detail="the control plane publishes to this profile, "
                                   "but this process does not serve it",
                            note="a profile is built at boot — the pod must roll")
            outcomes[name] = "no_such_profile"
            continue
        version = entry.get("version") or ""
        expected = entry.get("content_sha256") or ""
        if not version:
            outcomes[name] = "nothing_published"
            continue
        current = state.profiles.get(name, {})
        if version == current.get("active_version") \
                and expected == current.get("active_hash"):
            outcomes[name] = "unchanged"
            continue
        # (D) Same record as root's, per profile: what we were asked to run,
        # written before the answer is known.
        adminlog.record("policy.published",
                        profile=name, version=version, content_sha256=expected,
                        running_version=current.get("active_version") or "(none)",
                        running_sha256=current.get("active_hash") or "(none)",
                        note=_same_bytes_note(expected,
                                              current.get("active_hash", "")),
                        control_plane=client.base)
        if bodies is None:
            try:
                fetched = client.fetch_published(body=True)
            except cpclient.CPError:
                outcomes[name] = "unreachable"
                continue
            bodies = {p.get("profile"): p.get("yaml") or ""
                      for p in fetched.get("profiles") or []}
        body = bodies.get(name) or ""
        got = cpclient.content_sha256(body)
        if got != expected:
            _try_ack(client, state, version, "rejected", phase="transfer",
                     error=f"content hash mismatch: expected {expected}, "
                           f"got {got}", profile=name)
            outcomes[name] = "transfer_failed"
            continue
        try:
            raw = yaml.safe_load(body)
            if not isinstance(raw, dict):
                raise policy_mod.PolicyError("policy body is not a YAML mapping")
            candidate, warnings = policy_mod.resolve_raw(raw)
        except (policy_mod.PolicyError, yaml.YAMLError, ValueError) as exc:
            _try_ack(client, state, version, "rejected", phase="lint",
                     error=str(exc), profile=name)
            sub.reload_error = str(exc)
            outcomes[name] = "lint_failed"
            continue
        for w in warnings:
            print(f"stratigate: [{name}] policy {version} warning [{w.code}] "
                  f"{w.message}", file=sys.stderr)
        if sub.engine is None:
            # The profile has no policy yet (it was waiting for this one, or
            # could not be built from what it had). Save the verified bytes
            # where the profile is built from, then build it in place.
            _keep(client, name, body, version, got)
            if not router.rebuild_profile(name):
                _try_ack(client, state, version, "rejected", phase="apply",
                         error=sub.error or "the profile could not be built",
                         profile=name)
                outcomes[name] = "apply_failed"
                continue
            outcome = {"version_id": sub.policy_version or ""}
        else:
            try:
                outcome = sub.engine.set_policy(
                    candidate, source=f"cp:{version}",
                    reason=f"published by the control plane as {version}")
            except Exception as exc:
                _try_ack(client, state, version, "rejected", phase="apply",
                         error=f"{type(exc).__name__}: {exc}", profile=name)
                outcomes[name] = "apply_failed"
                continue
            _keep(client, name, body, version, got)
            sub.recompile_surface(candidate)
        state.profiles[name] = {"active_version": version, "active_hash": got,
                             "policy_version": outcome.get("version_id", ""),
                             "body": body}                  # M7: to prove it
        sub.source_sha256 = got
        sub.reload_error = ""
        print(f"stratigate: [{name}] applied policy {version} from the "
              f"control plane -> {outcome.get('version_id', '')}",
              file=sys.stderr)
        adminlog.record("policy.applied", outcome="accepted",
                        source="control plane", profile=name, version=version,
                        fingerprint=outcome.get("version_id", ""),
                        content_sha256=got,
                        previous_version=current.get("active_version") or "(none)",
                        previous_sha256=current.get("active_hash") or "(none)")
        _try_ack(client, state, version, "applied", content_hash=got,
                 policy_version=outcome.get("version_id", ""), profile=name)
        outcomes[name] = "applied"
    return outcomes


def _same_bytes_note(published_sha256: str, running_sha256: str) -> str:
    """The one comparison a reader of `policy.published` is about to do by
    eye, done for them: a new version label over unchanged bytes is not a
    change in what the gate enforces, and saying so saves a false alarm."""
    if published_sha256 and running_sha256 and published_sha256 == running_sha256:
        return "same bytes as the running policy — only the version label differs"
    return ""


def _try_ack(client: cpclient.ControlPlaneClient, state: PullState,
             version: str, status: str, *, content_hash: str = "",
             policy_version: str = "", phase: str = "",
             error: str = "", profile: str = "root") -> None:
    """Best effort by design. The ack is a latency optimization; the heartbeat
    is ground truth, so losing one costs a round trip, not correctness."""
    if status == "rejected":
        # (D) Denial of a policy. Phase matters and is recorded: "the network
        # mangled it", "the document is bad" and "this gate could not install
        # it" need different people to act. The RUNNING version rides along
        # so the reader sees what is still in force without scrolling up.
        if profile == "root":
            running_version, running_hash = state.active_version, state.active_hash
        else:
            held = state.profiles.get(profile, {})
            running_version = held.get("active_version", "")
            running_hash = held.get("active_hash", "")
        adminlog.record("policy.refused", outcome="rejected",
                        source="control plane", profile=profile,
                        version=version, phase=phase, reason=error,
                        running_version=running_version or "(none)",
                        running_sha256=running_hash or "(none)",
                        note="the previous version is still in force")
    try:
        client.ack(state.instance_id, version=version, status=status,
                   content_hash=content_hash, policy_version=policy_version,
                   phase=phase, error=error, profile=profile)
    except cpclient.CPError as exc:
        if exc.code == "INSTANCE_NOT_FOUND":
            state.registered = False
        print(f"stratigate: could not ack policy {version} ({status}): {exc}",
              file=sys.stderr)


def build_client(*, join: bool = False, transport=None
                 ) -> cpclient.ControlPlaneClient | None:
    """A client for this gate, or None when it has no identity to use one with.

    SIDE-EFFECT-FREE by default, because `/readyz` calls this on every probe:
    `join=False` reads an identity we already hold and never talks to the
    control plane. `start_puller` passes `join=True` once, at boot, which is
    the only place a gateway is allowed to create itself.
    """
    base = (os.environ.get("STRATIGATE_CP_URL") or "").strip()
    if not base:
        return None
    if join:
        found = ensure_identity(base, transport=transport)
    else:
        env_id = (os.environ.get(GATE_ID_ENV) or "").strip()
        env_token = _secret(ENROLL_TOKEN_ENV, ENROLL_TOKEN_FILE_ENV)
        if env_id and env_token:
            found = (env_id, env_token)
        else:
            identity = load_identity()
            found = ((identity["gate_id"], identity["credential"])
                     if identity.get("gate_id") and identity.get("credential")
                     and identity.get("control_plane") == base else None)
    if found is None:
        return None
    gate_id, credential = found
    # A credential that came from a FILE is re-read per call (rotation); one
    # that came from the identity file or an env var is a fixed value.
    token = _enroll_token if os.environ.get(ENROLL_TOKEN_FILE_ENV) \
        else credential
    return cpclient.ControlPlaneClient(base, gate_id, auth_token=token,
                                       transport=transport)


def deliberately_ungated() -> bool:
    """True when an operator SAID to run this gate open.

    `STRATIGATE_POLICY=""` is that statement, and `policy.policy_path()` makes
    the same distinction: an explicitly blank value is a permanent opt-out,
    while an UNSET one falls through to discovery and the pull cache. The
    difference matters here because I4 forbids a published policy from
    silently switching a plain proxy into a gated gate — a rule that must keep
    holding for the gate that asked to be open, and must NOT apply to one that
    is merely waiting for its first document.
    """
    return (os.environ.get("STRATIGATE_POLICY") or "").strip() == "" \
        and os.environ.get("STRATIGATE_POLICY") is not None


def prime(state: PullState) -> None:
    """Tell the pull state what each profile is ALREADY running: the policies
    this boot loaded from the state directory. Without this the first
    heartbeat would report every profile as holding nothing, and the first
    tick would apply again what is already in force."""
    for name, sub in _subgateways().items():
        if name == ROOT_PROFILE or not sub.healthy or sub.engine is None:
            continue
        saved = saved_policy(name)
        if saved is None or sub.source is None \
                or Path(sub.source) != saved["path"]:
            continue
        state.profiles[name] = {"active_version": saved["version"],
                                "active_hash": saved["content_sha256"],
                                "policy_version": sub.policy_version or "",
                                "body": saved["body"]}


def start_puller(*, transport=None) -> threading.Thread | None:
    """Start the pull loop if a control plane is configured. A daemon thread:
    it must never block shutdown, and it must never block STARTUP either.

    Nothing here talks to the control plane before the thread is running.
    Joining (for a gateway with no identity yet) happens inside the loop, so a
    control plane that is down or slow at boot costs nothing: the profiles
    that have a saved policy are already serving.
    """
    if not configured():
        return None
    try:
        interval = float(os.environ.get("STRATIGATE_CP_POLL", "30"))
    except ValueError:
        interval = 30.0
    if interval <= 0:
        return None
    base = (os.environ.get("STRATIGATE_CP_URL") or "").strip()
    problem = cpclient.cleartext_problem(base)
    if problem:
        # Said once, here, and the pull is not started. The gateway is still
        # a managed one (`configured()`): it reports unready and a profile
        # with no saved policy refuses, exactly as when the control plane
        # cannot be reached. It does not fall back to running ungated.
        print(f"stratigate: NOT enrolling. {problem}", file=sys.stderr)
        _set_runtime(puller_running=False, cp_base=base, last_error=problem)
        return None
    if netguard.cleartext_to_another_machine(base):
        print(f"stratigate: WARNING: talking to the control plane at "
              f"{_public_cp(base)} over plain http, because "
              f"{cpclient.INSECURE_ENV} is set. Credentials and policies are "
              "not protected by this gateway on that connection.",
              file=sys.stderr)
    state = PullState(_instance_id())
    prime(state)
    _set_runtime(puller_running=True, state=state,
                 instance_id=state.instance_id, cp_base=base)

    def _loop() -> None:
        client = None
        while True:
            try:
                if client is None:
                    # The ONE place a gateway may create itself (M3).
                    client = build_client(join=True, transport=transport)
                    if client is not None:
                        _set_runtime(client=client)
                        print(f"stratigate: pulling policy from {client.base} "
                              f"as gate {client.gate_id} (instance "
                              f"{state.instance_id}) every {interval:g}s",
                              file=sys.stderr)
                if client is None:
                    note_tick("not_enrolled", state)
                else:
                    outcome = check_once(client, state)
                    note_tick(outcome, state, client=client)
            except Exception as exc:      # the puller must survive anything
                print(f"stratigate: control-plane pull error: {exc}",
                      file=sys.stderr)
                note_tick("error", state, client=client, error=str(exc))
            time.sleep(interval)

    thread = threading.Thread(target=_loop, name="cp-pull", daemon=True)
    thread.start()
    waiting = [n for n, sub in _subgateways().items()
               if n != ROOT_PROFILE and not sub.healthy]
    print(f"stratigate: managed by {_public_cp(base)}; the pull runs in the "
          "background and boot did not wait for it"
          + (f". Waiting for a policy: {', '.join(waiting)}" if waiting else ""),
          file=sys.stderr)
    return thread


# --------------------------------------------------------------------------- #
# Epic N / N4 — operator-readable connectivity snapshot (sgctl cp status)
# --------------------------------------------------------------------------- #

_lock = threading.Lock()
_runtime: dict = {
    "puller_running": False,
    "instance_id": "",
    "registered": False,
    "last_tick_at": None,
    "last_outcome": None,
    "last_error": "",
    "cp_base": "",
    "gate_id": "",
    "state": None,          # PullState | None — live reference from the puller
}


def _set_runtime(**fields) -> None:
    with _lock:
        client = fields.pop("client", None)
        if client is not None:
            _runtime["cp_base"] = getattr(client, "base", "") or ""
            _runtime["gate_id"] = getattr(client, "gate_id", "") or ""
        _runtime.update(fields)


def note_tick(outcome: str, state: "PullState", *, client=None,
              error: str = "") -> None:
    """Record one pull-loop tick for ``status()`` / ``GET /admin/cp``."""
    _set_runtime(
        last_tick_at=time.time(),
        last_outcome=outcome,
        last_error=error or "",
        registered=bool(state.registered),
        state=state,
        instance_id=state.instance_id,
        client=client,
    )


def _public_cp(base: str) -> str:
    """Host form of the CP URL — never credentials."""
    from urllib.parse import urlparse
    base = (base or "").strip()
    if not base:
        return ""
    parsed = urlparse(base)
    host = parsed.hostname or ""
    if not host:
        # Opaque / relative — return as-is only if it has no userinfo marker.
        return base.split("@")[-1] if "@" in base else base
    if parsed.port:
        host = f"{host}:{parsed.port}"
    return f"{parsed.scheme}://{host}" if parsed.scheme else host


def status() -> dict:
    """What ``sgctl cp status`` / ``GET /admin/cp`` return (Epic N4).

    Unenrolled and unconfigured gates answer with a clear shape — never an
    error — so an in-cluster push-only gate reads as ``configured: false``
    rather than inventing a probe story.
    """
    from datetime import datetime, timezone

    if not configured():
        return {
            "configured": False,
            "enrolled": False,
            "puller_running": False,
            "message": "STRATIGATE_CP_URL is not set — this gate is not "
                       "pulling from a control plane",
        }

    base = (os.environ.get("STRATIGATE_CP_URL") or "").strip()
    with _lock:
        rt = {k: v for k, v in _runtime.items() if k != "state"}
        st: PullState | None = _runtime.get("state")

    client = build_client(join=False)
    gate_id = (rt.get("gate_id")
               or (client.gate_id if client else "")
               or load_identity().get("gate_id", "")
               or (os.environ.get(GATE_ID_ENV) or "").strip())
    enrolled = bool(client) or bool(gate_id and (
        load_identity().get("credential")
        or _secret(ENROLL_TOKEN_ENV, ENROLL_TOKEN_FILE_ENV)))

    tick = rt.get("last_tick_at")
    tick_iso = None
    if isinstance(tick, (int, float)):
        tick_iso = (datetime.fromtimestamp(tick, tz=timezone.utc)
                    .isoformat().replace("+00:00", "Z"))

    profiles: list[dict] = []
    if st is not None:
        try:
            for row in st.profile_report():
                profiles.append({
                    "profile": row.get("profile"),
                    "active_version": row.get("active_version") or "",
                    "content_sha256": row.get("content_sha256") or "",
                    "policy_version": row.get("policy_version") or "",
                    "state": row.get("state"),
                    "reason": row.get("reason") or "",
                    "upstream_health": row.get("upstream_health"),
                })
        except Exception as exc:  # noqa: BLE001 — status must never 500
            profiles = [{"error": f"{type(exc).__name__}: {exc}"}]

    try:
        poll = float(os.environ.get("STRATIGATE_CP_POLL", "30"))
    except ValueError:
        poll = 30.0

    return {
        "configured": True,
        "enrolled": enrolled,
        "puller_running": bool(rt.get("puller_running")),
        "control_plane": _public_cp(rt.get("cp_base") or base),
        "gate_id": gate_id or "",
        "instance_id": rt.get("instance_id") or "",
        "registered": bool(rt.get("registered")),
        "last_tick_at": tick_iso,
        "last_outcome": rt.get("last_outcome"),
        "last_error": rt.get("last_error") or None,
        "active_version": st.active_version if st else "",
        "content_sha256": st.active_hash if st else "",
        "policy_version": st.policy_version if st else "",
        "profile_outcomes": dict(st.profile_outcomes) if st else {},
        "profiles": profiles,
        "poll_interval": poll,
    }
