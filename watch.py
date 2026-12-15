"""Policy file-watch: reload-from-disk on change (§17 trigger #2; B2).

The k8s policy-edit chain ends here: the console PUTs a new policy to the
control plane → the Gate CR's spec.policy changes → the operator rewrites the
gate's ConfigMap → kubelet syncs the mounted file (~1 min) → THIS watcher
notices and validate-then-swaps it into a new immutable, ledgered version.
In-flight sessions keep their pinned version (D1); only new sessions see it.

Enabled by STRATIGATE_POLICY_WATCH=<poll seconds> (unset/0 = off — local dev
keeps explicit control via the admin reload endpoint). A broken file on disk
NEVER dethrones the running policy: load_policy fails closed and the watcher
just reports it and keeps polling.

ConfigMap updates arrive as an atomic symlink swap, so change detection stats
the RESOLVED target (follow_symlinks) rather than trusting the mount inode.
"""

import os
import sys
import threading
import time
from pathlib import Path

import adminlog
import policy as policy_mod
from current import current_engine


def _signature(path: Path) -> tuple:
    """Cheap change token for a policy file OR directory of fragments."""
    try:
        if path.is_dir():
            parts = []
            for child in sorted(path.rglob("*")):
                if child.is_file():
                    st = child.stat()
                    parts.append((str(child), st.st_mtime_ns, st.st_size))
            return tuple(parts)
        st = path.stat()          # follows symlinks (the ConfigMap case)
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return ("missing",)


def _changed(state: dict, key, path: Path) -> bool:
    """Signature bookkeeping for one watched source. First sight baselines."""
    sig = _signature(path)
    if state.get(key) is None:                # first tick: baseline, no reload
        state[key] = sig
        return False
    if sig == state[key]:
        return False
    state[key] = sig
    return True


def _apply(path: Path, targets: list, label: str) -> bool:
    """Validate the file ONCE, then swap it into every engine in `targets`
    ([(name, engine, subgateway_or_None)]). Fail closed as a unit: an
    invalid file dethrones nothing, anywhere."""
    try:
        candidate = policy_mod.load_policy(path)
    except policy_mod.PolicyError as exc:
        print(f"stratigate: {label} policy file changed but is INVALID — "
              f"keeping the running version. {exc}", file=sys.stderr)
        # (D) Denial, from the other delivery path. The running fingerprint
        # is the only identity a file-fed root policy has, so that is what
        # "still in force" is named by here.
        running = ", ".join(sorted({
            getattr(engine, "policy_version_id", "") or ""
            for _n, engine, _s in targets} - {""}))
        adminlog.record("policy.refused", outcome="rejected",
                        source=f"file {path}", profile=label,
                        phase="lint", reason=str(exc),
                        running_fingerprint=running or "(none)",
                        note="the previous version is still in force")
        for _name, _engine, sub in targets:
            if sub is not None:
                # Reported in the profile's status so the control plane can
                # tell "delivered but refused" from "not delivered yet" —
                # both leave the old sha256 in place.
                sub.reload_error = str(exc)
        return False
    changed = False
    from router import source_sha256
    new_sha256 = source_sha256(path)
    for name, engine, sub in targets:
        previous_sha256 = sub.source_sha256 if sub is not None else ""
        outcome = engine.set_policy(candidate, source=f"file-watch:{path}",
                                    reason="policy file changed on disk")
        if sub is not None:
            # Whatever was applied is what the bytes on disk now are — the
            # control plane compares this against what it published.
            sub.source_sha256 = new_sha256
            sub.reload_error = ""
            # K3: the profile's tags resolve against ITS policy, so a reload
            # rebuilds its surface as part of the reload.
            sub.recompile_surface(candidate)
        if outcome["changed"]:
            changed = True
            print(f"stratigate: [{name}] policy reloaded from {path} -> "
                  f"{outcome['version_id']} (new sessions only; in-flight "
                  f"sessions keep their pinned version)", file=sys.stderr)
            # (B) The policy in force changed. Same event as a control-plane
            # apply, different source — an operator reading this log should
            # not have to know which delivery path a gate happens to use.
            adminlog.record("policy.applied", outcome="accepted",
                            source=f"file {path}", profile=name,
                            fingerprint=outcome.get("version_id", ""),
                            content_sha256=new_sha256,
                            previous_fingerprint=outcome.get("previous") or "(none)",
                            previous_sha256=previous_sha256 or "(none)",
                            note="new sessions only; in-flight sessions "
                                 "keep their pin")
    return changed


def _profiles() -> dict:
    """The subgateways this process serves, or {} when unconfigured. Imported
    lazily: `router` is only ever built by `server.py`, and this module must
    keep working for the single-gate case and for the tests that drive it."""
    try:
        import router
    except ImportError:
        return {}
    return router.SUBGATEWAYS


def check_once(state: dict) -> bool:
    """One poll tick; returns True when any reload was applied. `state`
    carries the last-seen signatures between ticks (kept explicit for tests).

    Three kinds of source, and the reload fans out per source (Epic K):
      * root's file — reloads root's engine AND every profile that INHERITS
        root's policy (K2 built those from root's text once at boot and never
        again; now a root edit reaches them, into their own engines and
        their own ledgers, as a new pinned version each);
      * a profile's OWN file — reloads that profile alone. This is the other half
        of K2's deferred item: a non-root profile's policy no longer needs a
        restart to change, which is what the control plane's per-profile
        publish (K6) relies on;
      * a plain-proxy profile has no source and is never touched.
    """
    profiles = _profiles()
    applied = False

    path = policy_mod.policy_path()
    engine = current_engine()
    if path is not None and _changed(state, "sig", path):
        # The gateway's default policy file. Root holds no policy, so under
        # the server there is no engine of root's to reload; `engine` is only
        # set for a gate built on its own (a test, an embedding).
        targets = ([("root", engine, profiles.get("root"))]
                   if engine is not None else [])
        targets += [(name, sub.engine, sub) for name, sub in profiles.items()
                    if name != "root" and sub.inherits and sub.engine is not None]
        if targets:
            applied |= _apply(path, targets, "default")
        # A profile that uses the default file and could not be built from it
        # (the file was missing or invalid at boot) is built now.
        for name, sub in profiles.items():
            if name != "root" and sub.inherits and not sub.healthy:
                import router
                applied |= router.rebuild_profile(name)
    for name, sub in profiles.items():
        if name == "root" or sub.inherits or sub.source is None:
            continue
        profile_path = Path(sub.source)
        if not sub.healthy:
            # A profile broken at boot (its file missing or invalid): when the
            # file changes, try to BUILD it again rather than reload into an
            # engine it does not have. Success swaps it in under its mount.
            if _changed(state, ("profile", name), profile_path):
                import router
                applied |= router.rebuild_profile(name)
            continue
        if sub.engine is None:
            continue
        if _changed(state, ("profile", name), profile_path):
            applied |= _apply(profile_path, [(name, sub.engine, sub)], name)
    return applied


def start_watcher() -> threading.Thread | None:
    """Start the poll thread if STRATIGATE_POLICY_WATCH is set. Daemon: it
    must never block shutdown."""
    # M5 — ONE WRITER. A gate enrolled with a control plane takes its policy
    # from the pull channel and nothing else. Letting the file-watcher run too
    # would give one engine two writers racing on `set_policy`, which is the
    # coexistence hole I4 left open and which this epic closes by construction
    # rather than by a rule somebody has to remember.
    #
    # Enrolment wins because it is the channel that can be ACKED: the control
    # plane learns what landed. A file swap is invisible to it.
    if (os.environ.get("STRATIGATE_CP_URL") or "").strip():
        print("stratigate: control-plane pull is configured — the policy "
              "file-watcher is DISABLED (one writer per engine). Unset "
              "STRATIGATE_CP_URL to edit policy from disk instead.",
              file=sys.stderr)
        return None
    raw = os.environ.get("STRATIGATE_POLICY_WATCH", "")
    try:
        interval = float(raw) if raw else 0.0
    except ValueError:
        interval = 0.0
    # Something must be watchable: root's file, or at least one profile with a
    # file of its own (a plain-proxy root fronting a gated profile is a real
    # shape — K2's `policy: null` for root is not, but STRATIGATE_POLICY=""
    # plus a profile with its own policy is).
    # (Broken profiles count: their file is exactly what we are waiting on.)
    profile_sources = [s.source for n, s in _profiles().items()
                    if n != "root" and not s.inherits and s.source is not None]
    if interval <= 0 or (policy_mod.policy_path() is None
                         and not profile_sources):
        return None

    def _loop() -> None:
        state: dict = {}
        while True:
            time.sleep(interval)
            try:
                check_once(state)
            except Exception as exc:       # the watcher must survive anything
                print(f"stratigate: policy watcher error: {exc}",
                      file=sys.stderr)

    thread = threading.Thread(target=_loop, name="policy-watch", daemon=True)
    thread.start()
    watched = [str(p) for p in ([policy_mod.policy_path()] + profile_sources) if p]
    print(f"stratigate: watching {', '.join(watched)} for policy "
          f"changes every {interval:g}s", file=sys.stderr)
    return thread
