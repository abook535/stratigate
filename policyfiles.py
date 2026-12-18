"""Where this gateway finds its policy files, and where it keeps its state.

Stratigate's own business, not the policy language's.

THE DEFAULT POLICY FILE (a gateway that is NOT managed by a control plane).
A profile that names no policy of its own uses this one:

  1. STRATIGATE_POLICY env var: a policy file OR directory ("" = no policy)
  2. policy.yaml / policy.yml / policy.json next to this file
  3. policy.d/ directory next to this file

THE STATE DIRECTORY (a gateway that IS managed by a control plane). What the
gateway must still have after a restart lives in one directory, which is meant
to be a mounted volume:

  <state>/.gate-identity.json     who the control plane said this gateway is
  <state>/policies/<profile>.yaml the last policy applied to each profile
  <state>/policies/index.json     who published them, and their hashes
  <state>/admin.log               the administrative record

At boot a managed gateway builds each profile from its saved policy and starts
serving; it does not wait for the control plane, which is then asked for
anything newer in the background (enrollment.py). With no volume mounted the
directory does not survive, nothing is found at the next boot, and every
profile waits for the control plane: correct, only slower.

Policy lives under a profile. Root holds none, so there is no "root policy" to
find here.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from pathlib import Path

_HERE = Path(__file__).parent



# Where the image expects a volume. Used only when it exists and is writable,
# so a source checkout or a read-only container falls through to the next.
_IMAGE_STATE = Path("/var/lib/stratigate")

SAVED_DIR = "policies"
_INDEX = "index.json"
_index_lock = threading.Lock()


def state_dir() -> Path:
    """The one directory this gateway keeps durable state in.

      1. STRATIGATE_STATE_DIR
      2. the directory of STRATIGATE_POLICY_CACHE, the older name for the
         same intent (the operator's manifests set it to the gate's volume,
         or to the pod's /tmp)
      3. /var/lib/stratigate, when that exists and is writable (the image
         declares it as a volume)
      4. beside this file (a source checkout)
    """
    env = (os.environ.get("STRATIGATE_STATE_DIR") or "").strip()
    if env:
        return Path(env)
    cache = (os.environ.get("STRATIGATE_POLICY_CACHE") or "").strip()
    if cache:
        return Path(cache).parent
    if _IMAGE_STATE.is_dir() and os.access(_IMAGE_STATE, os.W_OK):
        return _IMAGE_STATE
    return _HERE


def saved_policy_path(profile: str) -> Path:
    """Where the last policy applied to `profile` is kept."""
    if not profile or "/" in profile or "\\" in profile \
            or profile.startswith("."):
        raise ValueError(f"not a profile name: {profile!r}")
    return state_dir() / SAVED_DIR / f"{profile}.yaml"


def _write_private(path: Path, text: str) -> None:
    """Write-then-rename, and never readable by anyone else at any moment:
    the temporary file is created 0600 under a name nobody can predict."""
    import tempfile
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read_index() -> dict:
    try:
        data = json.loads((state_dir() / SAVED_DIR / _INDEX).read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_policy(profile: str, body: str, *, control_plane: str, gate_id: str,
                version: str, content_sha256: str) -> bool:
    """Keep the policy just applied to `profile`, with who published it.

    Called only with bytes that passed the hash check and the lint. Best
    effort: a directory that cannot be written costs a slower next boot, not
    this one. Returns whether it was kept.

    A policy is only ever used again by the gateway it was published to
    (`load_saved`), so the index records the control plane and the gate id.
    When either changes, what was saved for the previous one is dropped.
    """
    try:
        path = saved_policy_path(profile)
        with _index_lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(path.parent, 0o700)
            except OSError:
                pass
            index = _read_index()
            if index.get("control_plane") != control_plane \
                    or index.get("gate_id") != gate_id:
                index = {"control_plane": control_plane, "gate_id": gate_id,
                         "profiles": {}}
            _write_private(path, body)
            index.setdefault("profiles", {})[profile] = {
                "version": version, "content_sha256": content_sha256,
                "saved_at": time.time()}
            _write_private(path.parent / _INDEX,
                           json.dumps(index, indent=1, sort_keys=True))
        return True
    except (OSError, ValueError) as exc:
        print(f"stratigate: could not save profile {profile!r}'s policy under "
              f"{state_dir()}: {exc} — it will be fetched again at the next "
              "boot", file=sys.stderr)
        return False


def load_saved(profile: str, *, control_plane: str, gate_id: str
               ) -> dict | None:
    """The policy saved for `profile`, if it is still this gateway's to use.

    None unless ALL of these hold: it was saved for this control plane and
    this gate id, the file is there, and its bytes still hash to what was
    recorded when it was saved. A volume that came from another gateway, or
    a file edited or damaged on disk, is not trusted: the profile then waits
    for the control plane, exactly as it would with nothing saved.
    """
    if not control_plane or not gate_id:
        return None
    index = _read_index()
    if index.get("control_plane") != control_plane \
            or index.get("gate_id") != gate_id:
        return None
    entry = (index.get("profiles") or {}).get(profile)
    if not isinstance(entry, dict):
        return None
    try:
        path = saved_policy_path(profile)
        body = path.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return None
    if hashlib.sha256(body.encode("utf-8")).hexdigest() \
            != entry.get("content_sha256"):
        return None
    return {"path": path, "body": body, "version": entry.get("version", ""),
            "content_sha256": entry.get("content_sha256", "")}


def policy_path() -> Path | None:
    """The gateway's DEFAULT policy file or directory, or None.

    A profile that names no policy of its own uses this. STRATIGATE_POLICY=""
    is an explicit "no policy" and short-circuits the search.

    A gateway managed by a control plane (STRATIGATE_CP_URL set) has no
    default file at all: the only policy a managed profile runs is one the
    control plane gave it, kept under the state directory (`load_saved`).
    Searching beside the module there would let a managed gateway gate on
    whatever file happened to be lying in the image."""
    env = os.environ.get("STRATIGATE_POLICY")
    if env is not None:
        return Path(env) if env.strip() else None
    if (os.environ.get("STRATIGATE_CP_URL") or "").strip():
        return None
    for candidate in (_HERE / "policy.yaml", _HERE / "policy.yml",
                      _HERE / "policy.json", _HERE / "policy.d"):
        if candidate.exists():
            return candidate
    return None
