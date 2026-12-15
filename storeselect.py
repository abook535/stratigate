"""Which store this gateway runs with, from STRATIGATE_DB / STRATIGATE_DEV /
STRATIGATE_STORE. Stratigate's own business, not the policy language's."""

from __future__ import annotations

import os
from pathlib import Path

_HERE = Path(__file__).parent



def db_path() -> Path:
    env = os.environ.get("STRATIGATE_DB")
    return Path(env) if env else _HERE / "stratigate.db"


_TRUTHY = {"1", "true", "yes", "on"}


def dev_mode() -> bool:
    return (os.environ.get("STRATIGATE_DEV") or "").strip().lower() in _TRUTHY


def in_memory() -> bool:
    """Whether to run against an ephemeral in-memory database — nothing touches
    disk and nothing survives a restart. Selected by any of:

      * STRATIGATE_STORE=memory  — explicit and intention-revealing; the right
        switch for a deployment that deliberately keeps session state in memory
        (e.g. the Kubernetes manifests under deploy/k8s/);
      * STRATIGATE_DB=:memory:   — sqlite's in-memory DSN, passed straight
        through;
      * STRATIGATE_DEV truthy     — dev mode (kept as a back-compat alias).
    """
    if (os.environ.get("STRATIGATE_STORE") or "").strip().lower() == "memory":
        return True
    if (os.environ.get("STRATIGATE_DB") or "").strip().lower() in {":memory:", "memory"}:
        return True
    return dev_mode()
