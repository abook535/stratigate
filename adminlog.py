"""The ADMINISTRATIVE event log — what CHANGED, not what happened.

stderr carries the service log: request lines, probe traffic, the ordinary
noise of a process doing its job. That is the wrong place to go looking for
*when did this gate connect to a control plane*, *which policy version is live
and when did it land*, *who was refused* — on a gate serving real traffic those
lines are buried within minutes, and the readiness probe alone writes a line
every five seconds.

This file is the other half, and it is deliberately a SEPARATE FILE rather than
a log level: a small number of events an operator or an auditor goes looking
for on purpose. The format is built to be skimmed by a person scanning for a
change, not grepped by a machine — a banner, a timestamped event name, aligned
fields, and a blank line between entries, so one event is one visual block.

Where it goes
-------------
`STRATIGATE_ADMIN_LOG`, else `admin.log` beside the policy cache. In a
container with a read-only root filesystem that default is unwritable, so the
k8s manifests point it at the writable volume.

If the file cannot be written the event is NOT dropped — it goes to stderr
instead, prefixed the same way. A silent audit log is worse than an ugly one,
and "the log was unwritable" is itself something the operator needs to see.
"""

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import policy as policy_mod

ADMIN_LOG_ENV = "STRATIGATE_ADMIN_LOG"

# Wide enough to be unmistakable against wrapped service-log lines, narrow
# enough to survive an 80-column terminal.
BANNER = "*" * 72


def log_path() -> Path:
    override = os.environ.get(ADMIN_LOG_ENV)
    if override:
        return Path(override)
    return policy_mod.state_dir() / "admin.log"


def format_event(event: str, fields: dict, *, at: datetime | None = None) -> str:
    """One rendered block, including its trailing blank line.

    Pure, so the format is testable without touching a filesystem.
    """
    stamp = (at or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [BANNER, f"{stamp}  {event}"]
    width = max((len(k) for k in fields), default=0)
    for key, value in fields.items():
        if value is None or value == "":
            continue          # an absent field is noise, not information
        lines.append(f"  {key.ljust(width)}  {value}")
    return "\n".join(lines) + "\n\n"


def record(event: str, **fields) -> None:
    """Append one administrative event. Never raises.

    `event` is a dotted name (`cp.connected`, `policy.applied`) so the log can
    be filtered by prefix later without reformatting it now.
    """
    block = format_event(event, fields)
    path = log_path()
    try:
        with path.open("a", encoding="utf-8") as fh:
            fh.write(block)
    except OSError as exc:
        # Fall back rather than lose it, and say why once, at the event.
        print(f"{block}  (admin log {path} unwritable: {exc})\n",
              file=sys.stderr, end="")
