"""Per-gate endpoint authentication (ROADMAP Epic A / A2).

Authenticates the MCP endpoint itself — before any MCP message is processed.
Each gate process is provisioned with its own static bearer credential, so
every gate endpoint authenticates independently (process-per-gate isolation).
This COMPOSES with the session-capability model: a bearer token gets you a
connection; session/execution ids still gate what a connected client may do.

Configuration (either; the file wins when both are set):
  STRATIGATE_AUTH_TOKEN       — the credential itself (comma- or
                                newline-separated to accept several at once)
  STRATIGATE_AUTH_TOKEN_FILE  — path to a file holding one credential per
                                line (the k8s Secret-mount shape)

Multiple accepted tokens exist for ROTATION: add the new credential, roll
clients over, remove the old one — no downtime window with zero valid tokens.

A KEY LINE (dev-note 0015, phase 1) is one of:

    3f1a...                    a key; the caller is recorded as the gate
    sha256:9b74...             the SHA-256 of a key, in hex, in place of it
    alice: 3f1a...             a key with the caller's NAME beside it
    alice: sha256:5e88...      the same, hashed

The name is what the gateway says the caller is: it is the identity on the
access token, and from there on the session and the ledger. It is a label
on a key; the gateway has no users. One name may have several keys (to
rotate one); one key may not have two names. Keys are long random strings,
so a plain SHA-256 is enough, and only the hash is kept in memory.

A FILE is re-read when it changes, so a key is added or revoked without a
restart. A file that has become empty, unreadable or malformed keeps the
last good list and is logged: a bad edit neither locks everyone out nor
lets everyone in. Keys given in the environment variable cannot change.

When neither var is set the gate runs OPEN (local dev, plain proxy). The
k8s deployment always sets one — see deploy/k8s/.
"""

import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from pathlib import Path

from fastmcp.server.auth import TokenVerifier
from fastmcp.server.auth.auth import AccessToken

# What an unnamed key's caller is recorded as.
UNNAMED = "gate"
_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._@+-]{0,63}):\s+(\S.*)$")
_HASHED = re.compile(r"^sha256:([0-9a-fA-F]{64})$")


@dataclass(frozen=True)
class Key:
    """One accepted credential: the SHA-256 of the key, and the caller's
    name when the line gave one. The key itself is not kept."""
    digest: str
    name: str | None = None

    @property
    def fingerprint(self) -> str:
        """What is recorded in place of a key: enough to tell two keys
        apart, nothing that helps to guess one."""
        return self.digest[:12]

    def matches(self, presented: str) -> bool:
        return hmac.compare_digest(digest_of(presented), self.digest)


def digest_of(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def parse_key(line: str) -> Key:
    """One key line (see the module's text). Raises ValueError, without
    repeating the key, on a line that is none of the four forms."""
    line = line.strip()
    name = None
    named = _NAME.match(line)
    if named and not line.startswith("sha256:"):
        name, line = named.group(1), named.group(2).strip()
    if line.startswith("sha256:"):
        hashed = _HASHED.match(line)
        if not hashed:
            raise ValueError(
                "a hashed key is 'sha256:' followed by 64 hex digits"
                + (f" (the key named {name!r})" if name else ""))
        return Key(hashed.group(1).lower(), name)
    if not line or any(c.isspace() for c in line):
        raise ValueError(
            "a key line is '<key>', 'sha256:<hex>', or either after "
            "'<name>: '; a key holds no spaces"
            + (f" (the key named {name!r})" if name else ""))
    return Key(digest_of(line), name)


def parse_keys(raw: str) -> list[Key]:
    """Every key in a file's text or an environment value: one per line (or
    between commas). Blank lines and lines starting with '#' are skipped.
    A key written twice under one name is one key; under two names it is an
    error, since the gateway could not say who the caller is."""
    keys: dict[str, Key] = {}
    for part in raw.replace(",", "\n").splitlines():
        part = part.strip()
        if not part or part.startswith("#"):
            continue
        key = parse_key(part)
        seen = keys.get(key.digest)
        if seen is not None and seen.name != key.name:
            raise ValueError(
                f"one key (fingerprint {key.fingerprint}) is listed under two "
                f"names, {seen.name or UNNAMED!r} and {key.name or UNNAMED!r}; "
                "a key belongs to one caller")
        keys[key.digest] = key
    return list(keys.values())


def _parse_tokens(raw: str) -> list[str]:
    """The entries of a key list as written, for callers that only count or
    forward them. To CHECK a key, use parse_keys."""
    parts = [p.strip() for p in raw.replace(",", "\n").splitlines()]
    return [p for p in parts if p and not p.startswith("#")]


def _signature(path: Path):
    stat = path.stat()
    return (stat.st_mtime_ns, stat.st_size, stat.st_ino)


class GateTokenVerifier(TokenVerifier):
    """Verify a static bearer credential and say who the caller is.

    Every key is compared, in constant time, so the check does not leak
    which one matched or how much of a guess was right. The caller's
    identity (`client_id`) is the name beside the key, or "gate" for a key
    with none.

    Built from a list of key lines, or from a file with `from_file`; only
    the file form is re-read when it changes.
    """

    def __init__(self, tokens: list, path: str | Path | None = None):
        keys = parse_keys("\n".join(tokens)) if tokens and isinstance(
            tokens[0], str) else list(tokens)
        if not keys:
            raise ValueError("GateTokenVerifier requires at least one token")
        super().__init__()
        self._keys: list[Key] = keys
        self._path = Path(path) if path else None
        self._seen = None
        if self._path is not None:
            try:
                self._seen = _signature(self._path)
            except OSError:
                pass

    @classmethod
    def from_file(cls, path: str | Path, what: str = "the key file"
                  ) -> "GateTokenVerifier":
        keys = parse_keys(Path(path).read_text())
        if not keys:
            raise ValueError(f"{what} {str(path)!r} contains no tokens")
        return cls(keys, path=path)

    @property
    def keys(self) -> list[Key]:
        self._reload_if_changed()
        return list(self._keys)

    def _reload_if_changed(self) -> None:
        """Take the file's new contents, if it has any that are good."""
        if self._path is None:
            return
        try:
            now = _signature(self._path)
        except OSError as exc:
            now, problem = ("unreadable",), f"cannot be read ({type(exc).__name__})"
        else:
            problem = ""
        if now == self._seen:
            return
        self._seen = now
        if not problem:
            try:
                keys = parse_keys(self._path.read_text())
                if not keys:
                    problem = "holds no keys"
            except (OSError, ValueError) as exc:
                problem = str(exc) if isinstance(exc, ValueError) \
                    else f"cannot be read ({type(exc).__name__})"
        if problem:
            _record("auth.reload_refused", path=str(self._path), reason=problem,
                    detail=f"the last good list of {len(self._keys)} key(s) "
                           "stays in force")
            return
        before = {k.digest for k in self._keys}
        after = {k.digest for k in keys}
        self._keys = keys
        _record("auth.reloaded", path=str(self._path), keys=len(keys),
                added=len(after - before), removed=len(before - after))

    def identify(self, token: str) -> Key | None:
        """The key a presented credential is, or None. Every key is
        compared: stopping at a hit would make timing depend on which slot
        matched."""
        self._reload_if_changed()
        presented = digest_of(token)
        found = None
        for key in self._keys:
            if hmac.compare_digest(presented, key.digest):
                found = key
        return found

    async def verify_token(self, token: str) -> AccessToken | None:
        key = self.identify(token)
        if key is None:
            return None
        return AccessToken(token=token, client_id=key.name or UNNAMED, scopes=[])


def _record(event: str, **facts) -> None:
    try:
        import adminlog
        adminlog.record(event, **facts)
    except Exception:           # a log that cannot be written changes nothing
        pass


def build_verifier_from_env() -> GateTokenVerifier | None:
    """Build the gate's verifier from the environment, or None to run open."""
    path = os.environ.get("STRATIGATE_AUTH_TOKEN_FILE")
    if path:
        return GateTokenVerifier.from_file(path, "STRATIGATE_AUTH_TOKEN_FILE")
    raw = os.environ.get("STRATIGATE_AUTH_TOKEN")
    if raw:
        keys = parse_keys(raw)
        if not keys:
            raise ValueError("STRATIGATE_AUTH_TOKEN is set but contains no tokens")
        return GateTokenVerifier(keys)
    return None
