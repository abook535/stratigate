"""What the gateway image is built from (security review 2026-12-08, finding
14 and GPT's note on the image).

Docker is not run here. These check the Dockerfile's text: that it names the
files it copies, that the names are exactly what `server.py` loads, and that
the build tool is a pinned version.
"""

import ast
import re
from pathlib import Path

GATEWAY = Path(__file__).parent.parent
DOCKERFILE = (GATEWAY / "Dockerfile").read_text()


def _loaded_by(entry: str) -> set[str]:
    """Every gateway module `entry` imports, directly or through another."""
    modules = {p.stem for p in GATEWAY.glob("*.py")}
    seen: set[str] = set()
    todo = [entry]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        for node in ast.walk(ast.parse((GATEWAY / f"{name}.py").read_text())):
            if isinstance(node, ast.Import):
                found = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                found = [node.module.split(".")[0]]
            else:
                continue
            todo += [f for f in found if f in modules]
    return seen


def _final_stage() -> str:
    return DOCKERFILE[DOCKERFILE.rindex("\nFROM "):]


def _copied() -> set[str]:
    """Sources of every COPY in the final stage that takes from the folder."""
    joined = _final_stage().replace("\\\n", " ")
    out: set[str] = set()
    for line in joined.splitlines():
        if line.startswith("COPY ") and "--from=" not in line:
            out.update(line.split()[1:-1])
    return out


def test_the_image_copies_named_files_and_never_the_whole_folder():
    copied = _copied()
    assert copied, "the final stage copies nothing from the gateway folder"
    for source in copied:
        assert source not in (".", "./", "*") and "*" not in source, source
        assert source.endswith(".py"), f"{source} is not a module"


def test_the_image_copies_exactly_what_the_server_loads():
    assert _copied() == {f"{m}.py" for m in _loaded_by("server")}


def test_what_a_local_gateway_leaves_behind_is_not_copied():
    copied = _copied()
    for never in ("upstreams.json", "inject.json", "profiles.json", "admin.log",
                  "stratigate.db", ".gate-identity.json", "policy.yaml",
                  "sandbox.py", "sandbox_host.py", "SECURITY.md"):
        assert never not in copied


def test_the_ignore_file_names_state_and_credentials_as_a_second_guard():
    ignored = (GATEWAY / ".dockerignore").read_text().splitlines()
    for entry in (".gate-identity.json", "policies/", "upstreams.json", "*.log",
                  ".env", "*.db"):
        assert entry in ignored, entry


def test_the_build_tool_is_a_pinned_version():
    tags = re.findall(r"astral-sh/uv:(\S+)", DOCKERFILE)
    assert tags, "the Dockerfile no longer takes uv from its image"
    for tag in tags:
        assert re.fullmatch(r"\d+\.\d+\.\d+(@sha256:[0-9a-f]{64})?", tag), tag
