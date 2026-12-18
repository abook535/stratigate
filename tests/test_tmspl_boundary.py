"""The gateway uses TMSPL's published surface and nothing under it.

`tmspl.gate.Gate` is the interface a host uses. Its engine (`gate.engine`,
`tmspl.engine`) is not part of it and may change without notice. If the
gateway needs something the surface does not offer, the surface is changed,
in tmspl/ (dev-note 0011, section 3).
"""

import re
from pathlib import Path

GATEWAY = Path(__file__).resolve().parent.parent
# A GateHost is reached as `host`, `engine` or `eng` in this code, and its TMSPL
# gate as `.gate`. (`build.Gate.engine` is the GateHost itself: a different
# object that happens to share the word.)
REACH = re.compile(r"tmspl\.engine|tmspl\.callpath"
                   r"|\b(?:host|engine|eng|_engine\(\))\.gate\.engine\b")
# The modules a host is meant to import.
PUBLISHED = {"tmspl.gate", "tmspl.load", "tmspl.lint", "tmspl.migrate",
             "tmspl.model", "tmspl.refusals", "tmspl.results",
             "tmspl.wording", "tmspl.linkage", "tmspl.memory"}
IMPORT = re.compile(r"^\s*(?:from|import)\s+(tmspl(?:\.\w+)?)", re.M)


def _sources():
    for path in sorted(GATEWAY.glob("*.py")) + sorted((GATEWAY / "sgctl").glob("*.py")):
        yield path, path.read_text()


def test_no_gateway_module_reaches_under_the_gate():
    found = [f"{path.name}:{n}: {line.strip()}"
             for path, text in _sources()
             for n, line in enumerate(text.splitlines(), 1)
             if REACH.search(line) and not line.lstrip().startswith("#")
             and "`" not in line]
    assert found == []


def test_only_published_tmspl_modules_are_imported():
    used = {m for _, text in _sources() for m in IMPORT.findall(text)}
    assert used - PUBLISHED - {"tmspl"} == set()
