"""In-pod / host CLI for read-only gateway interrogation (ROADMAP Epic N).

Talks HTTP to a Unix domain socket (preferred) or, for development against a
gate that does not yet bind the control socket, to TCP `/admin` with an
admin bearer. Never mutates the gateway — GET only.
"""

__version__ = "0.1.0"
