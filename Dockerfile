# stratigate: policy-gated MCP proxy.
#
# Build from the repository root:
#
#   docker build -t stratigate:<tag> .
#
# Dependencies are declared in pyproject.toml and pinned in uv.lock, and the
# image installs exactly those (`uv sync --frozen`), so it runs the versions
# the tests ran. TMSPL, the policy language and engine, is one of them: it is
# fetched from its GitHub repository at the commit pyproject.toml pins, and
# installed as a built package like fastmcp or httpx.
#
# Runtime config is entirely via env / mounted files (see server.py docstring);
# the image bakes in only what every container needs: bind 0.0.0.0 and a
# non-root user. Storage mode, profiles, policy, and upstreams are set by the
# deployment (see deploy/k8s/). The image ships NO policy and NO profile: with
# neither configured it serves only its own tools at the root address.

# ---- stage 1: install everything the lockfile names into /app/.venv ----------
FROM python:3.12-slim AS deps

# uv provides fast, lockfile-pinned installs. The version is PINNED: `latest`
# is whatever is newest on the day of the build, so the same source could
# build differently, and a replaced tag would be picked up unseen. Raise it on
# purpose, with the lockfile. (Pinning both images by digest is stricter still.)
COPY --from=ghcr.io/astral-sh/uv:0.13.9 /uv /uvx /bin/

# git, to fetch TMSPL from its repository. Only in this stage: the final image
# carries the installed environment, not git.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/app/.venv

WORKDIR /build
COPY pyproject.toml uv.lock ./
# The gateway's own package is only the CLI (`sgctl`), which must be present
# for the project to install and put `sgctl` on PATH.
COPY sgctl ./sgctl
RUN uv sync --frozen --no-dev --no-editable

# ---- stage 2: the gateway -----------------------------------------------------
FROM python:3.12-slim

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/app/.venv/bin:$PATH"

# The installed environment: third-party packages, TMSPL and `sgctl`.
COPY --from=deps /app/.venv /app/.venv

# Application source: the flat gateway modules, run from /app, NAMED ONE BY
# ONE. `COPY . .` took whatever was in the folder, and a gateway run from a
# checkout keeps its state there: its control-plane credential, saved
# policies, the admin log, local upstream addresses. Anyone who can pull an
# image can read every file in it. tests/test_image_contents.py fails when
# this list and what server.py loads differ, so a new module is not forgotten.
# Not copied, on purpose: sandbox.py and sandbox_host.py (switched off), and
# upstreams.json / inject.json / profiles.json / any policy (the deployment
# supplies configuration).
COPY admin.py adminlog.py app.py approve.py authn.py \
     build.py callers.py cpclient.py ctl.py current.py dispatcher.py \
     enrollment.py gate.py gateway.py gwrefusals.py health.py \
     host.py inject.py linkage.py mcpresult.py netguard.py \
     outbound.py policy.py policyfiles.py profiles.py router.py \
     server.py store.py storeselect.py surface.py toolnames.py \
     upstreams.py watch.py \
     ./

# Local control socket dir (Epic N), writable by the non-root runtime user.
RUN mkdir -p /var/run/stratigate && chown 1000:1000 /var/run/stratigate

# The STATE directory: what a gateway managed by a control plane must still
# have after a restart (who it is, and the last policy applied to each
# profile). Mount a volume here and a restarted gateway serves from what it
# saved without waiting for the control plane; with nothing mounted it works
# the same, only each start begins with nothing saved. Private to the runtime
# user: a saved policy can carry credentials.
RUN mkdir -p /var/lib/stratigate && chown 1000:1000 /var/lib/stratigate \
    && chmod 0700 /var/lib/stratigate
VOLUME /var/lib/stratigate

# Container defaults: bind all interfaces so the Service can reach the pod.
# Everything else (STRATIGATE_STORE, STRATIGATE_POLICY, STRATIGATE_UPSTREAMS)
# is supplied by the deployment.
ENV STRATIGATE_HOST=0.0.0.0 \
    STRATIGATE_PORT=8082 \
    STRATIGATE_TRANSPORT=sse \
    STRATIGATE_CTL_SOCKET=/var/run/stratigate/ctl.sock

EXPOSE 8082

# Run unprivileged. /app is owned by root and only read at runtime; the
# in-memory store writes nothing to disk. The only directory written is the
# state volume above (and the control socket's).
USER 1000:1000

CMD ["/app/.venv/bin/python", "server.py"]
