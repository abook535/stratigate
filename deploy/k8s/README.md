# stratigate on Kubernetes (local cluster)

A minimal, single-gate deployment of stratigate for a **local** cluster
(kind / k3d / minikube), with **session state kept in memory** and the Service
exposed **in-cluster only** (ClusterIP).

## What's here

| File | Purpose |
| --- | --- |
| `namespace.yaml` | `stratigate` namespace |
| `configmap.yaml` | `stratigate-config`: the policy DSL (mounted as a file) + the upstreams list (injected as an env var) |
| `secret.yaml` | `stratigate-auth`: the gate's bearer credential (mounted as a file; **replace the placeholder**) |
| `deployment.yaml` | the gate — 1 replica, in-memory store, non-root, read-only rootfs, `/healthz`+`/readyz` probes |
| `service.yaml` | ClusterIP `stratigate:8082` |
| `kustomization.yaml` | ties it together; central image-tag knob |

## Design choices (read before scaling)

- **Session data is in memory** (`STRATIGATE_STORE=memory`). Nothing is written
  to disk and **nothing survives a pod restart** — the durable-SQLite rehydrate
  path is off. This is the deliberate ask for this gate.
- **Therefore: one replica.** Sessions live in the pod's process; a second
  replica would not share them, and there is no PVC. The Deployment is
  `replicas: 1` with `strategy: Recreate`. Horizontal scale / HA would need a
  shared store (Postgres/Redis), which is not built yet.
- **Agents connect to a profile, not to root.** The root address (`/sse`)
  serves only the gateway's own tools. Upstream tools and the policy are on the
  profile defined in `deployment.yaml` (`STRATIGATE_PROFILES`), here `main`, at
  `/main/sse`. A gateway with no profile configured serves no upstream tools.
- **ClusterIP only.** Reach it via `kubectl port-forward` (below) or from other
  in-cluster pods at `http://stratigate.stratigate.svc:8082`.
- **The MCP endpoint is authenticated.** Every MCP request must
  carry `Authorization: Bearer <token>`, where the token lives in the
  `stratigate-auth` Secret (mounted at `/etc/stratigate-auth/token`, pointed to
  by `STRATIGATE_AUTH_TOKEN_FILE`). The health probes stay open — kubelet
  cannot send headers. To rotate: append the new token as a second line in the
  Secret, restart, move clients over, remove the old line, restart again.

## 1. Build the image

From the repo root (the development image is built from this repo's working
TMSPL, so the root is handed in as a second source):

```bash
docker build --build-context repo=. -t stratigate:latest stratigate/gateway
```

## 2. Load the image into your local cluster

The Deployment uses `imagePullPolicy: IfNotPresent`, so it uses the local image
and never tries a registry. Pick your tool:

```bash
# kind
kind load docker-image stratigate:latest

# k3d  (use --cluster <name> if not the default)
k3d image import stratigate:latest

# minikube
minikube image load stratigate:latest
```

## 3. Apply

First set a real credential (the checked-in `secret.yaml` holds a placeholder):

```bash
kubectl apply -f namespace.yaml
kubectl -n stratigate create secret generic stratigate-auth \
  --from-literal=token="$(openssl rand -hex 32)"
```

Then apply the rest (kustomize will leave the existing Secret if you delete
`secret.yaml` from `kustomization.yaml`, or just let the placeholder be
overwritten by the command above **after** `apply -k`):

```bash
kubectl apply -k .
# or without kustomize:
kubectl apply -f namespace.yaml -f configmap.yaml -f secret.yaml -f deployment.yaml -f service.yaml
```

## 4. Verify

```bash
kubectl -n stratigate rollout status deploy/stratigate
kubectl -n stratigate get pods

# Startup log should show the in-memory store:
kubectl -n stratigate logs deploy/stratigate | grep -i 'state in'
#   stratigate: policy loaded from /etc/stratigate/policy.yaml (2 pattern(s));
#   state in IN-MEMORY (STRATIGATE_STORE=memory — nothing survives a restart)
```

Port-forward and hit the endpoints:

```bash
kubectl -n stratigate port-forward svc/stratigate 8082:8082

# health probes are open:
curl -s http://127.0.0.1:8082/healthz     # {"status":"ok"}
curl -s http://127.0.0.1:8082/readyz      # {"status":"ok","gated":true}

# the MCP endpoint requires the gate credential:
TOKEN=$(kubectl -n stratigate get secret stratigate-auth -o jsonpath='{.data.token}' | base64 -d)
curl -sN http://127.0.0.1:8082/sse                                   # 401
curl -sN -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8082/sse | head   # event stream
```

Or point any MCP client at `http://127.0.0.1:8082/sse` (SSE) with the bearer
token and call the `ping` tool.

## 5. Configure upstreams (to use gated tools)

By default `upstreams.json` in the ConfigMap is `[]`, so the gate runs but has
no backing upstream MCP servers. To wire some up, edit `configmap.yaml` — for
in-cluster upstreams use their Service DNS:

```yaml
  upstreams.json: |
    [
      {"name": "svc8090", "transport": "sse", "url": "http://demo-mcp.stratigate.svc:8090/sse"},
      {"name": "svc8091", "transport": "sse", "url": "http://approval.stratigate.svc:8091/sse"}
    ]
```

Then re-apply and restart so the pod re-reads config:

```bash
kubectl apply -k .
kubectl -n stratigate rollout restart deploy/stratigate
```

The bundled `policy.yaml` already gates these `svc8090__*` / `svc8091__*` tools;
adjust the policy in the same ConfigMap to match your real upstreams.

## 6. Tear down

```bash
kubectl delete -k .          # or: kubectl delete namespace stratigate
```

## Notes

- **Persistence instead of in-memory?** Drop `STRATIGATE_STORE`, add a
  PersistentVolumeClaim mounted where `STRATIGATE_DB` points, and switch the
  strategy as appropriate. That reintroduces durable sessions + restart
  rehydrate.
- **External access** (Ingress / LoadBalancer) is intentionally omitted — this
  is the in-cluster-only variant.
