# remote-tunnel

A self-hosted tunnel for remote development: open a folder on a bare-metal machine or
inside a Kubernetes pod from your editor, through a server you run yourself, with no
inbound ports on the machine.

This repository holds the Go side and its Kubernetes deployment:

| Component | What it does |
|---|---|
| `tunnel-server` | Management API (tunnels, ports, endpoints, access tokens) and the relay that hosts and clients meet through |
| `tunnel-agent` | Runs next to the code. Connects out to the server, forwards local ports and, with `-vscode`, starts VS Code Servers for editors |
| `tunnel-operator` | Kubernetes operator that turns `Workspace` resources into development pods running the agent |
| `charts/remote-tunnel` | Helm chart installing the server, the operator and the CRDs |

The editor side is the [vscode-extension](https://github.com/remote-tunnel/vscode-extension)
extension.

> **Status:** early and experimental; the `v1alpha1` APIs may change. The server keeps
> tunnels in memory (lost on restart) or, in Kubernetes, in `Tunnel` resources. Editor
> users sign in with static tokens from a users file or, in the browser, with an OpenID
> Connect provider; agents in pods use ServiceAccount tokens. The server runs as a single process: hosts connect to one relay, so it does
> not scale out yet.

## How it works

```mermaid
flowchart LR
  subgraph editor["VSCodium, VS Code, Cursor, Antigravity IDE"]
    ext["vscode-extension"]
  end
  subgraph server["tunnel-server"]
    api["Management API /tunnels<br/>tunnels in memory or<br/>in Tunnel resources"]
    relay["Relay<br/>/api/v1/Client/Connect<br/>/api/v1/Host/Connect"]
  end
  subgraph host["Bare metal, VM or pod"]
    agent["tunnel-agent -vscode"]
    vss["VS Code Server<br/>~/.vscode-server/servers, ..."]
    ports["Local ports<br/>127.0.0.1"]
  end
  ext -- "HTTPS: find tunnel,<br/>get connect token" --> api
  ext -- "WSS: relay client" --> relay
  api -- "HTTPS: register or read tunnel<br/>(dialed by the agent)" --- agent
  relay -- "WSS: relay host<br/>(dialed by the agent)" --- agent
  agent -- "downloads, starts" --> vss
  agent -- forwards --> ports
```

Inside the relay connections the extension and the agent speak SSH end to end; the
extension asks the agent, over the VS Code CLI control protocol on tunnel port 31545, to
start the server matching the editor.

Opening a remote window:

```mermaid
sequenceDiagram
  participant E as Editor + extension
  participant S as tunnel-server
  participant A as tunnel-agent
  participant V as VS Code Server
  A->>S: register or read the tunnel, connect to the relay as its host
  E->>S: look the tunnel up, get a connect token
  E->>S: connect to the relay as a client
  S->>A: new client-ssh-session-stream channel
  E->>A: end-to-end SSH, open forwarded port 31545
  E->>A: control protocol "serve" (commit, quality, vst_server_app)
  A->>V: download if missing, start
  A-->>E: serverlog: download progress
  loop every server connection of the window
    E->>A: servermsg / serverclose
    A->>V: bytes of the connection
  end
```

- Both ends only make outbound connections, so the agent works behind NAT and inside a
  pod.
- The wire protocols are compatible with the Dev Tunnels V1 relay protocol and the VS Code
  CLI control protocol (`code tunnel`), as published in the MIT-licensed
  [microsoft/dev-tunnels](https://github.com/microsoft/dev-tunnels) SDKs and
  [microsoft/vscode](https://github.com/microsoft/vscode) CLI sources. The test suite runs
  Microsoft's SDKs against this implementation.
- Traffic between the editor and the agent is end-to-end encrypted SSH; the relay only
  forwards bytes.

This project is not affiliated with or endorsed by Microsoft.

## Quick start

Requires Go 1.27 or later.

```sh
go build -o tunnel-server ./cmd/tunnel-server
go build -o tunnel-agent ./cmd/tunnel-agent
```

Run the server with a users file (`{"users":[{"name":"alice","token":"<random secret>"}]}`)
and a signing key (32 or more random bytes, base64-encoded):

```sh
openssl rand -base64 32 > signing-key
./tunnel-server -listen :8080 -public-url https://tunnel.example.com \
  -users-file users.json -signing-key-file signing-key
```

It serves plain HTTP; put it behind a TLS-terminating proxy that forwards WebSocket
upgrades.

Run the agent on the machine to develop on:

```sh
export VSTUNNEL_TOKEN=<the user's token>
./tunnel-agent -server https://tunnel.example.com -tunnel my-box -vscode
```

With `-vscode` the agent downloads and starts the VS Code Server matching the editor that
connects, which the extension tells it: VSCodium, Microsoft's VS Code (stable and
Insiders), Cursor or Antigravity IDE. Each server is installed under that
editor's own server folder, as its remote-SSH support would: `~/.vscode-server/servers`,
`~/.vscodium-server/servers`, `~/.cursor-server/servers`,
`~/.antigravity-ide-server/servers` (`-vscode-server-dir` puts them all elsewhere), next to
the data and extensions the servers keep there. The editor shows download progress.

The agent starts every server with `--accept-server-license-terms`. Only VSCodium's server
is free software: Microsoft's, Cursor's and Antigravity IDE's have license terms of their
own, and whoever runs the agent accepts them on behalf of the people whose editors
connect. `-vscode-server-default` picks the server for editors that do not say which they
are (older versions of the extension; default `vscodium`). `-vscode-server-url` and
`-vscode-server-binary` name a server of your own, a mirror for example, for every editor;
other editors, such as a Code - OSS you built yourself, need them.
See `tunnel-agent -h`.

## Running in Kubernetes

In a cluster the server can keep its tunnels in `Tunnel` resources
(`remote-tunnel.github.io/v1alpha1`) instead of memory, so they survive restarts and can
be managed with `kubectl`:

```yaml
apiVersion: remote-tunnel.github.io/v1alpha1
kind: Tunnel
metadata:
  name: my-box            # the tunnel id
spec:
  owner: alice
  host:
    serviceAccount: my-box-agent
```

- `-store kubernetes` keeps tunnels in the server pod's namespace (or `-namespace`).
  The server needs the role in [`config/rbac/role.yaml`](config/rbac/role.yaml) there;
  the CRD is in [`config/crd/bases`](config/crd/bases).
- `-token-review-audience remote-tunnel` also accepts Kubernetes tokens issued for that
  audience, checked with the TokenReview API (bind the server to `system:auth-delegator`).
  An agent in a pod then needs no user token: it runs with `-managed` and
  `-token-file` pointing at a projected ServiceAccount token for that audience, and may
  serve the Tunnel whose `spec.host.serviceAccount` names its ServiceAccount, but not
  change or delete it, nor its ports.
- `-oidc-issuer-url https://dex.example.com -oidc-client-id remote-tunnel` also accepts
  ID tokens of that OpenID Connect provider. Users are named by the `email` claim
  (`-oidc-username-claim`; the address must be verified) and get groups from
  `-oidc-groups-claim`; `-oidc-required-groups` admits only members of the groups
  listed, and `-oidc-ca-file` trusts a private CA. Names and groups starting with
  `system:` are refused, there and in the users file. The server starts even when
  the provider is down, and takes OIDC sign-ins once it answers. Clients read the
  provider and client ID from `GET /.well-known/remote-tunnel`. See
  [the design](docs/design/oidc-rbac.md).
- Users may do anything with their own tunnels. `AccessPolicy` resources in the
  server's namespace grant users and groups access to others' tunnels: `get`,
  `connect`, `update`, `delete` (the last three include `get`), picked by name, owner
  and label selector, and `create`. Policies only add access, and only a tunnel's host
  may serve it. A Workspace's labels are copied to its Tunnel, so a selector can pick
  workspaces by team. `-default-create=false` lets only users a policy allows create
  tunnels; with `-store memory`, `-access-policy-file` reads the same resources from a
  file. Examples: [`deploy/k8s/access-policy.yaml`](deploy/k8s/access-policy.yaml).
  A Workspace can also be shared from its own `spec.access`; the operator turns each
  entry into an `AccessPolicy` for that workspace, owned by it (see
  [`deploy/k8s/example.yaml`](deploy/k8s/example.yaml)).
- A managed agent reads the tunnel's ports when it connects; after changing
  `spec.ports`, restart the agent (or its pod) to expose the new set.
- Each Tunnel's `HostConnected` condition tells whether a host is connected
  (`kubectl get tun` shows it). Deleting a Tunnel drops its host. Only the server process
  a host is connected to knows it, so the server runs as a single replica.

### Workspaces

`tunnel-operator` turns a `Workspace` into a development environment: a pod running your
image with the agent in it, the ServiceAccount the agent authenticates as, the Tunnel it
serves and, optionally, a PersistentVolumeClaim for `/workspace`. The Workspace's name is
the tunnel id, so its owner sees it in the editor and connects with a click.
`status.uri` is the `vscode-remote://` URI of the folder; when the operator knows the
server's public URL (`-public-url`, the chart's `server.publicURL`) the URI names that
server too (`vstunnel+<name>.<hex>`), so it opens in an editor that has a token for that
server without choosing it first. It never contains a token.

```mermaid
flowchart LR
  ws["Workspace alice-dev"]
  op["tunnel-operator"]
  sa["ServiceAccount"]
  tun["Tunnel alice-dev<br/>spec.host: the ServiceAccount"]
  pvc["PersistentVolumeClaim<br/>/workspace, with spec.storage"]
  pod["Pod: your image<br/>init container installs tunnel-agent,<br/>which runs -managed -vscode"]
  srv["tunnel-server<br/>-store kubernetes"]
  op -- "watches, sets status.uri and phase" --> ws
  op -- creates --> sa
  op -- creates --> tun
  op -- creates --> pvc
  op -- creates --> pod
  pod -- "projected ServiceAccount token, checked with TokenReview" --> srv
  srv -- "reads, sets HostConnected" --> tun
```

```yaml
apiVersion: remote-tunnel.github.io/v1alpha1
kind: Workspace
metadata:
  name: alice-dev
spec:
  owner: alice
  image: ghcr.io/acme/dev-go:1.27   # needs glibc and CA certificates
  storage: { size: 20Gi, retainOnDelete: true }
  vscode: { server: vscode }        # server for editors that do not say which they are
  ports: [{ port: 3000, protocol: http }]
  # command: [my-daemon]            # optional: runs next to the agent
```

[`deploy/k8s/example.yaml`](deploy/k8s/example.yaml) is a complete Workspace with every
field explained, ready to apply once the chart is installed:

```sh
kubectl apply -n remote-tunnel -f deploy/k8s/example.yaml
kubectl get workspace alice-dev -n remote-tunnel   # PHASE becomes Running
```

- Workspaces must live in the tunnel server's namespace, where the operator runs; it
  needs the role in [`config/rbac/operator/role.yaml`](config/rbac/operator/role.yaml)
  there.
- An init container copies the agent into the pod (`tunnel-agent install DIR`), and the
  agent takes over the container's entrypoint: the image's own entrypoint and command do
  not run. To run a process next to the agent, give it as `command` and `args`; the agent
  runs it as `tunnel-agent ... -- command args` and the container restarts when it
  exits.
- The operator needs `-server-url`, the server's URL as seen from pods, and
  `-agent-image`, an image holding the agent at `/tunnel-agent` (or `-agent-command`).
  The repository's `Dockerfile` builds that image (target `tunnel-agent`); see
  [Container images](#container-images). The development setup below copies the agent
  from the node instead (`-agent-host-path`).
- Anyone who can create Workspaces or Tunnels in the server's namespace can name any
  user as their owner, and that user's editor then lists a machine they control. Give
  write access to those resources in that namespace to administrators only.
- A change to the operator that changes the pods it builds, such as new agent flags,
  replaces every workspace pod when the new operator starts, closing open editor
  sessions. Upgrade the operator when that is acceptable.
- A change to the Workspace replaces its pod. With `retainOnDelete` the claim outlives
  the Workspace, and a new Workspace of the same name takes it over.
- `status.phase` is `Pending` until the pod runs, `Starting` until its agent connects,
  then `Running`; the `Ready` condition says why it is not ready, for example
  `ImagePullBackOff`.
- A larger `storage.size` grows the claim if its storage class can expand volumes;
  otherwise the `StorageResized` condition reports the refusal and the workspace keeps
  running on the claim as it is.

The API types live in `api/v1alpha1`. After changing them or their kubebuilder markers,
regenerate the DeepCopy code and the manifests with `make generate manifests`; it also
copies the CRDs and RBAC rules into the Helm chart.

### Installing with Helm

[`charts/remote-tunnel`](charts/remote-tunnel) installs the CRDs, the server and the
operator into one namespace:

Editors outside the cluster reach the server in one of two ways, chosen with
`server.expose`: on a node port (`NodePort`, the default) or through an Ingress
(`Ingress`). Workspace agents always use the in-cluster Service.

```sh
# On node port 30080 of every node, without an ingress controller (plain HTTP)
helm install remote-tunnel charts/remote-tunnel --namespace remote-tunnel --create-namespace \
  --set server.publicURL=http://192.0.2.10:30080

# Through an Ingress, with TLS terminated there; the Service stays ClusterIP
helm install remote-tunnel charts/remote-tunnel --namespace remote-tunnel --create-namespace \
  --set server.publicURL=https://tunnel.example.com \
  --set server.expose=Ingress --set server.ingress.host=tunnel.example.com
```

- The relay keeps WebSockets open while an editor is connected, so the ingress
  controller must pass WebSocket upgrades through. The relay pings every 30 seconds,
  which keeps connections from looking idle to controllers with longer idle timeouts;
  a controller that caps a connection's total lifetime needs that raised. Tested
  with Traefik v3.8 and its default timeouts (see
  [`ci/ingress-values.yaml`](charts/remote-tunnel/ci/ingress-values.yaml)).
- A node port serves plain HTTP, so access tokens cross the network unencrypted; keep
  it to trusted networks or put TLS in front. The port is `server.service.nodePort`
  (30080 by default). Set it to `null` to let Kubernetes pick a free one: install with
  a provisional `server.publicURL` (it is required), then look the port up and
  `helm upgrade` with the real address.
- `server.relayURLFromRequest` (on by default) hands every caller relay URLs under
  the address it used, which is what lets editors and in-cluster agents reach the
  same server under different names.

- Editor users come from `server.auth.users` or a Secret named by
  `server.auth.existingSecret` (key `users.json`); agents in workspace pods use
  ServiceAccount tokens (`server.auth.tokenReview`). OIDC is off unless
  `server.oidc.issuerURL` is set; `server.oidc.caBundle` holds a private CA.
- `accessPolicies.defaultCreate: false` lets only users an `AccessPolicy` allows create
  tunnels. Helm does not add new CRDs on upgrade: after upgrading from a release
  without `AccessPolicy`, apply the chart's `crds/` and restart the server (it runs
  without policies until it finds the CRD at startup).
- The token signing key is generated at install and kept on upgrades, unless
  `server.signingKey.existingSecret` names one. When the chart is only rendered
  (`helm template`, or a GitOps tool that renders it), name an existing Secret: a
  render cannot look the generated key up, so each one would replace it and invalidate
  every issued token.
- The server always runs as one replica and is replaced, not rolled, on upgrade.
- The images default to `ghcr.io/remote-tunnel/tunnel-{server,operator,agent}` tagged
  with the chart's appVersion; see [Container images](#container-images). On a
  single-node development cluster, `devHostPath.enabled=true` runs the binaries from a
  node directory instead; see
  [`ci/dev-hostpath-values.yaml`](charts/remote-tunnel/ci/dev-hostpath-values.yaml).
- Helm installs the CRDs in `crds/` but never upgrades or deletes them: after a chart
  upgrade that changes them, apply `charts/remote-tunnel/crds/` yourself.

`make chart-lint` lints the chart and renders it with its test values.

## Trying it on a local Kubernetes cluster

[`scripts/k8s-dev.sh`](scripts/k8s-dev.sh) deploys the server, the operator, a
development pod with the agent and the Workspace `k8s-dev-ws` to a single-node cluster in
a [lima](https://lima-vm.io) VM, using
[`deploy/k8s/dev-hostpath.yaml`](deploy/k8s/dev-hostpath.yaml):

```sh
scripts/k8s-dev.sh up      # build, deploy, port-forward to 127.0.0.1:18080
scripts/k8s-dev.sh status
scripts/k8s-dev.sh down
```

## Container images

The [`Dockerfile`](Dockerfile) builds one image per binary, each alone at `/<name>` in
a distroless static image that runs as uid 65532:

```sh
docker buildx build --target tunnel-server   -t <registry>/tunnel-server:<tag> .
docker buildx build --target tunnel-operator -t <registry>/tunnel-operator:<tag> .
docker buildx build --target tunnel-agent    -t <registry>/tunnel-agent:<tag> .
```

[`.github/workflows/images.yml`](.github/workflows/images.yml) builds them for
linux/amd64 and linux/arm64 on every pull request, and on a tag `v<version>` pushes
them to `ghcr.io/<owner>/tunnel-*:<version>` and `:<major>.<minor>`. The tag must
equal the chart's `appVersion`, so the chart finds its images; the workflow refuses
any other. New GitHub packages
are private: make them public, or give the cluster an `imagePullSecrets` entry.

## Tests

```sh
go test -race ./...
```

The interoperability tests run Microsoft's SDKs and are skipped unless their npm
dependencies are installed:

```sh
(cd internal/plainssh/testdata/msssh && npm install)
(cd internal/relay/testdata/sdk && npm install)
```

The end-to-end test with the editor extension needs a compiled checkout of it; see
`internal/agent/extension_e2e_test.go`.

[CI](.github/workflows/ci.yml) runs `gofmt`, `go vet` and the tests on every pull
request, plus `make verify-manifests` (generated files and the chart's copies of them
are current) and `make chart-lint`.

## Layout

| Path | Contents |
|---|---|
| `cmd/` | The server, the agent and the operator |
| `internal/plainssh` | The unencrypted SSH subset spoken between hosts and the relay |
| `internal/relay` | Relay endpoints for hosts and clients |
| `internal/management`, `internal/token` | Management API and tunnel access tokens |
| `internal/agent` | The host: relay connection, end-to-end SSH, port forwarding, VS Code Servers |
| `internal/controlproto` | VS Code CLI control protocol messages |
| `internal/mgmtclient`, `internal/wsstream`, `internal/server` | Client of the management API, WebSocket streams, server assembly |
| `api/v1alpha1`, `internal/kubestore`, `internal/kubeauth` | Tunnel and Workspace types, the Kubernetes store, TokenReview authentication |
| `internal/oidcauth` | Authentication with ID tokens of an OpenID Connect provider |
| `internal/accesspolicy` | `AccessPolicy` resources, from the API or a file, as the management API's policies |
| `internal/controller` | The operator's Workspace controller |
| `config/`, `charts/remote-tunnel` | Generated CRDs and RBAC, the Helm chart |
| `deploy/k8s` | An example Workspace, the development setup's manifests |
| `Dockerfile`, `.github/workflows` | Container images, CI and image publishing |

## License

[Apache License 2.0](LICENSE).
