# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

The Go side of a self-hosted "VS Code tunnel": `tunnel-server` (management API plus relay),
`tunnel-agent` (runs next to the code, starts VS Code Servers) and `tunnel-operator`
(Kubernetes controller for `Workspace` resources), plus the Helm chart. The editor side is
the sibling repository `../vscode-extension`. The wire protocols are compatible with the
Dev Tunnels V1 relay protocol and the VS Code CLI control protocol (`code tunnel`), and
the tests run Microsoft's SDKs against this implementation, so protocol changes must stay
compatible with them.

## Commands

```sh
go build ./...
go vet ./...
go test -race ./...
go test -race -run 'TestManagedTunnel$' ./internal/agent  # one test
make generate manifests     # after changing api/ or any +kubebuilder marker
make verify-manifests       # CI: generated files and the chart's copies are current
make chart-lint             # helm lint + render with every charts/remote-tunnel/ci/*-values.yaml
```

CI (`.github/workflows/ci.yml`) runs gofmt and all of the above; `images.yml` also
builds the three images on every pull request.

Tests that skip themselves unless set up:

- Interop with Microsoft's SDKs (`internal/plainssh`, `internal/relay`, `internal/server`,
  `internal/agent/e2e_test.go`) needs Node and
  `npm install` in `internal/plainssh/testdata/msssh` and `internal/relay/testdata/sdk`.
- The end-to-end test with the extension needs a compiled checkout of it and an
  **absolute** path (go test runs in the package directory):
  `REMOTE_TUNNEL_EXTENSION_DIR=$PWD/../vscode-extension go test ./internal/agent -run EndToEndWithTheExtension`

`scripts/k8s-dev.sh up|status|down` deploys server, operator, a dev pod and a Workspace to
the single-node cluster in the lima VM `dev-cp` (`LIMA_INSTANCE` to override), running the
binaries from `/opt/vstunnel/bin` on the node (`deploy/k8s/dev-hostpath.yaml`); secrets
and logs go to `.dev/k8s/` (git-ignored). The `Dockerfile` builds one distroless image
per binary (`--target tunnel-server|tunnel-operator|tunnel-agent`).

## Architecture

Data flow: editor → management API (find tunnel, get a `connect` token) → relay client
WebSocket → host's SSH session ← agent's relay host WebSocket. Both ends only dial out.

- **`internal/plainssh`**: the "none" key-exchange SSH subset the host speaks with the
  relay (`tunnel-relay-host` subprotocol). Clients get a `client-ssh-session-stream`
  channel per connection, and run their own end-to-end encrypted SSH (`x/crypto/ssh`)
  with the agent through it; the relay only copies bytes (`internal/relay`).
- **`internal/management`**: REST API compatible with Dev Tunnels `2023-09-27-preview`
  (`/tunnels`, `/ports`, `/endpoints`, `tokenScopes`, `If-Match`/`If-None-Match`). Callers
  are a user (an `Authenticator` chain returning a `UserInfo` with name and groups:
  `oidcauth` ID tokens, static tokens, `kubeauth` TokenReview) or a tunnel access
  token (`internal/token`, HMAC JWT with `tunnelId`, `vstInstance`, `scp`). Names and
  groups starting with `system:` come only from TokenReview.
  `permit`/`mayIssue` in `api.go` hold the authorization rules: owner may do anything;
  a tunnel's `HostIdentity` (a ServiceAccount named in the Tunnel's `spec.host`) may only
  serve it; host credentials may not change the ports of a tunnel with a host identity;
  then access policies (`policy.go`, `Config.Policies`) grant the permission of each
  `operation`. Policies never grant hosting, and a `manage` token needs both `update`
  and `delete`. The server reads `AccessPolicy` resources through the controller-runtime
  cache (`kubestore.Policies`, converted by `internal/accesspolicy`), or a file with the
  memory store; without the CRD it runs without policies.
- **Tunnel instance**: every tunnel has an instance id (memory store: random; Kubernetes
  store: the resource UID). Tokens carry it, the relay authorizer checks it, the relay
  remembers which instance each host was admitted for, and deletion disconnects only that
  instance's host. Keep this invariant when touching tokens, the relay or the stores.
- **Stores** (`management.Store`): `MemoryStore`, or `internal/kubestore` on `Tunnel`
  resources (`api/v1alpha1`) in the server's namespace. Spec and status are separate
  subresources; endpoints live in status, and the management API's writes must keep the
  `HostConnected` condition, which `kubestore.HostStatusReconciler` (run inside the
  server) maintains from the relay's state. Only the process a host is connected to knows
  it, so the server is a single replica (`Recreate` strategy everywhere).
  `relayURLFromRequest` hands each caller relay URLs under the host name it used, which is
  how in-cluster agents and outside editors reach one server under different names.
- **`internal/agent`**: registers (or, with `-managed`, only reads) its tunnel, connects to
  the relay, serves end-to-end SSH and forwards ports on 127.0.0.1. With `-vscode` it
  serves the CLI control protocol (`internal/controlproto`, msgpack, tunnel port 31545)
  and downloads/starts VS Code Servers (`vscodeserver.go`). The editor names its
  distribution in `serve` (`vst_server_app` = product.json's serverApplicationName,
  `vst_ide_version` for Antigravity IDE); `distributions.go` maps it to download URLs
  (mirrors tried in order), binary and server folder (`~/<serverDataFolderName>/servers`);
  every server is started with `--accept-server-license-terms`. Download URLs were
  checked against the real sites; recheck them when adding a distribution. Download
  progress goes to the client as `serverlog` lines (the extension shows them; keep the
  `(NN%)` suffix it parses). `-token-file` is reread
  before every request (projected ServiceAccount tokens rotate). `tunnel-agent install
  DIR` copies itself for init containers; a command after `--` runs as a child and its
  exit ends the agent. A 4xx from the server (except 408 and 429) stops the agent; other
  failures reconnect with backoff, and in managed mode a 404 only means "wait for the
  Tunnel to be created".
- **`internal/controller`** (operator): a `Workspace` becomes a ServiceAccount, a `Tunnel`
  naming it as host, an optional PVC and a pod (init container installs the agent from
  the agent image, which then takes over the user image's entrypoint). Pods are replaced
  when the hash of their generated spec changes or when they end (e.g. evicted). Workspaces must be in the server's
  namespace. `spec.vscode.server` becomes `-vscode-server-default`. A workspace's labels
  (except `app.kubernetes.io/*` and its workspace label) are its Tunnel's labels, for
  access policy selectors. Each `spec.access` entry becomes an AccessPolicy
  `<name>-access-<i>` owned by the Workspace (removed with its entry); without the CRD
  at startup (`AccessPolicies` false) the `AccessApplied` condition says so. Status: `phase`,
  `Ready` and `StorageResized` conditions, `uri` (`ConnectURI`: with `-public-url` the
  authority is `vstunnel+<name>.<hex of
  {"server": url}>`, the format the extension's `src/authority.ts` parses; keep the two in
  step, and never put a token into status).

## Generated files and the chart

Never hand-edit `zz_generated.deepcopy.go`, `config/crd/bases/`, `config/rbac/`, or the
chart's `crds/` and `files/*-role.yaml`: they come from `make generate manifests`
(controller-gen v0.23.0 installed into `./bin`). RBAC comes from `+kubebuilder:rbac`
markers in `internal/kubestore` (server) and `internal/controller` (operator). Helm
`crds/` are installed but never upgraded by Helm. The chart's signing key is kept across
upgrades with `lookup`, which does not work with `helm template`; those deployments must
name an existing Secret.

## Conventions

- All text in code is English: comments, errors, log messages, test names, UI strings,
  script output.
- Versions come from `go.mod` (Go 1.27.4, controller-runtime v0.25.3, k8s.io v0.37.3);
  check the module cache rather than recalling APIs from other versions.
- Commits follow Conventional Commits. Stacked PRs are merged with merge commits and
  retargeted to `main` before the one below lands; a squash or a PR merged into the
  wrong base leaves commits off `main`.
- Release tags `vX.Y.Z` must equal the chart's `appVersion`; `.github/workflows/images.yml`
  refuses others and then pushes `ghcr.io/<owner>/tunnel-*`.
