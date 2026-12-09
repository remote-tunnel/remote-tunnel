# remote-tunnel

A self-hosted tunnel for remote development: open a folder on a bare-metal machine or
inside a Kubernetes pod from your editor, through a server you run yourself, with no
inbound ports on the machine.

This repository holds the Go side:

| Component | What it does |
|---|---|
| `tunnel-server` | Management API (tunnels, ports, endpoints, access tokens) and the relay that hosts and clients meet through |
| `tunnel-agent` | Runs next to the code. Connects out to the server, forwards local ports and, with `-vscode`, starts VS Code Servers for editors |

The editor side is the [vscode-extension](https://github.com/remote-tunnel/vscode-extension)
extension.

> **Status:** early and experimental. The server keeps its state in memory and
> authenticates users with static tokens.

## How it works

```text
editor + extension ──HTTPS/WSS──▶ tunnel-server ◀──HTTPS/WSS── tunnel-agent ──▶ VS Code Server
                                 (management API                (bare metal, VM
                                  + relay)                        or pod)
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
connects. By default it fetches VSCodium's server builds; for Microsoft's VS Code Server
pass `-vscode-server-url`, `-vscode-server-binary code-server` and, only after reading and
accepting its license, `-accept-server-license-terms`. See `tunnel-agent -h`.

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
- A managed agent reads the tunnel's ports when it connects; after changing
  `spec.ports`, restart the agent (or its pod) to expose the new set.

The API types live in `api/v1alpha1`. After changing them or their kubebuilder markers,
regenerate the DeepCopy code and the manifests with `make generate manifests`.

## Trying it on a local Kubernetes cluster

[`scripts/k8s-dev.sh`](scripts/k8s-dev.sh) deploys the server and a development pod with
the agent to a single-node cluster in a [lima](https://lima-vm.io) VM, using
[`deploy/k8s/dev-hostpath.yaml`](deploy/k8s/dev-hostpath.yaml):

```sh
scripts/k8s-dev.sh up      # build, deploy, port-forward to 127.0.0.1:18080
scripts/k8s-dev.sh status
scripts/k8s-dev.sh down
```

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

## Layout

| Path | Contents |
|---|---|
| `cmd/` | The two commands |
| `internal/plainssh` | The unencrypted SSH subset spoken between hosts and the relay |
| `internal/relay` | Relay endpoints for hosts and clients |
| `internal/management`, `internal/token` | Management API and tunnel access tokens |
| `internal/agent` | The host: relay connection, end-to-end SSH, port forwarding, VS Code Servers |
| `internal/controlproto` | VS Code CLI control protocol messages |
| `internal/mgmtclient`, `internal/wsstream`, `internal/server` | Client of the management API, WebSocket streams, server assembly |

## License

[Apache License 2.0](LICENSE).
