# OIDC sign-in and access policies

Status: phase 1 is implemented (server, chart and extension); phase 2 is implemented
in the server, the operator and the chart, with `spec.access` on Workspaces.

This document plans two changes to who may use the tunnel server:

1. **OIDC**: users sign in with an OpenID Connect identity provider instead of being
   handed a static token.
2. **Access policies**: an `AccessPolicy` resource grants users and groups access to
   tunnels they do not own, such as sharing a workspace with a colleague or giving an
   operations team access to every tunnel.

They ship in that order. The first is useful on its own; the second needs the group
membership that the first adds.

## Today

- The management API (`/tunnels/...`) identifies a caller with
  `management.Authenticator`, which returns a user name. Two exist: static tokens from
  `-users-file`, and `kubeauth.TokenReview` for Kubernetes tokens of the audience
  `-token-review-audience` (used by agents with a projected ServiceAccount token). The
  TokenReview response also names the user's groups, which are dropped.
- Authorization is fixed in `permit` and `mayIssue` (`internal/management/api.go`): the
  owner may do anything with a tunnel; the tunnel's host identity, a ServiceAccount
  named in `spec.host`, may obtain host tokens and nothing else; everyone else sees the
  tunnel as missing (404). Any authenticated user may create tunnels, and listing
  returns the caller's own tunnels.
- The host identity check compares user names as strings:
  `c.user == tunnel.HostIdentity`, where the identity is
  `system:serviceaccount:<namespace>:<name>`. Any authenticator that lets a caller
  choose a name of that form would let them serve someone else's tunnel.
- Relay connections are authorized by tunnel access tokens that the management API
  signs (`internal/token`). Neither change touches the relay: a caller who passes the
  management API's checks gets the same tokens as before.
- The extension's **Sign In** asks for the server URL and a token, checks it with a
  `GET /tunnels`, and keeps it in SecretStorage.

## Phase 1: OIDC

### Identities

`Authenticator.Authenticate` returns a `UserInfo` instead of a string:

```go
type UserInfo struct {
	Name   string
	Groups []string
}
```

- Static tokens: the users file gains an optional `groups` list per user.
- TokenReview: keeps `status.user.groups`.
- OIDC: as below.

Every authenticated caller is also in the group `system:authenticated`, added by the
server, as in Kubernetes. Access policies use it to grant something to everyone.

### Server

A new package `internal/oidcauth` verifies **ID tokens** with
`github.com/coreos/go-oidc/v3` (v3.17.0, which brings `github.com/go-jose/go-jose/v4`;
`golang.org/x/oauth2` is already an indirect dependency). Access tokens are not used:
some providers issue opaque ones that cannot be checked locally.

Flags, named after kube-apiserver's `--oidc-*`:

| Flag | Meaning | Default |
|---|---|---|
| `-oidc-issuer-url` | Issuer; enables OIDC. Discovery and JWKS come from it. | |
| `-oidc-client-id` | Must be in the token's `aud`. | required with the issuer |
| `-oidc-username-claim` | Claim that names the user. | `email` |
| `-oidc-groups-claim` | Claim with the user's groups (string or list). | none |
| `-oidc-required-groups` | Comma-separated; a user must be in one of them. Needs `-oidc-groups-claim`. | none |
| `-oidc-ca-file` | CA bundle for the issuer, for a private provider. | system roots |
| `-oidc-scopes` | Scopes the extension requests. | `openid,email,profile,offline_access` |

Rules:

- The signature (keys from the issuer's JWKS, refreshed when an unknown key id shows
  up), `iss`, `aud` and `exp` are checked by go-oidc; signing algorithms are limited to
  the ones the issuer advertises.
- With the `email` claim, `email_verified` must be `true`. The user name is the email
  address as given, without a prefix, so a Workspace's `spec.owner` is written as
  `alice@example.com`.
- A user name or group starting with `system:` is refused. This keeps the host identity
  check and `system:authenticated` safe from forged claims.
- The authenticator looks at bearer tokens that are JWTs whose `iss` is the configured
  issuer, and returns `ErrInvalidCredentials` for anything else without contacting the
  issuer, so ServiceAccount tokens still reach TokenReview. It goes before TokenReview
  in the chain. A token of the issuer that fails the checks ends the chain
  (`management.ErrRefused`), so it is not sent on to the API server.
- `-oidc-required-groups` without `-oidc-groups-claim` would refuse every user, so the
  server refuses to start with it (and the chart refuses to render it).
- If the issuer cannot be reached at startup, the server starts anyway, refuses OIDC
  tokens and retries discovery with backoff, so an identity provider outage does not
  take down static users and agents.

A new unauthenticated endpoint at a well-known location (RFC 8615), like
`/.well-known/openid-configuration`, tells clients how to sign in:

```http
GET /.well-known/remote-tunnel

{"oidc": {"issuer": "https://dex.example.com", "clientId": "remote-tunnel",
          "scopes": ["openid", "email", "profile", "offline_access"]}}
```

- Without OIDC the response is `{}`, and the extension asks for a token as today.
- It is served next to `/tunnels` and `/healthz`, outside `/api/v1/`, which belongs to
  the relay and its Dev Tunnels paths.
- It carries only public settings, and may later describe other server features for
  clients. Unknown fields are ignored by clients.

### Helm chart

OIDC is optional in the chart and off by default. All of it sits under `server.oidc`,
and an empty `issuerURL` leaves it out:

```yaml
server:
  oidc:
    issuerURL: ""            # empty: no OIDC; the server takes static and Kubernetes tokens only
    clientID: ""             # required when issuerURL is set
    usernameClaim: email
    groupsClaim: ""          # empty: OIDC users have no groups besides system:authenticated
    requiredGroups: []
    caBundle: ""             # PEM, for an issuer with a private CA; mounted from a ConfigMap
    scopes: [openid, email, profile, offline_access]
```

- With `issuerURL` empty the chart renders no `-oidc-*` flag and no CA ConfigMap, so an
  installation without OIDC is the same as today.
- With `issuerURL` set, `remote-tunnel.validate` fails the install when `clientID` is
  empty or `issuerURL` is not an `https://` URL (an `http://` issuer is allowed only
  with `server.oidc.allowInsecureIssuer`, for a development identity provider).
- `ci/oidc-values.yaml` renders the chart with OIDC on, so `make chart-lint` covers both.
- The server pod needs to reach the issuer.

### Extension

A `vscode.AuthenticationProvider` with id `vstunnel` replaces the token prompt when the
server advertises OIDC:

- **Sign In** reads `/.well-known/remote-tunnel`. With OIDC it runs the authorization
  code flow with PKCE (RFC 7636) as a public client, with a loopback redirect
  `http://127.0.0.1:<random port>/callback` as RFC 8252 recommends for native apps. The
  browser opens through `vscode.env.openExternal`. A custom URI scheme is not used: it
  differs between VS Code, VSCodium, Cursor and Antigravity IDE, and each would have to
  be registered with the provider.
- The ID token and the refresh token are kept in SecretStorage. Before each management
  API call the extension refreshes an ID token that expires within a minute; when the
  refresh fails, it asks the user to sign in again. A refresh response without a new
  `id_token`, which OpenID Connect Core (section 12.2) allows, counts as a failed
  refresh. Sessions show in the editor's Accounts menu.
- An established remote connection does not depend on the ID token: the relay
  connection uses tunnel access tokens. Only a reconnect needs a valid sign-in.
- Without OIDC, Sign In stays as it is. `VSTUNNEL_TOKEN` keeps working for automation.
- No new runtime dependency: PKCE and the loopback listener use Node's `crypto` and
  `http`.

Agents are not affected: in Kubernetes they keep using ServiceAccount tokens; on other
machines a static token, or later an OIDC client credentials grant.

### Tests

- `internal/oidcauth`: an `httptest` issuer serving discovery and JWKS, signing with an
  ECDSA key. Cases: valid token; expired; wrong `aud`; wrong `iss` (passed on to the
  next authenticator); unknown key id after rotation; `email_verified` false; `system:`
  user name or group; missing required group; issuer unreachable at startup.
- Management API: a caller authenticated by OIDC owns the tunnels it creates.
- Extension: `node --test` with a fake provider for PKCE, the loopback callback, refresh,
  refresh failure, and a refresh response without an `id_token`.
- End to end: Dex in the development cluster, with static users and groups, the server
  configured for it, and the extension signing in through a browser.

## Phase 2: access policies

### Resource

`AccessPolicy` (`remote-tunnel.github.io/v1alpha1`, namespaced) lives in the server's
namespace, next to the Tunnels:

```yaml
apiVersion: remote-tunnel.github.io/v1alpha1
kind: AccessPolicy
metadata:
  name: share-alice-dev
spec:
  # Who is granted access.
  subjects:
  - kind: User
    name: bob@example.com
  - kind: Group
    name: ml-team
  # Which tunnels: all conditions given must hold. Omitted: every tunnel.
  tunnels:
    names: [alice-dev]
    owners: [alice@example.com]
    selector:
      matchLabels: { team: ml }
  # What they may do.
  permissions: [get, connect]
```

Permissions:

| Permission | Allows | Tunnel token scopes |
|---|---|---|
| `get` | read the tunnel and its ports; see it in lists | `inspect` |
| `connect` | obtain a connect token | `connect` |
| `update` | change the tunnel and its ports | `manage:ports` |
| `delete` | delete the tunnel | |
| `create` | create tunnels (ignores `tunnels`) | |

`connect`, `update` and `delete` include `get`: none of them is of use on a tunnel that
cannot be read (the extension reads a tunnel before asking for a connect token). A
`manage` token both changes and deletes a tunnel, so it takes `update` and `delete`.

Serving a tunnel is not a permission: only the identity in the Tunnel's `spec.host`
may host it, so a policy cannot let a user impersonate an agent.

Validation (OpenAPI and CEL in the CRD): at least one subject; `kind` is `User` or
`Group`; at least one permission, each from the table; `create` only with `tunnels`
omitted.

### Evaluation

A request is allowed if any of these holds, checked in order:

1. It carries a tunnel access token with a fitting scope, for that tunnel and instance
   (unchanged).
2. The caller owns the tunnel (unchanged).
3. The caller is the tunnel's host identity and asks for host access (unchanged).
4. An `AccessPolicy` whose subjects include the caller's name or one of its groups
   matches the tunnel and grants the permission.

Otherwise the server answers 404, as today, so that tunnels the caller may not see stay
hidden; a tunnel the caller may read but not change gets 403. There are no deny rules:
policies only add access.

- **Listing** returns the caller's tunnels and every tunnel a policy lets them `get`.
  Tokens asked for in a listing are left out of the tunnels whose permissions do not
  cover them, instead of failing the listing.
- **Creating** needs `create`. The server flag `-default-create` (default `true`) grants
  it to every authenticated user, which keeps today's behavior in every deployment,
  with or without the chart and with either store. With `-default-create=false` only
  policies grant it. The chart sets the flag from `accessPolicies.defaultCreate`
  (default `true`).
- **Issuing tokens**: `mayIssue` maps the scope to a permission with the table above.

### Implementation

- With the Kubernetes store the server watches `AccessPolicy` through the
  controller-runtime cache it already runs for Tunnels, and evaluates in memory. No
  request waits on the API server. The server's Role gains `get`, `list` and `watch` on
  `accesspolicies` (generated from `+kubebuilder:rbac` markers).
- With the memory store, `-access-policy-file` reads the same resources from a YAML
  file, evaluated by the same code.
- The operator copies a Workspace's own labels onto the Tunnel it creates, except the
  ones it sets itself (`app.kubernetes.io/*` and its workspace label), so a selector can
  pick workspaces by team or project. The Workspace decides its Tunnel's labels: labels
  put on the Tunnel otherwise are removed.
- Helm does not add new CRDs on upgrade. A server whose cluster lacks the
  `AccessPolicy` CRD at startup logs a warning and runs without policies; apply the
  CRD and restart it.
- Who may create or change policies is decided by Kubernetes RBAC on the
  `accesspolicies` resource; the chart grants nothing by default.

### Tests

- Evaluation: subjects by user and by group; each tunnel condition alone and combined;
  each permission and token scope; owner and host rules still first; a policy for one
  tunnel does not leak others in lists; `create` with `-default-create` on and off.
- kubestore: policies picked up and dropped through the cache.
- Operator: labels copied to the Tunnel, reserved labels not overridden.

### Sharing a workspace

`spec.access` on a Workspace lets whoever may change the Workspace share it, without
access to `AccessPolicy` resources:

```yaml
spec:
  access:
    - subjects: [{kind: User, name: bob@example.com}]
      permissions: [connect]
```

- Each entry becomes an `AccessPolicy` named `<workspace>-access-<index>`, for the
  workspace's tunnel only (`tunnels.names`), with the workspace label and the Workspace
  as controller, so deleting the Workspace deletes them. The operator updates them
  with the entries and deletes those of removed entries; it leaves policies it did not
  create alone, and does not take over one of the same name. Sharing never stops the
  workspace: problems show in the `AccessApplied` condition.
- Permissions are `get`, `connect`, `update` and `delete`; `create` concerns no
  tunnel. The operator's role gains `accesspolicies` (create, update, delete).
- The `AccessApplied` condition is present while `spec.access` is set. Without the
  CRD at startup the operator runs, and that condition is false.
- Whoever may change a Workspace may share it, as they may already change its
  `spec.owner`: Kubernetes RBAC on `workspaces` decides both. The admission policy
  below would narrow it to the owner.

### Later

- A ValidatingAdmissionPolicy that lets only the user named in `spec.owner` (or an
  administrator) create a Workspace. It needs the API server to use the same identity
  provider and user names.
- Device authorization grant (RFC 8628) in the extension, for editors that cannot open
  a browser.

## Rollout

- Phase 1 is opt-in: without `-oidc-issuer-url` (in the chart, with
  `server.oidc.issuerURL` empty, the default) nothing changes. Existing owners keep
  their names; users who switch from a static token to OIDC are known by their email
  address, so their tunnels and Workspaces need the new owner name.
- Phase 2 changes no decision until a policy exists or `-default-create=false` is set.
  Upgrades must apply the new CRD (`charts/remote-tunnel/crds/`), which Helm does not
  do.
