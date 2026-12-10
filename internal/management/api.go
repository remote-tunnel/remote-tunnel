// Package management implements the control plane of the tunnel server: the subset of
// the Dev Tunnels management REST API that hosts and clients need to create tunnels,
// register ports and endpoints, and obtain tunnel access tokens.
//
// Routes, query parameters and JSON field names follow the 2023-09-27-preview API as
// spoken by Microsoft's TunnelManagementHttpClient, so that SDK works against this
// server when given its base URL.
//
// A request is made either by a user, identified by the configured Authenticator, or by
// the holder of a tunnel access token ("Authorization: tunnel <token>"), which grants
// some scopes on one tunnel. Users may do anything with their own tunnels; access
// policies (Config.Policies) grant them access to others'.
package management

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/remote-tunnel/remote-tunnel/internal/relay"
	"github.com/remote-tunnel/remote-tunnel/internal/token"
)

const (
	// APIVersion is the only management API version this server implements.
	APIVersion = "2023-09-27-preview"
	// DefaultClusterID is used when Config.ClusterID is empty. It satisfies the SDKs'
	// cluster id pattern.
	DefaultClusterID = "vst1"
	// ConnectionModeTunnelRelay is the only endpoint connection mode supported.
	ConnectionModeTunnelRelay = "TunnelRelay"

	defaultTokenTTL = 24 * time.Hour
	maxBodySize     = 1 << 20
	maxPorts        = 256
	maxEndpoints    = 16
	maxLabels       = 64
)

// operation is a kind of request on a tunnel: the token scopes that allow it, mirroring
// what the SDK presents, and the access policy permission that allows it to a user
// other than the owner ("" for none).
type operation struct {
	scopes     []string
	permission Permission
}

var (
	opRead   = operation{[]string{token.ScopeManage, token.ScopeManagePorts, token.ScopeHost, token.ScopeInspect, token.ScopeConnect}, PermissionGet}
	opUpdate = operation{[]string{token.ScopeManage}, PermissionUpdate}
	opDelete = operation{[]string{token.ScopeManage}, PermissionDelete}
	opPorts  = operation{[]string{token.ScopeManage, token.ScopeManagePorts, token.ScopeHost}, PermissionUpdate}
	// Serving a tunnel cannot be granted by a policy.
	opHost = operation{[]string{token.ScopeManage, token.ScopeHost}, ""}
	// The ports of a tunnel with a host identity are declared elsewhere, such as in a
	// Tunnel resource: host credentials may not change them.
	opDeclaredPorts = operation{[]string{token.ScopeManage, token.ScopeManagePorts}, PermissionUpdate}
)

var (
	tunnelIDPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,58}[a-z0-9]$`)
	endpointIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// Config configures an API.
type Config struct {
	// Authenticator, Store and Signer are required.
	Authenticator Authenticator
	Store         Store
	Signer        *token.Signer
	// RelayURL is the public ws:// or wss:// base URL of the relay, without a path. It
	// is handed to hosts and clients inside tunnel endpoints.
	RelayURL string
	// RelayURLFromRequest derives the relay URL handed to each caller from the Host of
	// that caller's request instead of RelayURL, so callers that reach the server under
	// different names, such as agents inside a cluster and clients through a port
	// forward, each get a relay URL they can reach. Behind a TLS-terminating proxy the
	// proxy must set X-Forwarded-Proto: https.
	RelayURLFromRequest bool
	// ClusterID defaults to DefaultClusterID.
	ClusterID string
	// TokenTTL is the lifetime of issued tunnel access tokens. Zero selects a default.
	TokenTTL time.Duration
	// OnTunnelDeleted, if set, is called after a tunnel has been deleted, with the
	// instance that was deleted.
	OnTunnelDeleted func(tunnelID, instance string)
	// Policies, if set, grant users access to tunnels they do not own.
	Policies PolicySource
	// RestrictCreate lets only users an access policy allows to create tunnels do so;
	// otherwise every authenticated user may.
	RestrictCreate bool
	// Logger defaults to slog.Default().
	Logger *slog.Logger
}

// API serves the management endpoints.
type API struct {
	cfg Config
	log *slog.Logger
}

// New returns an API.
func New(cfg Config) (*API, error) {
	if cfg.Authenticator == nil || cfg.Store == nil || cfg.Signer == nil {
		return nil, errors.New("management: Authenticator, Store and Signer are required")
	}
	if !strings.HasPrefix(cfg.RelayURL, "ws://") && !strings.HasPrefix(cfg.RelayURL, "wss://") {
		return nil, fmt.Errorf("management: RelayURL must start with ws:// or wss://, got %q", cfg.RelayURL)
	}
	cfg.RelayURL = strings.TrimRight(cfg.RelayURL, "/")
	if cfg.ClusterID == "" {
		cfg.ClusterID = DefaultClusterID
	}
	if cfg.TokenTTL <= 0 {
		cfg.TokenTTL = defaultTokenTTL
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &API{cfg: cfg, log: cfg.Logger}, nil
}

// Handler returns the HTTP handler for the management endpoints.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /tunnels", a.wrap(a.listTunnels))
	mux.HandleFunc("GET /tunnels/{tunnelID}", a.wrap(a.getTunnel))
	mux.HandleFunc("PUT /tunnels/{tunnelID}", a.wrap(a.putTunnel))
	mux.HandleFunc("DELETE /tunnels/{tunnelID}", a.wrap(a.deleteTunnel))
	mux.HandleFunc("GET /tunnels/{tunnelID}/ports", a.wrap(a.listPorts))
	mux.HandleFunc("GET /tunnels/{tunnelID}/ports/{port}", a.wrap(a.getPort))
	mux.HandleFunc("PUT /tunnels/{tunnelID}/ports/{port}", a.wrap(a.putPort))
	mux.HandleFunc("DELETE /tunnels/{tunnelID}/ports/{port}", a.wrap(a.deletePort))
	mux.HandleFunc("PUT /tunnels/{tunnelID}/endpoints/{endpointID}", a.wrap(a.putEndpoint))
	mux.HandleFunc("DELETE /tunnels/{tunnelID}/endpoints/{endpointID}", a.wrap(a.deleteEndpoint))
	return mux
}

// Wire types. Field names follow the Dev Tunnels contracts.

type tunnelJSON struct {
	ClusterID    string            `json:"clusterId,omitempty"`
	TunnelID     string            `json:"tunnelId,omitempty"`
	Name         string            `json:"name,omitempty"`
	Description  string            `json:"description,omitempty"`
	Labels       []string          `json:"labels,omitempty"`
	AccessTokens map[string]string `json:"accessTokens,omitempty"`
	Endpoints    []endpointJSON    `json:"endpoints,omitempty"`
	Ports        []portJSON        `json:"ports,omitempty"`
	Created      *time.Time        `json:"created,omitempty"`
}

type portJSON struct {
	ClusterID   string   `json:"clusterId,omitempty"`
	TunnelID    string   `json:"tunnelId,omitempty"`
	PortNumber  int      `json:"portNumber"`
	Name        string   `json:"name,omitempty"`
	Description string   `json:"description,omitempty"`
	Labels      []string `json:"labels,omitempty"`
	Protocol    string   `json:"protocol,omitempty"`
}

type endpointJSON struct {
	ID             string   `json:"id,omitempty"`
	ConnectionMode string   `json:"connectionMode"`
	HostID         string   `json:"hostId"`
	HostPublicKeys []string `json:"hostPublicKeys,omitempty"`
	HostRelayURI   string   `json:"hostRelayUri,omitempty"`
	ClientRelayURI string   `json:"clientRelayUri,omitempty"`
}

// problemJSON is the error body. The SDK surfaces title and detail to its caller.
type problemJSON struct {
	Title  string `json:"title"`
	Detail string `json:"detail,omitempty"`
	Status int    `json:"status"`
}

type apiError struct {
	status int
	title  string
	detail string
}

func problem(status int, title, detail string) *apiError {
	return &apiError{status: status, title: title, detail: detail}
}

var (
	errNotFound  = problem(http.StatusNotFound, "Tunnel not found.", "")
	errForbidden = problem(http.StatusForbidden, "Forbidden.", "The credentials do not grant this operation on the tunnel.")
)

// caller is who makes a request: a user, or the holder of a tunnel access token.
type caller struct {
	user string
	// groups are the user's groups, AuthenticatedGroup among them.
	groups []string
	// grants are the access policies that name the user.
	grants grants
	claims *token.Claims
}

type handler func(w http.ResponseWriter, r *http.Request, c caller) *apiError

// wrap authenticates the request, checks the API version and renders errors.
func (a *API) wrap(next handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		err := func() *apiError {
			if version := r.URL.Query().Get("api-version"); version != "" && version != APIVersion {
				return problem(http.StatusBadRequest, "Unsupported API version.", "This server implements "+APIVersion+".")
			}
			c, err := a.identify(r)
			if err != nil {
				return err
			}
			return next(w, r, c)
		}()
		if err != nil {
			writeJSON(w, err.status, problemJSON{Title: err.title, Detail: err.detail, Status: err.status})
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (a *API) identify(r *http.Request) (caller, *apiError) {
	unauthorized := problem(http.StatusUnauthorized, "Unauthorized.", "Valid credentials are required.")
	scheme, value, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if strings.EqualFold(scheme, "tunnel") {
		claims, err := a.cfg.Signer.Verify(strings.TrimSpace(value))
		if err != nil {
			return caller{}, unauthorized
		}
		return caller{claims: claims}, nil
	}
	user, err := a.cfg.Authenticator.Authenticate(r)
	if err != nil {
		if !errors.Is(err, ErrInvalidCredentials) {
			a.log.Error("authentication failed", "err", err)
			return caller{}, problem(http.StatusInternalServerError, "Internal error.", "")
		}
		return caller{}, unauthorized
	}
	if user.Name == "" {
		return caller{}, unauthorized
	}
	groups := slices.Clip(user.Groups)
	if !slices.Contains(groups, AuthenticatedGroup) {
		groups = append(groups, AuthenticatedGroup)
	}
	c := caller{user: user.Name, groups: groups}
	if a.cfg.Policies != nil {
		policies, err := a.cfg.Policies.Policies(r.Context())
		if err != nil {
			a.log.Error("reading the access policies failed", "err", err)
			return caller{}, problem(http.StatusInternalServerError, "Internal error.", "")
		}
		c.grants = grantsFor(policies, c.user, c.groups)
	}
	return c, nil
}

func (a *API) internal(err error) *apiError {
	a.log.Error("store operation failed", "err", err)
	return problem(http.StatusInternalServerError, "Internal error.", "")
}

// permit reports whether the caller may perform op on the tunnel. A user may do
// anything with their own tunnels, what a policy allows with others', and sees the
// rest as missing.
func permit(c caller, tunnel Tunnel, op operation) *apiError {
	if c.claims != nil {
		if c.claims.TunnelID != tunnel.ID || c.claims.Instance != tunnel.Instance {
			// The token was issued for a tunnel that has since been deleted.
			return errNotFound
		}
		if !c.claims.HasAnyScope(op.scopes...) {
			return errForbidden
		}
		return nil
	}
	if tunnel.Owner == c.user {
		return nil
	}
	// A tunnel's host identity may do what a host token allows, and nothing more.
	if tunnel.HostIdentity != "" && c.user == tunnel.HostIdentity && slices.Contains(op.scopes, token.ScopeHost) {
		return nil
	}
	if op.permission != "" && c.grants.allow(tunnel, op.permission) {
		return nil
	}
	// A tunnel the caller may read but not change is not missing.
	if c.grants.allow(tunnel, PermissionGet) {
		return errForbidden
	}
	return errNotFound
}

// mayIssue reports whether the caller may obtain a token with scope for the tunnel:
// a token holder only renews scopes it has, a host identity only gets host tokens, and
// a policy grants the scopes of what it allows. A manage token both changes and
// deletes, so it takes both permissions.
func mayIssue(c caller, tunnel Tunnel, scope string) bool {
	switch {
	case c.claims != nil:
		return c.claims.HasScope(scope)
	case tunnel.Owner == c.user:
		return true
	case tunnel.HostIdentity != "" && c.user == tunnel.HostIdentity && scope == token.ScopeHost:
		return true
	}
	switch scope {
	case token.ScopeInspect:
		return c.grants.allow(tunnel, PermissionGet)
	case token.ScopeConnect:
		return c.grants.allow(tunnel, PermissionConnect)
	case token.ScopeManagePorts:
		return c.grants.allow(tunnel, PermissionUpdate)
	case token.ScopeManage:
		return c.grants.allow(tunnel, PermissionUpdate) && c.grants.allow(tunnel, PermissionDelete)
	}
	return false
}

// access loads the tunnel named in the path and checks the caller's permission on it.
func (a *API) access(r *http.Request, c caller, op operation) (Tunnel, *apiError) {
	tunnelID := r.PathValue("tunnelID")
	if !tunnelIDPattern.MatchString(tunnelID) {
		return Tunnel{}, problem(http.StatusBadRequest, "Invalid tunnel id.", "")
	}
	// A token for another tunnel is refused before the lookup, so it cannot be used to
	// probe which tunnel ids exist.
	if c.claims != nil && c.claims.TunnelID != tunnelID {
		return Tunnel{}, errForbidden
	}
	tunnel, err := a.cfg.Store.Get(r.Context(), tunnelID)
	if errors.Is(err, ErrNotFound) {
		return Tunnel{}, errNotFound
	}
	if err != nil {
		return Tunnel{}, a.internal(err)
	}
	if denied := permit(c, tunnel, op); denied != nil {
		return Tunnel{}, denied
	}
	return tunnel, nil
}

func decodeBody(r *http.Request, into any) *apiError {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodySize+1))
	if err != nil {
		return problem(http.StatusBadRequest, "Invalid request body.", err.Error())
	}
	if len(body) > maxBodySize {
		return problem(http.StatusRequestEntityTooLarge, "Request body too large.", "")
	}
	if len(body) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, into); err != nil {
		return problem(http.StatusBadRequest, "Invalid request body.", err.Error())
	}
	return nil
}

// requestedScopes parses the tokenScopes query parameter, which the SDK sends as a
// comma-separated list.
func requestedScopes(r *http.Request) ([]string, *apiError) {
	var scopes []string
	for _, value := range r.URL.Query()["tokenScopes"] {
		for _, scope := range strings.Split(value, ",") {
			if scope == "" {
				continue
			}
			if !slices.Contains(token.AllScopes, scope) {
				return nil, problem(http.StatusBadRequest, "Invalid token scope.", "Unknown scope "+strconv.Quote(scope)+".")
			}
			if !slices.Contains(scopes, scope) {
				scopes = append(scopes, scope)
			}
		}
	}
	return scopes, nil
}

// tunnelResponse renders a tunnel, issuing the access tokens asked for in the query
// (see mayIssue). A scope the caller may not have fails the request, except in lists
// (skipDenied), where tunnels shared with the caller just come without that token.
func (a *API) tunnelResponse(r *http.Request, c caller, tunnel Tunnel, includePorts, skipDenied bool) (tunnelJSON, *apiError) {
	created := tunnel.Created
	out := tunnelJSON{
		ClusterID:   a.cfg.ClusterID,
		TunnelID:    tunnel.ID,
		Name:        tunnel.Name,
		Description: tunnel.Description,
		Labels:      tunnel.Labels,
		Created:     &created,
	}
	for _, id := range sortedKeys(tunnel.Endpoints) {
		out.Endpoints = append(out.Endpoints, a.endpointResponse(r, tunnel.ID, tunnel.Endpoints[id]))
	}
	if includePorts {
		for _, number := range sortedKeys(tunnel.Ports) {
			out.Ports = append(out.Ports, a.portResponse(tunnel.ID, tunnel.Ports[number]))
		}
	}

	scopes, err := requestedScopes(r)
	if err != nil {
		return tunnelJSON{}, err
	}
	for _, scope := range scopes {
		if !mayIssue(c, tunnel, scope) {
			if skipDenied {
				continue
			}
			return tunnelJSON{}, problem(http.StatusForbidden, "Forbidden.",
				"These credentials cannot obtain a token with the "+strconv.Quote(scope)+" scope.")
		}
		issued, issueErr := a.cfg.Signer.Issue(a.cfg.ClusterID, tunnel.ID, tunnel.Instance, []string{scope}, a.cfg.TokenTTL)
		if issueErr != nil {
			return tunnelJSON{}, a.internal(issueErr)
		}
		if out.AccessTokens == nil {
			out.AccessTokens = make(map[string]string)
		}
		out.AccessTokens[scope] = issued
	}
	return out, nil
}

func newInstanceID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generating a tunnel instance id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func sortedKeys[K int | string, V any](m map[K]V) []K {
	keys := make([]K, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func (a *API) portResponse(tunnelID string, port Port) portJSON {
	return portJSON{
		ClusterID:   a.cfg.ClusterID,
		TunnelID:    tunnelID,
		PortNumber:  port.Number,
		Name:        port.Name,
		Description: port.Description,
		Labels:      port.Labels,
		Protocol:    port.Protocol,
	}
}

// relayURL returns the relay base URL to hand to the caller of r.
func (a *API) relayURL(r *http.Request) string {
	if !a.cfg.RelayURLFromRequest || r.Host == "" {
		return a.cfg.RelayURL
	}
	scheme := "ws://"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "wss://"
	}
	return scheme + r.Host
}

func (a *API) endpointResponse(r *http.Request, tunnelID string, endpoint Endpoint) endpointJSON {
	relayURL := a.relayURL(r)
	return endpointJSON{
		ID:             endpoint.ID,
		ConnectionMode: endpoint.ConnectionMode,
		HostID:         endpoint.HostID,
		HostPublicKeys: endpoint.HostPublicKeys,
		HostRelayURI:   relayURL + relay.HostPathPrefix + tunnelID,
		ClientRelayURI: relayURL + relay.ClientPathPrefix + tunnelID,
	}
}

func portFromJSON(in portJSON) (Port, *apiError) {
	if in.PortNumber < 1 || in.PortNumber > 65535 {
		return Port{}, problem(http.StatusBadRequest, "Invalid port number.", "A port number must be between 1 and 65535.")
	}
	if len(in.Labels) > maxLabels {
		return Port{}, problem(http.StatusBadRequest, "Too many labels.", "")
	}
	return Port{
		Number:      in.PortNumber,
		Name:        in.Name,
		Description: in.Description,
		Labels:      in.Labels,
		Protocol:    in.Protocol,
	}, nil
}

func portsFromJSON(in []portJSON) (map[int]Port, *apiError) {
	if len(in) > maxPorts {
		return nil, problem(http.StatusBadRequest, "Too many ports.", "")
	}
	ports := make(map[int]Port, len(in))
	for _, item := range in {
		port, err := portFromJSON(item)
		if err != nil {
			return nil, err
		}
		ports[port.Number] = port
	}
	return ports, nil
}

func wantsPorts(r *http.Request) bool {
	return r.URL.Query().Get("includePorts") == "true"
}

func (a *API) listTunnels(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	if c.user == "" {
		return problem(http.StatusForbidden, "Forbidden.", "Listing tunnels requires user credentials.")
	}
	tunnels, err := a.cfg.Store.List(r.Context())
	if err != nil {
		return a.internal(err)
	}
	// The caller's own tunnels, and those a policy lets them read.
	readable := c.grants.mayRead()
	items := make([]tunnelJSON, 0, len(tunnels))
	for _, tunnel := range tunnels {
		if tunnel.Owner != c.user && (!readable || !c.grants.allow(tunnel, PermissionGet)) {
			continue
		}
		item, apiErr := a.tunnelResponse(r, c, tunnel, wantsPorts(r), true)
		if apiErr != nil {
			return apiErr
		}
		items = append(items, item)
	}
	// The API groups results by region. This server is a single region.
	type region struct {
		RegionName string       `json:"regionName"`
		ClusterID  string       `json:"clusterId"`
		Value      []tunnelJSON `json:"value"`
	}
	writeJSON(w, http.StatusOK, struct {
		Value []region `json:"value"`
	}{Value: []region{{RegionName: a.cfg.ClusterID, ClusterID: a.cfg.ClusterID, Value: items}}})
	return nil
}

func (a *API) getTunnel(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	tunnel, err := a.access(r, c, opRead)
	if err != nil {
		return err
	}
	out, err := a.tunnelResponse(r, c, tunnel, wantsPorts(r), false)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// putTunnel creates or updates a tunnel. "If-None-Match: *" makes it create-only and
// "If-Match: *" update-only, which is how the SDK tells its three variants apart.
func (a *API) putTunnel(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	tunnelID := r.PathValue("tunnelID")
	if !tunnelIDPattern.MatchString(tunnelID) {
		return problem(http.StatusBadRequest, "Invalid tunnel id.",
			"A tunnel id is 3 to 60 lowercase letters, digits and hyphens, and does not start or end with a hyphen.")
	}
	var body tunnelJSON
	if err := decodeBody(r, &body); err != nil {
		return err
	}
	if body.TunnelID != "" && body.TunnelID != tunnelID {
		return problem(http.StatusBadRequest, "Tunnel id mismatch.", "The tunnel id in the body does not match the URL.")
	}
	if len(body.Labels) > maxLabels {
		return problem(http.StatusBadRequest, "Too many labels.", "")
	}
	var ports map[int]Port
	if body.Ports != nil {
		var err *apiError
		if ports, err = portsFromJSON(body.Ports); err != nil {
			return err
		}
	}
	createOnly := r.Header.Get("If-None-Match") == "*"
	updateOnly := r.Header.Get("If-Match") == "*"

	if c.claims != nil && c.claims.TunnelID != tunnelID {
		return errForbidden
	}
	existing, err := a.cfg.Store.Get(r.Context(), tunnelID)
	switch {
	case errors.Is(err, ErrNotFound):
		if updateOnly {
			return errNotFound
		}
		if c.user == "" {
			return problem(http.StatusForbidden, "Forbidden.", "Creating a tunnel requires user credentials.")
		}
		if a.cfg.RestrictCreate && !c.grants.allowCreate() {
			return problem(http.StatusForbidden, "Forbidden.", "No access policy lets you create tunnels.")
		}
		instance, err := newInstanceID()
		if err != nil {
			return a.internal(err)
		}
		created := Tunnel{
			ID:          tunnelID,
			Instance:    instance,
			Owner:       c.user,
			Name:        body.Name,
			Description: body.Description,
			Labels:      body.Labels,
			Created:     time.Now().UTC().Truncate(time.Second),
			Ports:       ports,
		}
		created, err = a.cfg.Store.Create(r.Context(), created)
		if err != nil {
			if errors.Is(err, ErrExists) {
				return problem(http.StatusConflict, "Tunnel already exists.", "")
			}
			return a.internal(err)
		}
		a.log.Info("tunnel created", "tunnel", tunnelID, "owner", c.user)
		out, apiErr := a.tunnelResponse(r, c, created, true, false)
		if apiErr != nil {
			return apiErr
		}
		writeJSON(w, http.StatusCreated, out)
		return nil

	case err != nil:
		return a.internal(err)
	}

	// The id is taken. A create-only request gets 409 whoever owns the tunnel: the id is
	// unavailable either way, and the SDK reacts to 409 by generating another id.
	if createOnly {
		return problem(http.StatusConflict, "Tunnel already exists.", "")
	}
	if denied := permit(c, existing, opUpdate); denied != nil {
		return denied
	}
	updated, err := a.cfg.Store.Update(r.Context(), tunnelID, func(tunnel *Tunnel) error {
		tunnel.Name = body.Name
		tunnel.Description = body.Description
		tunnel.Labels = body.Labels
		if ports != nil {
			tunnel.Ports = ports
		}
		return nil
	})
	if errors.Is(err, ErrNotFound) {
		return errNotFound
	}
	if err != nil {
		return a.internal(err)
	}
	out, apiErr := a.tunnelResponse(r, c, updated, true, false)
	if apiErr != nil {
		return apiErr
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (a *API) deleteTunnel(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	tunnel, apiErr := a.access(r, c, opDelete)
	if apiErr != nil {
		return apiErr
	}
	if err := a.cfg.Store.Delete(r.Context(), tunnel.ID); err != nil {
		if errors.Is(err, ErrNotFound) {
			return errNotFound
		}
		return a.internal(err)
	}
	a.log.Info("tunnel deleted", "tunnel", tunnel.ID)
	if a.cfg.OnTunnelDeleted != nil {
		a.cfg.OnTunnelDeleted(tunnel.ID, tunnel.Instance)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func pathPort(r *http.Request) (int, *apiError) {
	number, err := strconv.Atoi(r.PathValue("port"))
	if err != nil || number < 1 || number > 65535 {
		return 0, problem(http.StatusBadRequest, "Invalid port number.", "A port number must be between 1 and 65535.")
	}
	return number, nil
}

func (a *API) listPorts(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	tunnel, err := a.access(r, c, opRead)
	if err != nil {
		return err
	}
	ports := make([]portJSON, 0, len(tunnel.Ports))
	for _, number := range sortedKeys(tunnel.Ports) {
		ports = append(ports, a.portResponse(tunnel.ID, tunnel.Ports[number]))
	}
	writeJSON(w, http.StatusOK, struct {
		Value []portJSON `json:"value"`
	}{Value: ports})
	return nil
}

var errPortNotFound = problem(http.StatusNotFound, "Tunnel port not found.", "")

func (a *API) getPort(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	tunnel, err := a.access(r, c, opRead)
	if err != nil {
		return err
	}
	number, err := pathPort(r)
	if err != nil {
		return err
	}
	port, ok := tunnel.Ports[number]
	if !ok {
		return errPortNotFound
	}
	writeJSON(w, http.StatusOK, a.portResponse(tunnel.ID, port))
	return nil
}

// errChange carries an API error out of a Store.Update callback.
type errChange struct{ apiErr *apiError }

func (e errChange) Error() string { return e.apiErr.title }

// update runs a store update whose callback may refuse the change with an API error.
func (a *API) update(r *http.Request, tunnelID string, change func(*Tunnel) *apiError) (Tunnel, *apiError) {
	updated, err := a.cfg.Store.Update(r.Context(), tunnelID, func(tunnel *Tunnel) error {
		if apiErr := change(tunnel); apiErr != nil {
			return errChange{apiErr}
		}
		return nil
	})
	var refused errChange
	switch {
	case errors.As(err, &refused):
		return Tunnel{}, refused.apiErr
	case errors.Is(err, ErrNotFound):
		return Tunnel{}, errNotFound
	case err != nil:
		return Tunnel{}, a.internal(err)
	}
	return updated, nil
}

// accessPortChange loads the tunnel for a change to its ports. A tunnel with a host
// identity is defined elsewhere, so neither that identity nor a host token may change
// its ports; its owner and manage tokens still may.
func (a *API) accessPortChange(r *http.Request, c caller) (Tunnel, *apiError) {
	tunnel, err := a.access(r, c, opPorts)
	if err != nil {
		return Tunnel{}, err
	}
	if tunnel.HostIdentity != "" && permit(c, tunnel, opDeclaredPorts) != nil {
		return Tunnel{}, problem(http.StatusForbidden, "Forbidden.",
			"The ports of this tunnel are declared by its definition; host credentials cannot change them.")
	}
	return tunnel, nil
}

func (a *API) putPort(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	tunnel, err := a.accessPortChange(r, c)
	if err != nil {
		return err
	}
	number, err := pathPort(r)
	if err != nil {
		return err
	}
	body := portJSON{PortNumber: number}
	if err := decodeBody(r, &body); err != nil {
		return err
	}
	if body.PortNumber != number {
		return problem(http.StatusBadRequest, "Port number mismatch.", "The port number in the body does not match the URL.")
	}
	port, err := portFromJSON(body)
	if err != nil {
		return err
	}
	createOnly := r.Header.Get("If-None-Match") == "*"
	updateOnly := r.Header.Get("If-Match") == "*"

	status := http.StatusOK
	_, err = a.update(r, tunnel.ID, func(tunnel *Tunnel) *apiError {
		_, exists := tunnel.Ports[number]
		switch {
		case exists && createOnly:
			return problem(http.StatusConflict, "Tunnel port already exists.", "")
		case !exists && updateOnly:
			return errPortNotFound
		case !exists && len(tunnel.Ports) >= maxPorts:
			return problem(http.StatusBadRequest, "Too many ports.", "")
		}
		if !exists {
			status = http.StatusCreated
		}
		if tunnel.Ports == nil {
			tunnel.Ports = make(map[int]Port)
		}
		tunnel.Ports[number] = port
		return nil
	})
	if err != nil {
		return err
	}
	writeJSON(w, status, a.portResponse(tunnel.ID, port))
	return nil
}

func (a *API) deletePort(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	tunnel, err := a.accessPortChange(r, c)
	if err != nil {
		return err
	}
	number, err := pathPort(r)
	if err != nil {
		return err
	}
	_, err = a.update(r, tunnel.ID, func(tunnel *Tunnel) *apiError {
		if _, exists := tunnel.Ports[number]; !exists {
			return errPortNotFound
		}
		delete(tunnel.Ports, number)
		return nil
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func pathEndpointID(r *http.Request) (string, *apiError) {
	id := r.PathValue("endpointID")
	if !endpointIDPattern.MatchString(id) {
		return "", problem(http.StatusBadRequest, "Invalid endpoint id.", "")
	}
	return id, nil
}

// putEndpoint registers the host that is about to serve the tunnel and tells it, in the
// response, which relay URI to connect to.
func (a *API) putEndpoint(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	tunnel, err := a.access(r, c, opHost)
	if err != nil {
		return err
	}
	id, err := pathEndpointID(r)
	if err != nil {
		return err
	}
	var body endpointJSON
	if err := decodeBody(r, &body); err != nil {
		return err
	}
	if body.ID != "" && body.ID != id {
		return problem(http.StatusBadRequest, "Endpoint id mismatch.", "The endpoint id in the body does not match the URL.")
	}
	mode := body.ConnectionMode
	if query := r.URL.Query().Get("connectionMode"); query != "" {
		mode = query
	}
	if mode != ConnectionModeTunnelRelay {
		return problem(http.StatusBadRequest, "Unsupported connection mode.", "Only "+ConnectionModeTunnelRelay+" endpoints are supported.")
	}
	if body.HostID == "" {
		return problem(http.StatusBadRequest, "Missing host id.", "")
	}
	endpoint := Endpoint{ID: id, HostID: body.HostID, ConnectionMode: mode, HostPublicKeys: body.HostPublicKeys}

	_, err = a.update(r, tunnel.ID, func(tunnel *Tunnel) *apiError {
		// The relay serves one host per tunnel, so the host registering now supersedes
		// any other relay endpoint. Hosts that died without unregistering would
		// otherwise leave endpoints with stale host keys behind.
		for otherID, other := range tunnel.Endpoints {
			if otherID != id && other.ConnectionMode == ConnectionModeTunnelRelay {
				delete(tunnel.Endpoints, otherID)
			}
		}
		if _, exists := tunnel.Endpoints[id]; !exists && len(tunnel.Endpoints) >= maxEndpoints {
			return problem(http.StatusBadRequest, "Too many endpoints.", "")
		}
		if tunnel.Endpoints == nil {
			tunnel.Endpoints = make(map[string]Endpoint)
		}
		tunnel.Endpoints[id] = endpoint
		return nil
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, a.endpointResponse(r, tunnel.ID, endpoint))
	return nil
}

func (a *API) deleteEndpoint(w http.ResponseWriter, r *http.Request, c caller) *apiError {
	tunnel, err := a.access(r, c, opHost)
	if err != nil {
		return err
	}
	id, err := pathEndpointID(r)
	if err != nil {
		return err
	}
	_, err = a.update(r, tunnel.ID, func(tunnel *Tunnel) *apiError {
		if _, exists := tunnel.Endpoints[id]; !exists {
			return problem(http.StatusNotFound, "Tunnel endpoint not found.", "")
		}
		delete(tunnel.Endpoints, id)
		return nil
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
