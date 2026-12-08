// Package mgmtclient is a small client for the tunnel server's management API, covering
// what the agent needs: creating its tunnel, obtaining a host token and registering its
// endpoint.
//
// It deliberately does not import the server-side packages, so the agent binary carries
// no server code.
package mgmtclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

const (
	apiVersion = "2023-09-27-preview"
	// ConnectionModeTunnelRelay is the connection mode of a relay endpoint.
	ConnectionModeTunnelRelay = "TunnelRelay"
	// ScopeHost and ScopeConnect are the tunnel access scopes the agent deals with.
	ScopeHost    = "host"
	ScopeConnect = "connect"

	maxResponseSize = 4 << 20
)

// Tunnel is a tunnel as the management API represents it.
type Tunnel struct {
	ClusterID    string            `json:"clusterId,omitempty"`
	TunnelID     string            `json:"tunnelId,omitempty"`
	Name         string            `json:"name,omitempty"`
	Description  string            `json:"description,omitempty"`
	AccessTokens map[string]string `json:"accessTokens,omitempty"`
	Ports        []Port            `json:"ports,omitempty"`
	Endpoints    []Endpoint        `json:"endpoints,omitempty"`
}

// Port is a port a tunnel forwards.
type Port struct {
	PortNumber int    `json:"portNumber"`
	Protocol   string `json:"protocol,omitempty"`
}

// Endpoint describes a host serving a tunnel. The relay URIs are filled in by the server.
type Endpoint struct {
	ID             string   `json:"id,omitempty"`
	ConnectionMode string   `json:"connectionMode"`
	HostID         string   `json:"hostId"`
	HostPublicKeys []string `json:"hostPublicKeys,omitempty"`
	HostRelayURI   string   `json:"hostRelayUri,omitempty"`
	ClientRelayURI string   `json:"clientRelayUri,omitempty"`
}

// Error is a non-2xx response from the management API.
type Error struct {
	StatusCode int
	Title      string
	Detail     string
}

func (e *Error) Error() string {
	message := fmt.Sprintf("management API returned %d", e.StatusCode)
	if e.Title != "" {
		message += ": " + e.Title
	}
	if e.Detail != "" {
		message += " " + e.Detail
	}
	return message
}

// IsStatus reports whether err is an Error with the given HTTP status.
func IsStatus(err error, status int) bool {
	var apiErr *Error
	return errors.As(err, &apiErr) && apiErr.StatusCode == status
}

// Client talks to one tunnel server on behalf of one user.
type Client struct {
	baseURL    string
	userToken  TokenSource
	httpClient *http.Client
}

// TokenSource returns the bearer token for the next request. It is called for every
// request, so a token that is replaced on disk, such as a projected ServiceAccount
// token, is picked up.
type TokenSource func() (string, error)

// StaticToken is a TokenSource that always returns token.
func StaticToken(token string) TokenSource {
	return func() (string, error) { return token, nil }
}

// FileToken is a TokenSource that reads the token from path on every request.
func FileToken(path string) TokenSource {
	return func() (string, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("reading the token file: %w", err)
		}
		token := strings.TrimSpace(string(data))
		if token == "" {
			return "", fmt.Errorf("the token file %s is empty", path)
		}
		return token, nil
	}
}

// New returns a Client. baseURL is the server's http(s) base URL and userToken the
// user's bearer token. A nil httpClient selects http.DefaultClient.
func New(baseURL, userToken string, httpClient *http.Client) (*Client, error) {
	if userToken == "" {
		return nil, errors.New("mgmtclient: a user token is required")
	}
	return NewWithTokenSource(baseURL, StaticToken(userToken), httpClient)
}

// NewWithTokenSource returns a Client that obtains the bearer token from source for
// every request.
func NewWithTokenSource(baseURL string, source TokenSource, httpClient *http.Client) (*Client, error) {
	parsed, err := url.Parse(baseURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("mgmtclient: invalid server URL %q", baseURL)
	}
	if source == nil {
		return nil, errors.New("mgmtclient: a token source is required")
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	return &Client{baseURL: strings.TrimRight(baseURL, "/"), userToken: source, httpClient: httpClient}, nil
}

// PutTunnel creates the tunnel or updates it if it exists, and returns it with the
// access tokens asked for in tokenScopes.
func (c *Client) PutTunnel(ctx context.Context, tunnel Tunnel, tokenScopes ...string) (*Tunnel, error) {
	var out Tunnel
	err := c.do(ctx, http.MethodPut, "/tunnels/"+url.PathEscape(tunnel.TunnelID), scopeQuery(tokenScopes), "", tunnel, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// GetTunnel returns the tunnel with its ports and the access tokens asked for.
func (c *Client) GetTunnel(ctx context.Context, tunnelID string, tokenScopes ...string) (*Tunnel, error) {
	query := scopeQuery(tokenScopes)
	query.Set("includePorts", "true")
	var out Tunnel
	if err := c.do(ctx, http.MethodGet, "/tunnels/"+url.PathEscape(tunnelID), query, "", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteTunnel deletes the tunnel.
func (c *Client) DeleteTunnel(ctx context.Context, tunnelID string) error {
	return c.do(ctx, http.MethodDelete, "/tunnels/"+url.PathEscape(tunnelID), nil, "", nil, nil)
}

// PutEndpoint registers a host endpoint and returns it with the relay URIs. If
// hostToken is not empty it is used instead of the user's credentials.
func (c *Client) PutEndpoint(ctx context.Context, tunnelID, hostToken string, endpoint Endpoint) (*Endpoint, error) {
	query := url.Values{"connectionMode": {endpoint.ConnectionMode}}
	path := "/tunnels/" + url.PathEscape(tunnelID) + "/endpoints/" + url.PathEscape(endpoint.ID)
	var out Endpoint
	if err := c.do(ctx, http.MethodPut, path, query, hostToken, endpoint, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteEndpoint removes a host endpoint.
func (c *Client) DeleteEndpoint(ctx context.Context, tunnelID, hostToken, endpointID string) error {
	path := "/tunnels/" + url.PathEscape(tunnelID) + "/endpoints/" + url.PathEscape(endpointID)
	return c.do(ctx, http.MethodDelete, path, nil, hostToken, nil, nil)
}

func scopeQuery(scopes []string) url.Values {
	query := url.Values{}
	if len(scopes) > 0 {
		query.Set("tokenScopes", strings.Join(scopes, ","))
	}
	return query
}

func (c *Client) do(ctx context.Context, method, path string, query url.Values, tunnelToken string, body, out any) error {
	if query == nil {
		query = url.Values{}
	}
	query.Set("api-version", apiVersion)

	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path+"?"+query.Encode(), reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if tunnelToken != "" {
		req.Header.Set("Authorization", "tunnel "+tunnelToken)
	} else {
		userToken, err := c.userToken()
		if err != nil {
			return fmt.Errorf("mgmtclient: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+userToken)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("mgmtclient: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return fmt.Errorf("mgmtclient: reading the response of %s %s: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		apiErr := &Error{StatusCode: resp.StatusCode}
		var problem struct {
			Title  string `json:"title"`
			Detail string `json:"detail"`
		}
		// A proxy in front of the server may answer with something other than JSON.
		if json.Unmarshal(data, &problem) == nil {
			apiErr.Title, apiErr.Detail = problem.Title, problem.Detail
		}
		return apiErr
	}
	if out == nil || len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("mgmtclient: decoding the response of %s %s: %w", method, path, err)
	}
	return nil
}
