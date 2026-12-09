package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/remote-tunnel/remote-tunnel/internal/oidcauth"
	"github.com/remote-tunnel/remote-tunnel/internal/server"
)

const defaultOIDCScopes = "openid,email,profile,offline_access"

// oidcFlags are the -oidc-* flags, named after kube-apiserver's.
type oidcFlags struct {
	issuerURL      string
	clientID       string
	usernameClaim  string
	groupsClaim    string
	requiredGroups string
	caFile         string
	scopes         string
}

// setup returns the authenticator and the settings published to clients, or nils when
// OIDC is off.
func (f oidcFlags) setup(logger *slog.Logger) (*oidcauth.Authenticator, *server.OIDCSettings, error) {
	if f.issuerURL == "" {
		if f.clientID != "" || f.groupsClaim != "" || f.requiredGroups != "" || f.caFile != "" {
			return nil, nil, errors.New("-oidc-* flags need -oidc-issuer-url")
		}
		return nil, nil, nil
	}
	scopes := splitList(f.scopes)
	if !slices.Contains(scopes, "openid") {
		return nil, nil, errors.New("-oidc-scopes must include openid, or the provider issues no ID token")
	}
	client := http.DefaultClient
	if f.caFile != "" {
		pem, err := os.ReadFile(f.caFile)
		if err != nil {
			return nil, nil, fmt.Errorf("reading -oidc-ca-file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, nil, fmt.Errorf("-oidc-ca-file %s holds no PEM certificate", f.caFile)
		}
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		client = &http.Client{Transport: transport, Timeout: 30 * time.Second}
	}
	authenticator, err := oidcauth.New(oidcauth.Config{
		IssuerURL:      f.issuerURL,
		ClientID:       f.clientID,
		UsernameClaim:  f.usernameClaim,
		GroupsClaim:    f.groupsClaim,
		RequiredGroups: splitList(f.requiredGroups),
		HTTPClient:     client,
		Logger:         logger,
	})
	if err != nil {
		return nil, nil, err
	}
	return authenticator, &server.OIDCSettings{Issuer: f.issuerURL, ClientID: f.clientID, Scopes: scopes}, nil
}

// splitList splits a comma-separated flag, dropping empty items.
func splitList(value string) []string {
	var list []string
	for item := range strings.SplitSeq(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			list = append(list, item)
		}
	}
	return list
}
