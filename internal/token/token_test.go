package token

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func newTestSigner(t *testing.T) *Signer {
	t.Helper()
	signer, err := NewSigner(bytes.Repeat([]byte{7}, MinKeySize), "test-issuer")
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func TestIssueAndVerify(t *testing.T) {
	signer := newTestSigner(t)
	issued, err := signer.Issue("vst1", "happy-pond-1234567", "inst-1", []string{ScopeHost, ScopeManagePorts}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := signer.Verify(issued)
	if err != nil {
		t.Fatal(err)
	}
	if claims.ClusterID != "vst1" || claims.TunnelID != "happy-pond-1234567" || claims.Issuer != "test-issuer" {
		t.Errorf("claims = %+v", claims)
	}
	if !claims.HasScope(ScopeHost) || !claims.HasScope(ScopeManagePorts) || claims.HasScope(ScopeConnect) {
		t.Errorf("scopes = %q", claims.Scopes)
	}
	if !claims.HasAnyScope(ScopeConnect, ScopeHost) || claims.HasAnyScope(ScopeConnect, ScopeManage) {
		t.Errorf("HasAnyScope is wrong for scopes %q", claims.Scopes)
	}
	if claims.Expiry-claims.IssuedAt != 3600 {
		t.Errorf("lifetime = %d seconds", claims.Expiry-claims.IssuedAt)
	}
}

// The Dev Tunnels SDKs read these exact claim names from the payload.
func TestPayloadUsesSDKClaimNames(t *testing.T) {
	issued, err := newTestSigner(t).Issue("vst1", "t1", "inst-1", []string{ScopeConnect, ScopeInspect}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(issued, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(payload, &raw); err != nil {
		t.Fatal(err)
	}
	if raw["clusterId"] != "vst1" || raw["tunnelId"] != "t1" || raw["vstInstance"] != "inst-1" || raw["scp"] != "connect inspect" || raw["iss"] != "test-issuer" {
		t.Errorf("payload = %v", raw)
	}
	if _, ok := raw["exp"].(float64); !ok {
		t.Errorf("exp must be a number, payload = %v", raw)
	}
}

func TestVerifyRejectsTampering(t *testing.T) {
	signer := newTestSigner(t)
	issued, err := signer.Issue("vst1", "t1", "inst-1", []string{ScopeConnect}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(issued, ".")

	forgedPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"tunnelId":"t1","scp":"manage","iss":"test-issuer","exp":9999999999}`))
	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	otherKey, _ := NewSigner(bytes.Repeat([]byte{8}, MinKeySize), "test-issuer")
	fromOtherKey, _ := otherKey.Issue("vst1", "t1", "inst-1", []string{ScopeConnect}, time.Hour)
	otherIssuer, _ := NewSigner(bytes.Repeat([]byte{7}, MinKeySize), "someone-else")
	fromOtherIssuer, _ := otherIssuer.Issue("vst1", "t1", "inst-1", []string{ScopeConnect}, time.Hour)

	cases := map[string]string{
		"empty":                "",
		"not a jwt":            "host-token",
		"two segments":         parts[0] + "." + parts[1],
		"four segments":        issued + ".x",
		"payload swapped":      parts[0] + "." + forgedPayload + "." + parts[2],
		"alg none":             noneHeader + "." + parts[1] + ".",
		"alg none with a sig":  noneHeader + "." + parts[1] + "." + parts[2],
		"truncated signature":  parts[0] + "." + parts[1] + "." + parts[2][:10],
		"bad base64 signature": parts[0] + "." + parts[1] + ".!!!",
		"signed by other key":  fromOtherKey,
		"other issuer":         fromOtherIssuer,
	}
	for name, candidate := range cases {
		if _, err := signer.Verify(candidate); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Verify returned %v, want ErrInvalid", name, err)
		}
	}
}

func TestExpiry(t *testing.T) {
	signer := newTestSigner(t)
	now := time.Unix(1_800_000_000, 0)
	signer.now = func() time.Time { return now }
	issued, err := signer.Issue("vst1", "t1", "inst-1", []string{ScopeConnect}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	now = now.Add(59 * time.Second)
	if _, err := signer.Verify(issued); err != nil {
		t.Fatalf("one second before expiry: %v", err)
	}
	now = now.Add(time.Second)
	if _, err := signer.Verify(issued); !errors.Is(err, ErrExpired) {
		t.Fatalf("at expiry: Verify returned %v, want ErrExpired", err)
	}
}

func TestIssueValidatesInput(t *testing.T) {
	signer := newTestSigner(t)
	if _, err := signer.Issue("vst1", "", "inst-1", []string{ScopeHost}, time.Hour); err == nil {
		t.Error("an empty tunnel id must be refused")
	}
	if _, err := signer.Issue("vst1", "t1", "", []string{ScopeHost}, time.Hour); err == nil {
		t.Error("an empty instance must be refused")
	}
	if _, err := signer.Issue("vst1", "t1", "inst-1", nil, time.Hour); err == nil {
		t.Error("an empty scope list must be refused")
	}
	if _, err := signer.Issue("vst1", "t1", "inst-1", []string{"root"}, time.Hour); err == nil {
		t.Error("an unknown scope must be refused")
	}
	if _, err := signer.Issue("vst1", "t1", "inst-1", []string{ScopeHost}, 0); err == nil {
		t.Error("a zero ttl must be refused")
	}
	if _, err := NewSigner(make([]byte, MinKeySize-1), "x"); err == nil {
		t.Error("a short key must be refused")
	}
}
