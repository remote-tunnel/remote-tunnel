package accesspolicy

import (
	"slices"
	"strings"
	"testing"

	"github.com/remote-tunnel/remote-tunnel/internal/management"
)

// TestExampleFile keeps deploy/k8s/access-policy.yaml valid.
func TestExampleFile(t *testing.T) {
	policies, err := LoadFile("../../deploy/k8s/access-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(policies) != 3 {
		t.Fatalf("got %d policies", len(policies))
	}
	share, team, create := policies[0], policies[1], policies[2]
	if share.Name != "share-alice-dev" || !slices.Equal(share.Users, []string{"bob@example.com"}) ||
		!slices.Equal(share.Tunnels.Names, []string{"alice-dev"}) || !slices.Equal(share.Permissions, []management.Permission{"connect"}) {
		t.Errorf("share-alice-dev = %+v", share)
	}
	if !slices.Equal(team.Groups, []string{"ml-team"}) || team.Tunnels.Labels.String() != "team=ml" {
		t.Errorf("ml-team = %+v", team)
	}
	if create.Tunnels != nil || !slices.Equal(create.Permissions, []management.Permission{"create"}) {
		t.Errorf("developers-create = %+v", create)
	}
}

func TestLoadRefusesInvalidPolicies(t *testing.T) {
	const head = "apiVersion: remote-tunnel.github.io/v1alpha1\nkind: AccessPolicy\nmetadata: {name: p}\n"
	for name, doc := range map[string]string{
		"no subjects":          head + "spec: {subjects: [], permissions: [get]}",
		"subject kind":         head + "spec: {subjects: [{kind: Role, name: x}], permissions: [get]}",
		"subject without name": head + "spec: {subjects: [{kind: User}], permissions: [get]}",
		"no permissions":       head + "spec: {subjects: [{kind: User, name: x}], permissions: []}",
		"unknown permission":   head + "spec: {subjects: [{kind: User, name: x}], permissions: [host]}",
		"create with tunnels":  head + "spec: {subjects: [{kind: User, name: x}], tunnels: {names: [a]}, permissions: [create]}",
		"invalid selector":     head + "spec: {subjects: [{kind: User, name: x}], tunnels: {selector: {matchLabels: {'a b': c}}}, permissions: [get]}",
		"unknown field":        head + "spec: {subjects: [{kind: User, name: x}], permissions: [get], deny: true}",
		"another kind":         "apiVersion: remote-tunnel.github.io/v1alpha1\nkind: Tunnel\nmetadata: {name: p}\nspec: {owner: x}",
		"no name":              "apiVersion: remote-tunnel.github.io/v1alpha1\nkind: AccessPolicy\nspec: {subjects: [{kind: User, name: x}], permissions: [get]}",
		"same name twice":      head + "spec: {subjects: [{kind: User, name: x}], permissions: [get]}\n---\n" + head + "spec: {subjects: [{kind: User, name: y}], permissions: [get]}",
		"not yaml":             "{{{",
	} {
		if _, err := Load(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Empty documents and comments are skipped.
	policies, err := Load(strings.NewReader("# nothing\n---\n" + head + "spec: {subjects: [{kind: Group, name: g}], permissions: [get]}\n---\n"))
	if err != nil || len(policies) != 1 || policies[0].Name != "p" || !slices.Equal(policies[0].Groups, []string{"g"}) {
		t.Errorf("got %+v, %v", policies, err)
	}
}
