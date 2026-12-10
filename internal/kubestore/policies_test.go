package kubestore

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/remote-tunnel/remote-tunnel/api/v1alpha1"
)

func accessPolicy(name, ns string, permissions ...v1alpha1.AccessPolicyPermission) *v1alpha1.AccessPolicy {
	return &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec: v1alpha1.AccessPolicySpec{
			Subjects:    []v1alpha1.AccessPolicySubject{{Kind: "User", Name: "bob"}},
			Permissions: permissions,
		},
	}
}

func TestPoliciesFollowTheResources(t *testing.T) {
	ctx := context.Background()
	c := newFakeClient(t, interceptor.Funcs{},
		accessPolicy("share", namespace, "connect"),
		accessPolicy("elsewhere", "other", "get"),
		// The CRD refuses this; a policy that slips through is left out, not fatal.
		accessPolicy("broken", namespace, "host"),
	)
	var logs bytes.Buffer
	source := NewPolicies(c, namespace, slog.New(slog.NewTextHandler(&logs, nil)))

	names := func() []string {
		t.Helper()
		policies, err := source.Policies(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, p := range policies {
			out = append(out, p.Name)
		}
		return out
	}
	if got := names(); len(got) != 1 || got[0] != namespace+"/share" {
		t.Errorf("policies = %v", got)
	}
	names()
	if n := strings.Count(logs.String(), "ignoring an invalid AccessPolicy"); n != 1 {
		t.Errorf("the invalid policy was logged %d times, want once:\n%s", n, logs.String())
	}

	// Changes, additions and deletions show at once.
	share := &v1alpha1.AccessPolicy{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "share"}, share); err != nil {
		t.Fatal(err)
	}
	share.Spec.Permissions = []v1alpha1.AccessPolicyPermission{"get", "update"}
	if err := c.Update(ctx, share); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, accessPolicy("team", namespace, "get")); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(ctx, accessPolicy("broken", namespace)); err != nil {
		t.Fatal(err)
	}
	policies, err := source.Policies(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(policies) != 2 || len(policies[0].Permissions)+len(policies[1].Permissions) != 3 {
		t.Errorf("policies after changes = %+v", policies)
	}
	if len(source.converted) != 2 {
		t.Errorf("%d conversions kept, want 2", len(source.converted))
	}
}
