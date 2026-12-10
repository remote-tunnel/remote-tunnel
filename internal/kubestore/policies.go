package kubestore

import (
	"context"
	"fmt"
	"log/slog"
	"sync"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/remote-tunnel/remote-tunnel/api/v1alpha1"
	"github.com/remote-tunnel/remote-tunnel/internal/accesspolicy"
	"github.com/remote-tunnel/remote-tunnel/internal/management"
)

// Policies is a management.PolicySource reading the AccessPolicy resources of one
// namespace through a cache, so that no request waits on the API server. Each version
// of a policy is converted once; one that fails to convert is left out and logged once.
type Policies struct {
	reader    client.Reader
	namespace string
	log       *slog.Logger

	mu sync.Mutex
	// converted holds the last conversion of each policy, by namespace/name.
	converted map[string]convertedPolicy
}

type convertedPolicy struct {
	uid             types.UID
	resourceVersion string
	policy          management.Policy
	err             error
}

var _ management.PolicySource = (*Policies)(nil)

// NewPolicies returns the policies of namespace as reader sees them.
func NewPolicies(reader client.Reader, namespace string, logger *slog.Logger) *Policies {
	if logger == nil {
		logger = slog.Default()
	}
	return &Policies{reader: reader, namespace: namespace, log: logger, converted: map[string]convertedPolicy{}}
}

// Policies implements management.PolicySource.
func (p *Policies) Policies(ctx context.Context) ([]management.Policy, error) {
	list := &v1alpha1.AccessPolicyList{}
	if err := p.reader.List(ctx, list, client.InNamespace(p.namespace)); err != nil {
		return nil, fmt.Errorf("listing AccessPolicies in %s: %w", p.namespace, err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	seen := make(map[string]bool, len(list.Items))
	policies := make([]management.Policy, 0, len(list.Items))
	for i := range list.Items {
		obj := &list.Items[i]
		key := obj.Namespace + "/" + obj.Name
		seen[key] = true
		entry, ok := p.converted[key]
		if !ok || entry.uid != obj.UID || entry.resourceVersion != obj.ResourceVersion {
			entry = convertedPolicy{uid: obj.UID, resourceVersion: obj.ResourceVersion}
			entry.policy, entry.err = accesspolicy.Convert(obj)
			if entry.err != nil {
				p.log.Warn("ignoring an invalid AccessPolicy", "policy", key, "err", entry.err)
			}
			p.converted[key] = entry
		}
		if entry.err == nil {
			policies = append(policies, entry.policy)
		}
	}
	for key := range p.converted {
		if !seen[key] {
			delete(p.converted, key)
		}
	}
	return policies, nil
}
