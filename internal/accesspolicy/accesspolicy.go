// Package accesspolicy turns AccessPolicy resources into the management API's
// policies, whether they come from the Kubernetes API or from a file.
package accesspolicy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"

	"github.com/remote-tunnel/remote-tunnel/api/v1alpha1"
	"github.com/remote-tunnel/remote-tunnel/internal/management"
)

// Convert checks an AccessPolicy as its CRD does and returns it as a management
// policy. Policies from a file get no other validation, so every rule is checked here.
func Convert(p *v1alpha1.AccessPolicy) (management.Policy, error) {
	policy := management.Policy{Name: p.Name}
	if p.Namespace != "" {
		policy.Name = p.Namespace + "/" + p.Name
	}
	spec := p.Spec
	if len(spec.Subjects) == 0 {
		return management.Policy{}, errors.New("it names no subjects")
	}
	for _, subject := range spec.Subjects {
		if subject.Name == "" {
			return management.Policy{}, errors.New("a subject has no name")
		}
		switch subject.Kind {
		case "User":
			policy.Users = append(policy.Users, subject.Name)
		case "Group":
			policy.Groups = append(policy.Groups, subject.Name)
		default:
			return management.Policy{}, fmt.Errorf("subject kind %q is not User or Group", subject.Kind)
		}
	}
	if len(spec.Permissions) == 0 {
		return management.Policy{}, errors.New("it grants no permissions")
	}
	for _, granted := range spec.Permissions {
		permission := management.Permission(granted)
		if !slices.Contains(management.Permissions, permission) {
			return management.Policy{}, fmt.Errorf("unknown permission %q", granted)
		}
		if permission == management.PermissionCreate && spec.Tunnels != nil {
			return management.Policy{}, errors.New("create applies to no tunnel in particular: leave out tunnels in a policy that grants it")
		}
		policy.Permissions = append(policy.Permissions, permission)
	}
	if t := spec.Tunnels; t != nil {
		policy.Tunnels = &management.TunnelSelector{Names: slices.Clone(t.Names), Owners: slices.Clone(t.Owners)}
		if t.Selector != nil {
			selector, err := metav1.LabelSelectorAsSelector(t.Selector)
			if err != nil {
				return management.Policy{}, fmt.Errorf("invalid tunnel selector: %w", err)
			}
			policy.Tunnels.Labels = selector
		}
	}
	return policy, nil
}

// LoadFile reads AccessPolicy resources from a YAML file, documents separated by
// "---", as kubectl would apply them.
func LoadFile(path string) (management.StaticPolicies, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("reading the access policy file: %w", err)
	}
	defer f.Close()
	policies, err := Load(f)
	if err != nil {
		return nil, fmt.Errorf("access policy file %s: %w", path, err)
	}
	return policies, nil
}

// Load reads AccessPolicy resources from YAML documents.
func Load(r io.Reader) (management.StaticPolicies, error) {
	reader := utilyaml.NewYAMLReader(bufio.NewReader(r))
	var policies management.StaticPolicies
	names := map[string]bool{}
	for n := 1; ; n++ {
		doc, err := reader.Read()
		if errors.Is(err, io.EOF) {
			return policies, nil
		}
		if err != nil {
			return nil, fmt.Errorf("document %d: %w", n, err)
		}
		if len(bytes.TrimSpace(doc)) == 0 {
			continue
		}
		data, err := utilyaml.ToJSON(doc)
		if err != nil {
			return nil, fmt.Errorf("document %d: %w", n, err)
		}
		if string(data) == "null" {
			// Only comments.
			continue
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		var p v1alpha1.AccessPolicy
		if err := decoder.Decode(&p); err != nil {
			return nil, fmt.Errorf("document %d: %w", n, err)
		}
		if p.APIVersion != v1alpha1.GroupVersion.String() || p.Kind != "AccessPolicy" {
			return nil, fmt.Errorf("document %d is a %s %s, not a %s AccessPolicy", n, p.APIVersion, p.Kind, v1alpha1.GroupVersion)
		}
		if p.Name == "" || names[p.Name] {
			return nil, fmt.Errorf("document %d: every policy needs a name of its own", n)
		}
		names[p.Name] = true
		policy, err := Convert(&p)
		if err != nil {
			return nil, fmt.Errorf("policy %s: %w", p.Name, err)
		}
		policies = append(policies, policy)
	}
}
