package management

import (
	"context"
	"slices"

	"k8s.io/apimachinery/pkg/labels"
)

// Permission is what an access policy can allow on tunnels.
type Permission string

const (
	// PermissionGet reads a tunnel and its ports, and shows it in lists.
	PermissionGet Permission = "get"
	// PermissionConnect obtains connect tokens: opening the tunnel from an editor.
	PermissionConnect Permission = "connect"
	// PermissionUpdate changes a tunnel and its ports.
	PermissionUpdate Permission = "update"
	// PermissionDelete deletes a tunnel.
	PermissionDelete Permission = "delete"
	// PermissionCreate creates tunnels, owned by the creator.
	PermissionCreate Permission = "create"
)

// Permissions lists every permission.
var Permissions = []Permission{PermissionGet, PermissionConnect, PermissionUpdate, PermissionDelete, PermissionCreate}

// Policy grants users and groups permissions on the tunnels it selects. Policies only
// add access: owners and hosts keep theirs, and nothing denies.
type Policy struct {
	// Name identifies the policy in logs.
	Name   string
	Users  []string
	Groups []string
	// Tunnels selects the tunnels; nil selects every tunnel.
	Tunnels *TunnelSelector
	// Permissions are what the policy allows. connect, update and delete include get.
	Permissions []Permission
}

// TunnelSelector selects tunnels by every condition given.
type TunnelSelector struct {
	// Names are tunnel ids; empty: any.
	Names []string
	// Owners; empty: any.
	Owners []string
	// Labels matches Tunnel.ObjectLabels; nil: any.
	Labels labels.Selector
}

// PolicySource provides the access policies in force.
type PolicySource interface {
	Policies(ctx context.Context) ([]Policy, error)
}

// StaticPolicies is a fixed set of policies, such as one read from a file.
type StaticPolicies []Policy

// Policies implements PolicySource.
func (p StaticPolicies) Policies(context.Context) ([]Policy, error) { return p, nil }

// appliesTo reports whether the policy names the user or one of the groups.
func (p *Policy) appliesTo(user string, groups []string) bool {
	return slices.Contains(p.Users, user) || slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(p.Groups, g) })
}

// allows reports whether the policy allows perm, counting get as part of connect,
// update and delete: they are of no use on a tunnel that cannot be read.
func (p *Policy) allows(perm Permission) bool {
	if slices.Contains(p.Permissions, perm) {
		return true
	}
	return perm == PermissionGet && slices.ContainsFunc(p.Permissions, func(have Permission) bool {
		return have == PermissionConnect || have == PermissionUpdate || have == PermissionDelete
	})
}

// selects reports whether the policy applies to the tunnel.
func (p *Policy) selects(tunnel Tunnel) bool {
	s := p.Tunnels
	if s == nil {
		return true
	}
	return (len(s.Names) == 0 || slices.Contains(s.Names, tunnel.ID)) &&
		(len(s.Owners) == 0 || slices.Contains(s.Owners, tunnel.Owner)) &&
		(s.Labels == nil || s.Labels.Matches(labels.Set(tunnel.ObjectLabels)))
}

// grants is the caller's view of the policies: those that name them.
type grants []Policy

func grantsFor(policies []Policy, user string, groups []string) grants {
	var mine grants
	for _, p := range policies {
		if p.appliesTo(user, groups) {
			mine = append(mine, p)
		}
	}
	return mine
}

// allow reports whether a policy allows perm on the tunnel.
func (g grants) allow(tunnel Tunnel, perm Permission) bool {
	return slices.ContainsFunc(g, func(p Policy) bool { return p.allows(perm) && p.selects(tunnel) })
}

// allowCreate reports whether a policy allows creating tunnels.
func (g grants) allowCreate() bool {
	return slices.ContainsFunc(g, func(p Policy) bool { return p.allows(PermissionCreate) })
}

// mayRead reports whether any policy could let the caller read some tunnel, so a
// listing must look beyond the caller's own tunnels.
func (g grants) mayRead() bool {
	return slices.ContainsFunc(g, func(p Policy) bool { return p.allows(PermissionGet) })
}
