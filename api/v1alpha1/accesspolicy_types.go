package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// AccessPolicySpec grants users and groups permissions on tunnels they do not own.
//
// +kubebuilder:validation:XValidation:rule="!('create' in self.permissions) || !has(self.tunnels)",message="create applies to no tunnel in particular: leave out tunnels in a policy that grants it"
type AccessPolicySpec struct {
	// Subjects are who the policy grants access to.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=256
	// +listType=atomic
	Subjects []AccessPolicySubject `json:"subjects"`

	// Tunnels selects the tunnels the policy applies to: every condition given must
	// hold. Omitted, the policy applies to every tunnel in the namespace.
	// +optional
	Tunnels *AccessPolicyTunnels `json:"tunnels,omitempty"`

	// Permissions are what the subjects may do with the selected tunnels:
	// get (read the tunnel and its ports, see it in lists), connect (open it from an
	// editor), update (change it and its ports), delete, and create (create tunnels of
	// their own). connect, update and delete include get. Hosting a tunnel cannot be
	// granted: only the identity in the Tunnel's spec.host may serve it.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=5
	// +listType=set
	Permissions []AccessPolicyPermission `json:"permissions"`
}

// AccessPolicySubject is a user or a group, as the tunnel server's authenticators name
// them.
type AccessPolicySubject struct {
	// Kind is User or Group.
	// +kubebuilder:validation:Enum=User;Group
	Kind string `json:"kind"`

	// Name of the user or group.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
}

// AccessPolicyTunnels selects tunnels. Every condition given must hold.
type AccessPolicyTunnels struct {
	// Names of the tunnels (their ids).
	// +optional
	// +kubebuilder:validation:MaxItems=256
	// +listType=set
	Names []string `json:"names,omitempty"`

	// Owners of the tunnels.
	// +optional
	// +kubebuilder:validation:MaxItems=256
	// +listType=set
	Owners []string `json:"owners,omitempty"`

	// Selector matches the labels of the Tunnel resources. The operator copies a
	// Workspace's labels to its Tunnel.
	// +optional
	Selector *metav1.LabelSelector `json:"selector,omitempty"`
}

// AccessPolicyPermission is something an access policy can allow.
// +kubebuilder:validation:Enum=get;connect;update;delete;create
type AccessPolicyPermission string

// AccessPolicy grants users and groups access to tunnels they do not own. Policies
// only add access; a tunnel's owner and its host keep theirs whatever the policies
// say.
//
// +kubebuilder:object:root=true
// +kubebuilder:resource:shortName=ap
// +kubebuilder:printcolumn:name="Permissions",type=string,JSONPath=`.spec.permissions`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type AccessPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec AccessPolicySpec `json:"spec"`
}

// AccessPolicyList is a list of access policies.
//
// +kubebuilder:object:root=true
type AccessPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AccessPolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AccessPolicy{}, &AccessPolicyList{})
}
