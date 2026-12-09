package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// TunnelSpec is the desired state of a tunnel.
type TunnelSpec struct {
	// Owner is the user the tunnel belongs to, as the tunnel server's authenticator
	// names them. The owner may manage the tunnel and connect to it.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Owner string `json:"owner"`

	// DisplayName is a human-readable name for the tunnel.
	// +optional
	// +kubebuilder:validation:MaxLength=128
	DisplayName string `json:"displayName,omitempty"`

	// Description describes the tunnel.
	// +optional
	// +kubebuilder:validation:MaxLength=1024
	Description string `json:"description,omitempty"`

	// Labels are free-form tags reported to Dev Tunnels clients. They are unrelated
	// to the object's metadata labels.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +listType=set
	Labels []string `json:"labels,omitempty"`

	// Ports are the ports the tunnel's host forwards.
	// +optional
	// +kubebuilder:validation:MaxItems=256
	// +listType=map
	// +listMapKey=port
	Ports []TunnelPort `json:"ports,omitempty"`

	// Host names who may serve the tunnel besides its owner.
	// +optional
	Host *TunnelHost `json:"host,omitempty"`
}

// TunnelPort is a port a tunnel forwards.
type TunnelPort struct {
	// Port is the TCP port on the host.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	Port int32 `json:"port"`

	// Name of the port.
	// +optional
	// +kubebuilder:validation:MaxLength=128
	Name string `json:"name,omitempty"`

	// Description of the port.
	// +optional
	// +kubebuilder:validation:MaxLength=1024
	Description string `json:"description,omitempty"`

	// Protocol hints how clients should treat the port, for example "http".
	// +optional
	// +kubebuilder:validation:MaxLength=32
	Protocol string `json:"protocol,omitempty"`

	// Labels are free-form tags for the port.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +listType=set
	Labels []string `json:"labels,omitempty"`
}

// TunnelHost names an identity that may serve a tunnel.
type TunnelHost struct {
	// ServiceAccount is the name of a ServiceAccount in the tunnel's namespace. A
	// process presenting a token of that ServiceAccount, such as an agent in a pod,
	// may serve the tunnel but not change or delete it.
	// +optional
	// +kubebuilder:validation:MaxLength=253
	ServiceAccount string `json:"serviceAccount,omitempty"`
}

// TunnelConditionHostConnected is true while a host serves the tunnel through the
// relay.
const TunnelConditionHostConnected = "HostConnected"

// TunnelStatus is the observed state of a tunnel, maintained by the tunnel server.
type TunnelStatus struct {
	// Endpoints are the hosts registered to serve the tunnel.
	// +optional
	// +listType=map
	// +listMapKey=id
	Endpoints []TunnelEndpoint `json:"endpoints,omitempty"`

	// Conditions describe the tunnel's state. HostConnected tells whether a host is
	// connected to the relay for this tunnel.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// TunnelEndpoint records a host registered to serve a tunnel.
type TunnelEndpoint struct {
	// ID identifies the endpoint.
	ID string `json:"id"`

	// HostID identifies the host process.
	HostID string `json:"hostId"`

	// ConnectionMode is how clients reach the host, for example "TunnelRelay".
	ConnectionMode string `json:"connectionMode"`

	// HostPublicKeys are the host's SSH public keys, base64-encoded in SSH wire
	// format. Clients verify the host against them.
	// +optional
	// +listType=atomic
	HostPublicKeys []string `json:"hostPublicKeys,omitempty"`
}

// Tunnel is a tunnel served through the remote-tunnel relay. Its name is the tunnel
// id that hosts and clients use.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=tun
// +kubebuilder:printcolumn:name="Owner",type=string,JSONPath=`.spec.owner`
// +kubebuilder:printcolumn:name="Host SA",type=string,JSONPath=`.spec.host.serviceAccount`
// +kubebuilder:printcolumn:name="Connected",type=string,JSONPath=`.status.conditions[?(@.type=="HostConnected")].status`
// +kubebuilder:printcolumn:name="Host ID",type=string,JSONPath=`.status.endpoints[0].hostId`,priority=1
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="self.metadata.name.matches('^[a-z0-9][a-z0-9-]{1,58}[a-z0-9]$')",message="the name is the tunnel id: 3 to 60 lowercase letters, digits and hyphens, not starting or ending with a hyphen"
type Tunnel struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   TunnelSpec   `json:"spec"`
	Status TunnelStatus `json:"status,omitempty"`
}

// TunnelList is a list of tunnels.
//
// +kubebuilder:object:root=true
type TunnelList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Tunnel `json:"items"`
}

func init() {
	SchemeBuilder.Register(&Tunnel{}, &TunnelList{})
}
