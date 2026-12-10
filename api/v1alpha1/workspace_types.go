package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// WorkspaceMountPath is where a workspace's storage is mounted, and the folder editors
// open.
const WorkspaceMountPath = "/workspace"

// WorkspaceSpec is the desired state of a development environment.
// +kubebuilder:validation:XValidation:rule="!has(self.args) || has(self.command)",message="args need a command: the agent replaces the image's entrypoint, so args alone would not run"
type WorkspaceSpec struct {
	// Owner is the user the workspace belongs to, as the tunnel server's authenticator
	// names them. Only the owner sees the workspace's tunnel and can connect to it.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Owner string `json:"owner"`

	// DisplayName is a human-readable name for the workspace's tunnel.
	// +optional
	// +kubebuilder:validation:MaxLength=128
	DisplayName string `json:"displayName,omitempty"`

	// Image is the development container's image: the tools and the shell the editor
	// works with. It needs glibc for the VS Code Server and CA certificates to download
	// it.
	// +kubebuilder:validation:MinLength=1
	Image string `json:"image"`

	// ImagePullPolicy of the development container.
	// +optional
	// +kubebuilder:validation:Enum=Always;IfNotPresent;Never
	ImagePullPolicy corev1.PullPolicy `json:"imagePullPolicy,omitempty"`

	// Command runs in the development container next to the tunnel agent, which takes
	// over the container's entrypoint: the image's own entrypoint and command do not
	// run. The container restarts when the command exits. Without a command, the agent
	// alone keeps the container running.
	// +optional
	// +listType=atomic
	Command []string `json:"command,omitempty"`

	// Args are the arguments of Command.
	// +optional
	// +listType=atomic
	Args []string `json:"args,omitempty"`

	// Env sets environment variables in the development container.
	// +optional
	// +listType=map
	// +listMapKey=name
	Env []corev1.EnvVar `json:"env,omitempty"`

	// Resources of the development container.
	// +optional
	Resources corev1.ResourceRequirements `json:"resources,omitempty"`

	// Storage keeps the workspace folder on a PersistentVolumeClaim. Without it the
	// folder is an emptyDir, lost when the pod goes away.
	// +optional
	Storage *WorkspaceStorage `json:"storage,omitempty"`

	// VSCode selects the VS Code Server that editors start in the workspace.
	// +optional
	// +kubebuilder:default={}
	VSCode WorkspaceVSCode `json:"vscode,omitempty"`

	// Ports are ports in the development container that the tunnel forwards, besides
	// the agent's own.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +listType=map
	// +listMapKey=port
	Ports []TunnelPort `json:"ports,omitempty"`

	// Access shares the workspace with users and groups besides its owner. The
	// operator turns each entry into an AccessPolicy for the workspace's tunnel, owned
	// by the workspace, so whoever may change the Workspace decides who it is shared
	// with.
	// +optional
	// +kubebuilder:validation:MaxItems=16
	// +listType=atomic
	Access []WorkspaceAccess `json:"access,omitempty"`
}

// WorkspaceAccess grants users and groups permissions on a workspace's tunnel.
type WorkspaceAccess struct {
	// Subjects are who is granted access.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +listType=atomic
	Subjects []AccessPolicySubject `json:"subjects"`

	// Permissions are what they may do: get (see the workspace), connect (open it
	// from an editor), update (change its tunnel and ports) and delete (delete its
	// tunnel, which the operator then creates again). connect, update and delete
	// include get.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=4
	// +listType=set
	Permissions []WorkspacePermission `json:"permissions"`
}

// WorkspacePermission is a permission a workspace can share: those of
// AccessPolicyPermission that apply to one tunnel.
// +kubebuilder:validation:Enum=get;connect;update;delete
type WorkspacePermission string

// WorkspaceStorage describes the PersistentVolumeClaim of a workspace.
type WorkspaceStorage struct {
	// Size of the volume.
	Size resource.Quantity `json:"size"`

	// StorageClassName of the claim; the cluster's default class when empty.
	// +optional
	StorageClassName *string `json:"storageClassName,omitempty"`

	// RetainOnDelete keeps the claim when the workspace is deleted. Otherwise it is
	// deleted with the workspace.
	// +optional
	RetainOnDelete bool `json:"retainOnDelete,omitempty"`
}

// VS Code Server distributions. Each editor gets the server of its own distribution.
const (
	VSCodeServerVSCodium    = "vscodium"
	VSCodeServerVSCode      = "vscode"
	VSCodeServerCursor      = "cursor"
	VSCodeServerAntigravity = "antigravity"
)

// WorkspaceVSCode configures the VS Code Servers editors start in the workspace. The
// agent picks the server that matches the editor that connects: VSCodium, Microsoft's
// VS Code, Cursor or Antigravity IDE. It starts every server with its license accepted
// (--accept-server-license-terms).
type WorkspaceVSCode struct {
	// Server is the distribution for editors that do not say which they are (versions
	// of the extension before they did).
	// +optional
	// +kubebuilder:default=vscodium
	// +kubebuilder:validation:Enum=vscodium;vscode;cursor;antigravity
	Server string `json:"server,omitempty"`
}

// WorkspacePhase summarizes where a workspace is in its life.
// +kubebuilder:validation:Enum=Pending;Starting;Running;Failed
type WorkspacePhase string

const (
	// WorkspacePending: the pod is not running yet, for example while it is scheduled
	// or its image is pulled.
	WorkspacePending WorkspacePhase = "Pending"
	// WorkspaceStarting: the pod runs, but its agent has not connected to the relay.
	WorkspaceStarting WorkspacePhase = "Starting"
	// WorkspaceRunning: the agent serves the tunnel; editors can connect.
	WorkspaceRunning WorkspacePhase = "Running"
	// WorkspaceFailed: the workspace cannot run without a change; see the Ready
	// condition.
	WorkspaceFailed WorkspacePhase = "Failed"
)

// Workspace condition types.
const (
	// WorkspaceConditionReady is true while editors can connect to the workspace.
	WorkspaceConditionReady = "Ready"
	// WorkspaceConditionStorageResized is present, and false, while the cluster
	// refuses to grow the workspace's claim to spec.storage.size, for example because
	// its storage class cannot expand volumes.
	WorkspaceConditionStorageResized = "StorageResized"
	// WorkspaceConditionAccessApplied is present while spec.access is set: true once
	// its AccessPolicies exist, false if they cannot be created, for example because
	// the AccessPolicy CRD is not installed.
	WorkspaceConditionAccessApplied = "AccessApplied"
)

// WorkspaceStatus is the observed state of a workspace, maintained by the operator.
type WorkspaceStatus struct {
	// ObservedGeneration is the generation the status describes.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Phase summarizes the workspace's state.
	// +optional
	Phase WorkspacePhase `json:"phase,omitempty"`

	// TunnelID is the id of the workspace's tunnel, the name editors list.
	// +optional
	TunnelID string `json:"tunnelId,omitempty"`

	// URI opens the workspace folder in an editor with the remote-tunnel extension.
	// +optional
	URI string `json:"uri,omitempty"`

	// PodName is the workspace's pod.
	// +optional
	PodName string `json:"podName,omitempty"`

	// Conditions describe the workspace's state in detail.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// Workspace is a development environment in the cluster: a pod running the given
// image with the tunnel agent, reachable from editors through its tunnel. The
// operator creates the pod, a ServiceAccount, the Tunnel and the storage, all owned by
// the workspace. The workspace's name is its tunnel id.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=ws
// +kubebuilder:printcolumn:name="Owner",type=string,JSONPath=`.spec.owner`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Image",type=string,JSONPath=`.spec.image`,priority=1
// +kubebuilder:printcolumn:name="URI",type=string,JSONPath=`.status.uri`,priority=1
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="self.metadata.name.matches('^[a-z0-9][a-z0-9-]{1,58}[a-z0-9]$')",message="the name is the tunnel id: 3 to 60 lowercase letters, digits and hyphens, not starting or ending with a hyphen"
type Workspace struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   WorkspaceSpec   `json:"spec"`
	Status WorkspaceStatus `json:"status,omitempty"`
}

// WorkspaceList is a list of workspaces.
//
// +kubebuilder:object:root=true
type WorkspaceList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Workspace `json:"items"`
}

func init() {
	SchemeBuilder.Register(&Workspace{}, &WorkspaceList{})
}
