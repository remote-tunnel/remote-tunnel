// Package v1alpha1 contains the v1alpha1 API of the remote-tunnel.github.io group.
//
// +kubebuilder:object:generate=true
// +groupName=remote-tunnel.github.io
package v1alpha1

import (
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/scheme"
)

var (
	// GroupVersion is the group and version of the objects in this package.
	GroupVersion = schema.GroupVersion{Group: "remote-tunnel.github.io", Version: "v1alpha1"}

	// SchemeBuilder registers the types of this package with a runtime scheme.
	SchemeBuilder = &scheme.Builder{GroupVersion: GroupVersion}

	// AddToScheme adds the types of this package to a runtime scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)
