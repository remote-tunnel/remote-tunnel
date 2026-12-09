package v1alpha1

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
)

// TestExampleWorkspace keeps deploy/k8s/example.yaml in step with the API: every field it
// sets must exist in WorkspaceSpec, with the right type.
func TestExampleWorkspace(t *testing.T) {
	data, err := os.ReadFile("../../deploy/k8s/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := utilyaml.ToJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()
	var ws Workspace
	if err := dec.Decode(&ws); err != nil {
		t.Fatalf("example.yaml does not match the Workspace type: %v", err)
	}

	if got, want := ws.APIVersion, GroupVersion.String(); got != want {
		t.Errorf("apiVersion = %q, want %q", got, want)
	}
	if ws.Kind != "Workspace" {
		t.Errorf("kind = %q, want Workspace", ws.Kind)
	}
	if ws.Name == "" || ws.Spec.Owner == "" || ws.Spec.Image == "" {
		t.Errorf("name, owner and image are required: %q, %q, %q", ws.Name, ws.Spec.Owner, ws.Spec.Image)
	}
	// The CRD's CEL rule: a default server other than VSCodium must have its license
	// accepted.
	if s := ws.Spec.VSCode.Server; s != "" && s != VSCodeServerVSCodium {
		accepted := false
		for _, l := range ws.Spec.VSCode.AcceptLicenses {
			accepted = accepted || l == s
		}
		if !accepted {
			t.Errorf("vscode.server %q is not in acceptLicenses %v", s, ws.Spec.VSCode.AcceptLicenses)
		}
	}
}
