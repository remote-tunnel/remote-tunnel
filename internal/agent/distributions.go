package agent

import (
	"fmt"
	"slices"
	"strings"
)

// Distribution describes where the VS Code Server builds of one editor come from. The
// editor names its distribution by product.json's serverApplicationName.
type Distribution struct {
	// Name identifies the distribution in license settings, e.g. "vscode".
	Name string
	// ServerApp is product.json's serverApplicationName of the editor and its server.
	ServerApp string
	// DataFolder is product.json's serverDataFolderName: the server keeps its data and
	// extensions in this folder of the home directory, and the agent installs servers
	// into its "servers" subfolder.
	DataFolder string
	// DownloadURLs are URL templates of the server archive (tar.gz or zip), tried in
	// order. Placeholders: ${commit}, ${quality}, ${version}, ${release}, ${ide_version},
	// ${os} (linux or darwin) and ${arch} (x64 or arm64 unless Arch renames them).
	DownloadURLs []string
	// Arch renames architectures in download URLs, e.g. arm64 to arm.
	Arch map[string]string
	// Binary is the server executable in the archive's bin directory.
	Binary string
	// License marks a server that is not free software: the agent starts it only when
	// its license was accepted, and then passes --accept-server-license-terms.
	License bool
}

const (
	vscodeServerURL = "https://update.code.visualstudio.com/commit:${commit}/server-${os}-${arch}/${quality}"
	// Since VSCodium 1.99 a release is named by the editor version immediately followed
	// by product.json's release number.
	vscodiumServerURL = "https://github.com/VSCodium/vscodium/releases/download/${version}${release}/vscodium-reh-${os}-${arch}-${version}${release}.tar.gz"
	// The rehUrl of https://www.cursor.com/api/download.
	cursorServerURL = "https://downloads.cursor.com/remote-releases/${commit}/vscode-reh-${os}-${arch}.tar.gz"
)

// antigravityServerURLs are the mirrors Antigravity IDE's own remote-ssh extension
// downloads from, keyed by its IDE version (product.json's ideVersion), not the VS Code
// version it is based on.
func antigravityServerURLs(file string) []string {
	path := "${quality}/${ide_version}-${commit}/${os}-${arch}/" + file
	return []string{
		"https://edgedl.me.gvt1.com/edgedl/release2/j0qc3/antigravity/" + path,
		"https://redirector.gvt1.com/edgedl/release2/j0qc3/antigravity/" + path,
		"https://edgedl.me.gvt1.com/edgedl/antigravity/" + path,
		"https://redirector.gvt1.com/edgedl/antigravity/" + path,
	}
}

// Distributions are the editors whose servers the agent finds by itself.
var Distributions = []Distribution{
	{
		Name: "vscodium", ServerApp: "codium-server", DataFolder: ".vscodium-server",
		DownloadURLs: []string{vscodiumServerURL}, Binary: "codium-server",
	},
	{
		Name: "vscode", ServerApp: "code-server", DataFolder: ".vscode-server",
		DownloadURLs: []string{vscodeServerURL}, Binary: "code-server", License: true,
	},
	{
		Name: "vscode", ServerApp: "code-server-insiders", DataFolder: ".vscode-server-insiders",
		DownloadURLs: []string{vscodeServerURL}, Binary: "code-server-insiders", License: true,
	},
	{
		Name: "cursor", ServerApp: "cursor-server", DataFolder: ".cursor-server",
		DownloadURLs: []string{cursorServerURL}, Binary: "cursor-server", License: true,
	},
	{
		Name: "antigravity", ServerApp: "antigravity-ide-server", DataFolder: ".antigravity-ide-server",
		DownloadURLs: antigravityServerURLs("Antigravity%20IDE-reh.tar.gz"),
		Arch:         map[string]string{"arm64": "arm"},
		Binary:       "antigravity-ide-server", License: true,
	},
	{
		Name: "antigravity", ServerApp: "antigravity-ide-server-insiders", DataFolder: ".antigravity-ide-server-insiders",
		DownloadURLs: antigravityServerURLs("Antigravity%20IDE%20-%20Insiders-reh.tar.gz"),
		Arch:         map[string]string{"arm64": "arm"},
		Binary:       "antigravity-ide-server-insiders", License: true,
	},
}

// DistributionNames lists the names of the built-in distributions, without repeats.
func DistributionNames() []string {
	var names []string
	for _, d := range Distributions {
		if !slices.Contains(names, d.Name) {
			names = append(names, d.Name)
		}
	}
	return names
}

// LicensedDistributionNames lists the names of the distributions whose license must be
// accepted.
func LicensedDistributionNames() []string {
	var names []string
	for _, d := range Distributions {
		if d.License && !slices.Contains(names, d.Name) {
			names = append(names, d.Name)
		}
	}
	return names
}

// distributionByName returns the first distribution with a name, its stable build.
func distributionByName(dists []Distribution, name string) (Distribution, bool) {
	for _, d := range dists {
		if d.Name == name {
			return d, true
		}
	}
	return Distribution{}, false
}

func distributionByServerApp(dists []Distribution, app string) (Distribution, bool) {
	for _, d := range dists {
		if d.ServerApp == app {
			return d, true
		}
	}
	return Distribution{}, false
}

// ParseLicenses parses the value of -accept-server-license-terms: a comma-separated list
// of distribution names. "true" (the flag without a value) is the setting from before
// there were several distributions: it accepts the license of a server named with
// -vscode-server-url and of Microsoft's VS Code Server.
func ParseLicenses(value string) (custom bool, names []string, err error) {
	switch value {
	case "", "false":
		return false, nil, nil
	case "true":
		return true, []string{"vscode"}, nil
	}
	licensed := LicensedDistributionNames()
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		if !slices.Contains(licensed, name) {
			return false, nil, fmt.Errorf("unknown server license %q; one of %s", name, strings.Join(licensed, ", "))
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return false, names, nil
}
