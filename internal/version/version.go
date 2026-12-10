// Package version holds build version information.
package version

import "runtime/debug"

// Version is set at build time with
// -ldflags "-X github.com/Dhiva-Labs/pq-tls-proxy/internal/version.Version=v0.1.0".
var Version = "dev"

// String returns the version, falling back to module build information when
// the binary was built without ldflags (for example with go install).
func String() string {
	if Version != "dev" {
		return Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return Version
}
