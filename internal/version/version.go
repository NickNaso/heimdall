// SPDX-License-Identifier: Apache-2.0

// Package version holds the build identity of the Heimdall binaries.
//
// Release builds set the variables with -ldflags, for example:
//
//	go build -ldflags "-X github.com/NickNaso/heimdall/internal/version.Version=v0.0.1 \
//	  -X github.com/NickNaso/heimdall/internal/version.Commit=$(git rev-parse --short HEAD) \
//	  -X github.com/NickNaso/heimdall/internal/version.Date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
//
// Without -ldflags (go build, go install) the values fall back to what the Go
// toolchain embeds in the binary: the module version and the VCS revision.
package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

// Set with -ldflags -X at build time. They must stay plain string variables.
var (
	Version = "dev"
	Commit  = ""
	Date    = ""
)

// Info is the resolved build identity.
type Info struct {
	Version string
	Commit  string
	Date    string
	Dirty   bool
	Go      string
	Arch    string
}

// Get resolves the build identity, filling the values -ldflags left empty
// from the build info embedded by the Go toolchain.
func Get() Info {
	info := Info{
		Version: Version,
		Commit:  Commit,
		Date:    Date,
		Go:      runtime.Version(),
		Arch:    runtime.GOOS + "/" + runtime.GOARCH,
	}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return info
	}
	if info.Version == "dev" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		info.Version = bi.Main.Version
	}
	if Commit != "" {
		return info // -ldflags build: trust the injected identity as a whole
	}
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			info.Commit = s.Value
			if len(info.Commit) > 12 {
				info.Commit = info.Commit[:12]
			}
		case "vcs.time":
			if info.Date == "" {
				info.Date = s.Value
			}
		case "vcs.modified":
			info.Dirty = s.Value == "true"
		}
	}
	return info
}

// String formats the build identity on one line, for -version output.
func (i Info) String() string {
	s := i.Version
	if i.Commit != "" {
		s += " (" + i.Commit
		if i.Dirty {
			s += ", dirty"
		}
		s += ")"
	}
	if i.Date != "" {
		s += " built " + i.Date
	}
	return fmt.Sprintf("%s %s %s", s, i.Go, i.Arch)
}

// String is a shortcut for Get().String().
func String() string { return Get().String() }
