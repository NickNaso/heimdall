// SPDX-License-Identifier: Apache-2.0

package version

import (
	"strings"
	"testing"
)

func TestInfoString(t *testing.T) {
	tests := []struct {
		name string
		info Info
		want string
	}{
		{"release", Info{Version: "v0.0.1", Commit: "abc1234", Date: "2026-12-08T00:00:00Z", Go: "go1.25.0", Arch: "linux/amd64"},
			"v0.0.1 (abc1234) built 2026-12-08T00:00:00Z go1.25.0 linux/amd64"},
		{"dirty", Info{Version: "dev", Commit: "abc1234", Dirty: true, Go: "go1.25.0", Arch: "linux/arm64"},
			"dev (abc1234, dirty) go1.25.0 linux/arm64"},
		{"bare", Info{Version: "dev", Go: "go1.25.0", Arch: "linux/amd64"},
			"dev go1.25.0 linux/amd64"},
	}
	for _, tt := range tests {
		if got := tt.info.String(); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestGetKeepsLdflagsValues(t *testing.T) {
	oldV, oldC, oldD := Version, Commit, Date
	t.Cleanup(func() { Version, Commit, Date = oldV, oldC, oldD })

	Version, Commit, Date = "v1.2.3", "deadbeef", "2026-01-01T00:00:00Z"
	got := Get()
	if got.Version != "v1.2.3" || got.Commit != "deadbeef" || got.Date != "2026-01-01T00:00:00Z" || got.Dirty {
		t.Fatalf("ldflags values overwritten: %+v", got)
	}
	if !strings.HasPrefix(got.Go, "go") || got.Arch == "" {
		t.Fatalf("runtime fields missing: %+v", got)
	}
}
