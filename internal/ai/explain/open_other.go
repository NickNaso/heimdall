// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package explain

import "os"

// openNoBlock: outside Linux (where Heimdall does not run its probes, only its
// tests) a plain open is enough. The caller still checks with fstat that the
// descriptor is the regular file seen by Lstat before reading it.
func openNoBlock(path string) (*os.File, error) { return os.Open(path) }
