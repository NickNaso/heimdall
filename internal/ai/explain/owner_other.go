// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package explain

import "io/fs"

// ownerOf: the owner is not available outside Linux.
func ownerOf(fs.FileInfo) string { return "" }
