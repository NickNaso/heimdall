//go:build !linux

package explain

import "io/fs"

// ownerIDs: the owner is not available outside Linux.
func ownerIDs(fs.FileInfo) (uid, gid uint32, ok bool) { return 0, 0, false }
