//go:build linux

package explain

import (
	"io/fs"
	"syscall"
)

// ownerIDs reports the file's uid and gid, when available.
func ownerIDs(fi fs.FileInfo) (uid, gid uint32, ok bool) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Uid, st.Gid, true
	}
	return 0, 0, false
}
