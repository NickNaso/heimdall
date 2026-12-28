// SPDX-License-Identifier: Apache-2.0

//go:build linux

package explain

import (
	"fmt"
	"io/fs"
	"syscall"
)

// ownerOf reports the file's uid and gid, when available.
func ownerOf(fi fs.FileInfo) string {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf(" uid=%d gid=%d", st.Uid, st.Gid)
	}
	return ""
}
