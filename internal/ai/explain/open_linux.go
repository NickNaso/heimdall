// SPDX-License-Identifier: Apache-2.0

//go:build linux

package explain

import (
	"os"
	"syscall"
)

// openNoBlock opens path for reading without ever blocking in open(2) and
// without following a symlink in the last component.
//
// O_NONBLOCK is what matters: open(O_RDONLY) on a FIFO waits for a writer, and
// no context can interrupt a goroutine blocked in that syscall. With
// O_NONBLOCK the open returns at once; the caller then fstats the descriptor
// and reads only regular files, for which O_NONBLOCK has no effect.
func openNoBlock(path string) (*os.File, error) {
	for {
		fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: path, Err: err}
		}
		return os.NewFile(uintptr(fd), path), nil
	}
}
