// SPDX-License-Identifier: Apache-2.0

//go:build linux

package pipeline

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"path"
	"strings"
	"unsafe"

	"github.com/NickNaso/heimdall/internal/probe"
)

// Flags in ExecEvent.ExeLen and CwdLen (see bpf/heimdall.h).
const (
	pathDetached  = uint32(1) << 31
	pathTruncated = uint32(1) << 30
	pathFlags     = pathDetached | pathTruncated
)

// binaryKey identifies a binary in the novelty set. It is a digest so that a
// key can be built without allocating, whatever the length of the path.
type binaryKey [sha256.Size]byte

// execPath is what an exec event says about the file that was run.
type execPath struct {
	path       string // reported in the alert
	suspicious bool
}

// binaryKey is the digest of the absolute path of the file passed to execve,
// so that "./x" from /tmp and "//tmp/x" are the same binary.
func (a *Analyzer) binaryKey(ev *probe.ExecEvent) binaryKey {
	a.pathBuf = appendExecPath(a.pathBuf[:0], ev)
	// A filename that fills the buffer was cut short: only the file identity
	// tells apart two binaries sharing that prefix.
	if len(cBytes(ev.Filename[:])) == len(ev.Filename)-1 {
		a.pathBuf = appendFileID(append(a.pathBuf, 0), ev.ExeId.Ino, ev.ExeId.Dev)
	}
	return sha256.Sum256(a.pathBuf)
}

// resolveExec checks both the path passed to execve and the mapped executable:
// the first names a script (the executable is then its interpreter), the
// second sees through symlinks, ".." and chroot.
func (a *Analyzer) resolveExec(ev *probe.ExecEvent) execPath {
	a.pathBuf = appendExecPath(a.pathBuf[:0], ev)
	invoked := string(a.pathBuf)
	if i := strings.IndexByte(invoked, 0); i >= 0 {
		// The working directory is unknown: report the filename alone. A
		// directory too deep to resolve is suspicious by itself, otherwise
		// nesting would be a way to hide /tmp.
		if exe, ok := kernelPath(ev.Exe[:], ev.ExeLen); ok && suspiciousPath(exe) {
			return execPath{path: exe, suspicious: true}
		}
		return execPath{path: invoked[:i], suspicious: (ev.CwdLen|ev.ExeLen)&pathTruncated != 0}
	}
	if invoked != "" && suspiciousPath(path.Clean(invoked)) {
		return execPath{path: invoked, suspicious: true}
	}
	if exe, ok := kernelPath(ev.Exe[:], ev.ExeLen); ok && suspiciousPath(exe) {
		return execPath{path: exe, suspicious: true}
	}
	// The invoked path looks harmless, but a symlink may lead to an executable
	// too deep to resolve: as above, that is suspicious by itself.
	return execPath{path: invoked, suspicious: ev.ExeLen&pathTruncated != 0}
}

// appendExecPath appends the normalized absolute path of ev.Filename to dst,
// which must be empty. If a relative filename cannot be made absolute, it
// appends the filename, a NUL, the raw working directory and its identity, so
// that the same name in different directories does not collapse into one key,
// even when the names that could be recorded are the same.
func appendExecPath(dst []byte, ev *probe.ExecEvent) []byte {
	name := cBytes(ev.Filename[:])
	if len(name) == 0 || name[0] == '/' || strings.HasPrefix(string(name), "memfd:") {
		return appendNormalized(dst, name)
	}
	n := ev.CwdLen
	cwd := ev.Cwd[:min(int(n&^pathFlags), len(ev.Cwd))]
	if n&pathFlags != 0 {
		dst = append(appendNormalized(dst, name), 0)
		dst = append(dst, asBytes(cwd)...)
		return appendFileID(dst, ev.CwdId.Ino, ev.CwdId.Dev)
	}
	dst = appendKernelNames(dst, cwd)
	dst = append(dst, '/')
	return appendNormalized(dst, name)
}

func appendFileID(dst []byte, ino uint64, dev uint32) []byte {
	dst = binary.LittleEndian.AppendUint64(dst, ino)
	return binary.LittleEndian.AppendUint32(dst, dev)
}

// appendNormalized appends p to dst without empty and "." components.
// ".." is kept on purpose: removing it lexically is wrong after a symlink, and
// could make a new binary look like a known one.
func appendNormalized(dst, p []byte) []byte {
	for i := 0; i < len(p); {
		j := i
		for j < len(p) && p[j] != '/' {
			j++
		}
		if c := p[i:j]; len(c) > 0 && string(c) != "." {
			if (len(dst) == 0 && p[0] == '/') || (len(dst) > 0 && dst[len(dst)-1] != '/') {
				dst = append(dst, '/')
			}
			dst = append(dst, c...)
		}
		i = j + 1
	}
	return dst
}

// kernelPath joins the names recorded by the kernel. ok is false when the
// path is not known.
func kernelPath(buf []int8, n uint32) (p string, ok bool) {
	if n&pathTruncated != 0 {
		return "", false
	}
	detached := n&pathDetached != 0
	n &^= pathDetached
	if int(n) > len(buf) {
		return "", false
	}
	joined := string(appendKernelNames(nil, buf[:n]))
	if detached {
		// A name with no root, such as "memfd:x".
		return strings.TrimPrefix(joined, "/"), true
	}
	if joined == "" {
		return "/", true
	}
	return joined, true
}

// appendKernelNames appends "/name" for each of the NUL-terminated names in
// buf, which the kernel records from the leaf up: last name first.
func appendKernelNames(dst []byte, buf []int8) []byte {
	names := asBytes(buf)
	for end := len(names); end > 0; {
		end-- // the NUL
		start := bytes.LastIndexByte(names[:end], 0) + 1
		dst = append(append(dst, '/'), names[start:end]...)
		end = start
	}
	return dst
}

func asBytes(b []int8) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(unsafe.SliceData(b))), len(b))
}
