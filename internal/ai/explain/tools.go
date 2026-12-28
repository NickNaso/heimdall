// SPDX-License-Identifier: Apache-2.0

package explain

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Every tool is read-only and scoped to the chain under investigation: their
// arguments come from the model, which reads data chosen by an attacker, so
// they must not be usable to explore the host.

// ToolNames lists the available tools, in the order they are offered.
var ToolNames = []string{"chain_alerts", "process_info", "file_info"}

// ToolsByName builds the requested allowlist (e.g. from the -tools flag).
func ToolsByName(names []string) ([]Tool, error) {
	all := map[string]Tool{
		"chain_alerts": chainAlertsTool{},
		"process_info": processInfoTool{procRoot: "/proc"},
		"file_info":    fileInfoTool{maxHash: 64 << 20},
	}
	var out []Tool
	seen := map[string]bool{}
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" || seen[n] {
			continue
		}
		t, ok := all[n]
		if !ok {
			return nil, fmt.Errorf("unknown tool %q (available: %s)", n, strings.Join(ToolNames, ", "))
		}
		seen[n] = true
		out = append(out, t)
	}
	return out, nil
}

func decodeArgs(raw json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}

func objectSchema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

// chainAlerts returns the full alerts of the chain.

type chainAlertsTool struct{}

func (chainAlertsTool) Name() string { return "chain_alerts" }
func (chainAlertsTool) Description() string {
	return "Lists every alert of the chain under investigation, with signals, pids, paths and destinations."
}
func (chainAlertsTool) Parameters() map[string]any { return objectSchema(map[string]any{}) }

func (chainAlertsTool) Run(_ context.Context, ch Chain, _ json.RawMessage) (string, error) {
	p, err := BuildPrompt(ch)
	if err != nil {
		return "", err
	}
	return p, nil
}

// processInfo reads state, command and executable of a chain process from /proc.

type processInfoTool struct{ procRoot string }

func (processInfoTool) Name() string { return "process_info" }
func (processInfoTool) Description() string {
	return "Current state of a process in the chain (or one of its direct children): whether it is still running, name, user, command line, executable and children."
}
func (processInfoTool) Parameters() map[string]any {
	return objectSchema(map[string]any{
		"pid": map[string]any{"type": "integer", "description": "process id, one of those in the chain"},
	}, "pid")
}

// chainPids returns the processes that may be inspected, each pid with the
// start times the sensor saw for it, and those whose direct children may be
// inspected too. Parents (Ppid) may be inspected, but not their children: the
// root's parent is often a shell or init, and its children are half the
// system, unrelated to the chain.
func chainPids(ch Chain) (inspect, parents map[uint32][]uint64) {
	inspect, parents = map[uint32][]uint64{}, map[uint32][]uint64{}
	add := func(p uint32, startNs uint64, asParent bool) {
		if p == 0 {
			return
		}
		var starts []uint64
		if startNs != 0 {
			starts = []uint64{startNs}
		}
		inspect[p] = append(inspect[p], starts...)
		if asParent {
			parents[p] = append(parents[p], starts...)
		}
	}
	add(ch.ID, 0, true)
	for _, a := range ch.Alerts {
		add(a.Pid, a.StartNs, true)
		add(a.RootPid, a.RootStartNs, true)
		add(a.Ppid, a.PpidStartNs, false)
	}
	return inspect, parents
}

func (t processInfoTool) Run(_ context.Context, ch Chain, raw json.RawMessage) (out string, err error) {
	var args struct {
		Pid int64 `json:"pid"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return "", err
	}
	if args.Pid <= 0 || args.Pid > 1<<22 {
		return "", fmt.Errorf("pid %d out of range", args.Pid)
	}
	pid := uint32(args.Pid)
	inspect, parents := chainPids(ch)
	starts, named := inspect[pid]
	gone := func() (string, error) {
		if named {
			return fmt.Sprintf("process %d is no longer running", pid), nil
		}
		return "", fmt.Errorf("pid %d does not belong to the chain", pid)
	}

	// Everything is read through this directory, which stays tied to the
	// process: if it exits, reads fail even if the pid is reused meanwhile.
	dir, err := t.openProc(pid)
	if errors.Is(err, fs.ErrNotExist) {
		return gone()
	}
	if err != nil {
		return "", err
	}
	defer func() {
		if cerr := dir.Close(); cerr != nil && err == nil {
			out, err = "", cerr
		}
	}()
	status, err := readLimited(dir, "status", 8<<10)
	if exited(err) {
		return gone()
	}
	if err != nil {
		return "", fmt.Errorf("reading status: %w", err)
	}
	fields := parseStatus(status)

	if !startedAt(dir, starts) && !t.childOf(fields["PPid"], parents) {
		// Nothing is disclosed about a process that is not known to be the
		// one the sensor saw.
		switch {
		case !named:
			return "", fmt.Errorf("pid %d does not belong to the chain", pid)
		case len(starts) == 0:
			return "", fmt.Errorf("the alerts do not say when process %d started: it cannot be told apart from another one reusing its pid", pid)
		default:
			return fmt.Sprintf("process %d is no longer running (its pid has been reused)", pid), nil
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "pid=%d running=yes name=%s state=%s ppid=%s uid=%s\n",
		pid, fields["Name"], fields["State"], fields["PPid"], firstField(fields["Uid"]))
	if cmd, err := readLimited(dir, "cmdline", 1024); err == nil {
		fmt.Fprintf(&b, "command=%q\n", strings.TrimSpace(strings.ReplaceAll(string(cmd), "\x00", " ")))
	} else {
		fmt.Fprintf(&b, "command unreadable: %v\n", err)
	}
	if exe, err := dir.Readlink("exe"); err == nil {
		fmt.Fprintf(&b, "executable=%s\n", exe)
	} else {
		fmt.Fprintf(&b, "executable unreadable (privileges required?): %v\n", err)
	}
	if kids, err := readLimited(dir, "task/"+strconv.FormatUint(uint64(pid), 10)+"/children", 4<<10); err == nil {
		fmt.Fprintf(&b, "children=%s\n", strings.TrimSpace(string(kids)))
	}
	return b.String(), nil
}

func (t processInfoTool) openProc(pid uint32) (*os.Root, error) {
	return os.OpenRoot(filepath.Join(t.procRoot, strconv.FormatUint(uint64(pid), 10)))
}

// exited reports whether err means that the process ended while being read.
func exited(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

// childOf reports whether ppid is one of parents, and still the same process.
func (t processInfoTool) childOf(ppid string, parents map[uint32][]uint64) bool {
	pid, err := strconv.ParseUint(ppid, 10, 32)
	if err != nil || len(parents[uint32(pid)]) == 0 {
		return false
	}
	dir, err := t.openProc(uint32(pid))
	if err != nil {
		return false
	}
	defer dir.Close()
	return startedAt(dir, parents[uint32(pid)])
}

// nsPerTick is the unit of the start time in /proc/<pid>/stat (1/USER_HZ), which
// counts from boot like the nanoseconds the sensor reports.
const nsPerTick = uint64(time.Second / 100)

// startedAt reports whether the process of a /proc directory started at one of
// the given times. It is false when its start cannot be read.
func startedAt(dir *os.Root, starts []uint64) bool {
	stat, err := readLimited(dir, "stat", 4<<10)
	if err != nil {
		return false
	}
	// Fields after the command name, which may itself hold spaces and ")".
	f := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
	if len(f) < 20 {
		return false
	}
	ticks, err := strconv.ParseUint(f[19], 10, 64) // field 22: starttime
	if err != nil {
		return false
	}
	return slices.ContainsFunc(starts, func(ns uint64) bool { return ns/nsPerTick == ticks })
}

func parseStatus(b []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}

func firstField(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return s
}

func readLimited(dir *os.Root, name string, max int64) (b []byte, err error) {
	f, err := dir.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			b, err = nil, cerr
		}
	}()
	return io.ReadAll(io.LimitReader(f, max))
}

// fileInfo describes a file of the chain: metadata and SHA-256, never its contents.

type fileInfoTool struct{ maxHash int64 }

func (fileInfoTool) Name() string { return "file_info" }
func (fileInfoTool) Description() string {
	return "Metadata and SHA-256 fingerprint of an executable named in the chain (type, permissions, owner, size, modification time). Never returns the contents."
}
func (fileInfoTool) Parameters() map[string]any {
	return objectSchema(map[string]any{
		"path": map[string]any{"type": "string", "description": "absolute path, one of those in the chain"},
	}, "path")
}

func chainPaths(ch Chain) map[string]bool {
	paths := map[string]bool{}
	for _, a := range ch.Alerts {
		for _, p := range []string{a.Path, a.RootPath} {
			if p != "" {
				paths[normalizePath(p)] = true
			}
		}
	}
	return paths
}

// normalizePath drops empty and "." components. Unlike filepath.Clean it keeps
// "..", which after a symlink does not mean what it says lexically.
func normalizePath(p string) string {
	parts := strings.Split(p, "/")
	kept := parts[:0]
	for i, c := range parts {
		if (c != "" && c != ".") || i == 0 {
			kept = append(kept, c)
		}
	}
	if len(kept) == 1 && kept[0] == "" && p != "" {
		return "/"
	}
	return strings.Join(kept, "/")
}

func (t fileInfoTool) Run(ctx context.Context, ch Chain, raw json.RawMessage) (string, error) {
	var args struct {
		Path string `json:"path"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return "", err
	}
	path := normalizePath(args.Path)
	if !filepath.IsAbs(path) || !chainPaths(ch)[path] {
		known := make([]string, 0)
		for p := range chainPaths(ch) {
			known = append(known, p)
		}
		sort.Strings(known)
		return "", fmt.Errorf("path not in the chain (allowed: %s)", strings.Join(known, ", "))
	}

	li, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Sprintf("%s no longer exists (deleted after execution?)", path), nil
	}
	if err != nil {
		return "", fmt.Errorf("stat: %w", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "path=%s type=%s permissions=%s size=%d modified=%s%s\n",
		path, fileKind(li.Mode()), li.Mode().Perm(), li.Size(), li.ModTime().UTC().Format(time.RFC3339), ownerOf(li))
	if li.Mode()&fs.ModeSymlink != 0 {
		if target, err := os.Readlink(path); err == nil {
			fmt.Fprintf(&b, "symbolic link to %s (not followed)\n", target)
		}
		return b.String(), nil
	}
	if !li.Mode().IsRegular() {
		return b.String(), nil // devices, pipes and sockets are never opened: they could block
	}
	if li.Size() > t.maxHash {
		fmt.Fprintf(&b, "sha256 not computed: file larger than %d bytes\n", t.maxHash)
		return b.String(), nil
	}
	sum, err := hashFile(ctx, path, li, t.maxHash)
	if err != nil {
		fmt.Fprintf(&b, "sha256 not computed: %v\n", err)
		return b.String(), nil
	}
	fmt.Fprintf(&b, "sha256=%s\n", sum)
	return b.String(), nil
}

// beforeOpen is nil outside tests. Tests set it to swap the file between the
// Lstat and the open, the window an attacker races for.
var beforeOpen func()

// errFileChanged reports that the path no longer names the regular file that
// Lstat examined.
var errFileChanged = errors.New("the file changed during inspection")

func fileKind(m fs.FileMode) string {
	switch {
	case m.IsRegular():
		return "file"
	case m&fs.ModeSymlink != 0:
		return "symlink"
	case m.IsDir():
		return "directory"
	default:
		return "special"
	}
}

// hashFile computes the SHA-256 of the regular file that Lstat examined.
//
// The attacker controls the path and can replace it at any moment, for example
// with a FIFO, whose open(O_RDONLY) would block until a writer appears, beyond
// the reach of any context. So the path is opened without blocking and without
// following a final symlink, and the descriptor is trusted only after fstat
// shows it is a regular file and the same inode Lstat saw. Only then is it read.
func hashFile(ctx context.Context, path string, li fs.FileInfo, max int64) (sum string, err error) {
	if beforeOpen != nil {
		beforeOpen()
	}
	f, err := openNoBlock(path)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, fs.ErrNotExist) {
			return "", errFileChanged // replaced by a symlink, or removed
		}
		return "", err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			sum, err = "", cerr
		}
	}()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() || !os.SameFile(li, fi) {
		return "", errFileChanged
	}
	h := sha256.New()
	buf := make([]byte, 256<<10)
	r := io.LimitReader(f, max)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, rerr := r.Read(buf)
		h.Write(buf[:n])
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "", rerr
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
