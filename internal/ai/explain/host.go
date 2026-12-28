package explain

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Host is what the tools observe: the live machine in production, a recorded
// snapshot in the benchmark. Both methods are read-only. A process or file
// that does not exist is reported with an error matching fs.ErrNotExist.
type Host interface {
	Process(ctx context.Context, pid uint32) (ProcessState, error)
	File(ctx context.Context, path string) (FileState, error)
}

// ProcessState is the observed state of a running process.
type ProcessState struct {
	Pid        uint32 `json:"pid"`
	PPid       uint32 `json:"ppid"`
	Name       string `json:"name"`
	State      string `json:"state"`
	Threads    int    `json:"threads,omitempty"` // 0 when unknown
	Uid        string `json:"uid"`               // real uid
	EUid       string `json:"euid,omitempty"`    // effective uid; empty when not recorded
	Cmdline    string `json:"cmdline,omitempty"`
	CmdlineErr string `json:"cmdline_err,omitempty"`
	Exe        string `json:"exe,omitempty"` // /proc/<pid>/exe target; ends in " (deleted)" when unlinked
	ExeErr     string `json:"exe_err,omitempty"`
	Children   string `json:"children,omitempty"` // space-separated pids, as in /proc
}

// Exited reports whether the process has already exited although /proc still
// lists it: a zombie waiting to be reaped, or a dead task. A process whose main
// thread has exited while others keep running also shows state Z, but with more
// than one thread: it is alive.
func (ps ProcessState) Exited() bool {
	return (strings.HasPrefix(ps.State, "Z") || strings.HasPrefix(ps.State, "X")) && ps.Threads <= 1
}

// effectiveUid is the uid the kernel checks privileges against.
func (ps ProcessState) effectiveUid() string {
	if ps.EUid != "" {
		return ps.EUid
	}
	return ps.Uid
}

// FileState is the observed state of a path, without its contents.
type FileState struct {
	Path       string      `json:"path"`
	Kind       string      `json:"kind"` // file, symlink, directory, special
	Perm       fs.FileMode `json:"perm"`
	Size       int64       `json:"size"`
	ModTime    time.Time   `json:"mtime"`
	HasOwner   bool        `json:"has_owner"`
	Uid        uint32      `json:"uid"`
	Gid        uint32      `json:"gid"`
	LinkTarget string      `json:"link_target,omitempty"` // symlinks only, never followed
	SHA256     string      `json:"sha256,omitempty"`
	HashNote   string      `json:"hash_note,omitempty"` // why SHA256 is empty for a regular file
}

// LiveHost reads the running machine.
type LiveHost struct {
	ProcRoot string // normally /proc
	MaxHash  int64  // files larger than this are not hashed
}

// DefaultMaxHash is the size in bytes above which the live host hashes no file.
const DefaultMaxHash = 64 << 20

func NewLiveHost() LiveHost { return LiveHost{ProcRoot: "/proc", MaxHash: DefaultMaxHash} }

func (h LiveHost) Process(_ context.Context, pid uint32) (ProcessState, error) {
	dir := filepath.Join(h.ProcRoot, strconv.FormatUint(uint64(pid), 10))
	status, err := readLimited(filepath.Join(dir, "status"), 8<<10)
	if err != nil {
		return ProcessState{}, err
	}
	fields := parseStatus(status)
	ps := ProcessState{Pid: pid, Name: fields["Name"], State: fields["State"]}
	if uids := strings.Fields(fields["Uid"]); len(uids) >= 2 { // real, effective, saved, filesystem
		ps.Uid, ps.EUid = uids[0], uids[1]
	}
	if n, err := strconv.Atoi(fields["Threads"]); err == nil {
		ps.Threads = n
	}
	if ppid, err := strconv.ParseUint(fields["PPid"], 10, 32); err == nil {
		ps.PPid = uint32(ppid) // unreadable PPid stays 0: only direct chain membership counts
	}
	if cmd, err := readLimited(filepath.Join(dir, "cmdline"), 1024); err == nil {
		ps.Cmdline = strings.TrimSpace(strings.ReplaceAll(string(cmd), "\x00", " "))
	} else {
		ps.CmdlineErr = err.Error()
	}
	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		ps.Exe = exe
	} else {
		ps.ExeErr = err.Error()
	}
	if kids, err := readLimited(filepath.Join(dir, "task", strconv.FormatUint(uint64(pid), 10), "children"), 4<<10); err == nil {
		ps.Children = strings.TrimSpace(string(kids))
	}
	return ps, nil
}

func (h LiveHost) File(ctx context.Context, path string) (FileState, error) {
	li, err := os.Lstat(path)
	if err != nil {
		return FileState{}, err
	}
	st := FileState{Path: path, Kind: fileKind(li.Mode()), Perm: li.Mode().Perm(), Size: li.Size(), ModTime: li.ModTime().UTC()}
	st.Uid, st.Gid, st.HasOwner = ownerIDs(li)
	if li.Mode()&fs.ModeSymlink != 0 {
		if target, err := os.Readlink(path); err == nil {
			st.LinkTarget = target
		}
		return st, nil
	}
	if !li.Mode().IsRegular() {
		return st, nil // devices, pipes and sockets are never opened: they could block
	}
	if li.Size() > h.MaxHash {
		st.HashNote = "file larger than " + strconv.FormatInt(h.MaxHash, 10) + " bytes"
		return st, nil
	}
	sum, err := hashFile(ctx, path, li, h.MaxHash)
	if err != nil {
		st.HashNote = err.Error()
		return st, nil
	}
	st.SHA256 = sum
	return st, nil
}

// isNotExist is errors.Is(err, fs.ErrNotExist), named for readability.
func isNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }
