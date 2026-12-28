package explain

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/NickNaso/heimdall/internal/alert"
)

// Digest outputs: every tool result in StyleDigest is a JSON object with a
// fixed set of keys, and a "facts" list placed right after the identifiers.
// The facts are plain sentences derived deterministically from the values
// ("process 4242 is STILL RUNNING", "the hash is NOT in the known-good list"),
// so the model reads conclusions instead of having to infer them from raw
// fields. Facts come first so that truncation (MaxToolOut) cuts details, not
// conclusions. Strings observed on the host are always %q-quoted inside facts:
// a path cannot end a sentence and start an instruction.

// KnownHashes maps a known-good SHA-256 (lowercase hex) to the labels of every
// file that has it: identical files (dash and sh, the applets of busybox) share
// one hash. A label starts with the path of the file, as sha256sum prints it
// (anything after the first space is free text, e.g. the package).
type KnownHashes map[string][]string

// hashVerdict is what the known-good list says about a file.
type hashVerdict struct {
	Status  string // yes, no, not_checked, no_hash
	As      string // label of the known file; the one with the same name when there is one
	Others  int    // how many more known files have the same contents
	Renamed bool   // known contents under a name that none of the known files has
}

func (k KnownHashes) judge(st FileState) hashVerdict {
	switch {
	case st.SHA256 == "":
		return hashVerdict{Status: "no_hash"}
	case k == nil:
		return hashVerdict{Status: "not_checked"}
	}
	labels := k[st.SHA256]
	if len(labels) == 0 {
		return hashVerdict{Status: "no"}
	}
	v := hashVerdict{Status: "yes", As: labels[0], Others: len(labels) - 1, Renamed: true}
	for _, l := range labels {
		if path.Base(firstField(l)) == path.Base(st.Path) {
			v.As, v.Renamed = l, false
			break
		}
	}
	return v
}

// LoadKnownHashes reads a list in sha256sum format: "<64 hex>  <label>", one
// per line; blank lines and lines starting with # are ignored.
func LoadKnownHashes(r io.Reader) (KnownHashes, error) {
	out := KnownHashes{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 64<<10)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		sum, label, _ := strings.Cut(line, " ")
		sum = strings.ToLower(sum)
		if len(sum) != 64 || strings.Trim(sum, "0123456789abcdef") != "" {
			return nil, fmt.Errorf("known hashes, line %d: not a SHA-256", n)
		}
		label = strings.TrimPrefix(strings.TrimSpace(label), "*") // sha256sum -b marks binary mode with *
		out[sum] = append(out[sum], label)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("known hashes: %w", err)
	}
	return out, nil
}

// maxAncestry bounds the parent walk of process_info.
const maxAncestry = 6

func marshalDigest(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("digest: %w", err)
	}
	return string(b), nil
}

// chain_alerts

type execFact struct {
	Pid     uint32   `json:"pid"`
	Ppid    uint32   `json:"ppid,omitempty"`
	Parent  string   `json:"parent,omitempty"`
	Path    string   `json:"path"`
	Uid     uint32   `json:"uid"`
	Signals []string `json:"signals"`
}

type connFact struct {
	Pid       uint32   `json:"pid"`
	Comm      string   `json:"comm,omitempty"`
	Dest      string   `json:"dest"`
	DestScope string   `json:"dest_scope"` // loopback, private, public, unknown
	Signals   []string `json:"signals"`
}

type chainDigest struct {
	Tool             string     `json:"tool"`
	RootPid          uint32     `json:"root_pid"`
	Facts            []string   `json:"facts"`
	RootExecutable   string     `json:"root_executable,omitempty"`
	MaxScore         float64    `json:"max_score"`
	ComputedSeverity string     `json:"computed_severity"`
	Executions       []execFact `json:"executions"`
	Connections      []connFact `json:"connections"`
	InspectablePids  []uint32   `json:"inspectable_pids"`
	InspectablePaths []string   `json:"inspectable_paths"`
}

// destScope classifies an "ip:port" destination.
func destScope(dest string) string {
	ap, err := netip.ParseAddrPort(dest)
	if err != nil {
		return "unknown"
	}
	switch a := ap.Addr().Unmap(); {
	case a.IsLoopback():
		return "loopback"
	case a.IsPrivate(), a.IsLinkLocalUnicast():
		return "private"
	case a.IsUnspecified():
		return "unknown"
	default:
		return "public"
	}
}

func digestChain(ch Chain) (string, error) {
	d := chainDigest{
		Tool: "chain_alerts", RootPid: ch.ID, MaxScore: ch.MaxScore, ComputedSeverity: Severity(ch.MaxScore),
		Executions: []execFact{}, Connections: []connFact{},
	}
	pids, _ := chainPids(ch)
	for p := range pids {
		d.InspectablePids = append(d.InspectablePids, p)
	}
	slices.Sort(d.InspectablePids)
	d.InspectablePaths = sortedKeys(chainPaths(ch))

	var volatile, rootUids []string
	for _, a := range ch.Alerts {
		if a.RootPath != "" && d.RootExecutable == "" {
			d.RootExecutable = a.RootPath
		}
		switch a.Kind {
		case alert.NovelExec:
			d.Executions = append(d.Executions, execFact{Pid: a.Pid, Ppid: a.Ppid, Parent: a.Parent, Path: a.Path, Uid: a.Uid, Signals: names(a)})
			if a.Pid == ch.ID && d.RootExecutable == "" {
				d.RootExecutable = a.Path
			}
			if alert.VolatilePath(a.Path) {
				volatile = append(volatile, strconv.Quote(a.Path))
			}
			if a.Uid == 0 {
				rootUids = append(rootUids, strconv.FormatUint(uint64(a.Pid), 10))
			}
		case alert.NovelConnect:
			d.Connections = append(d.Connections, connFact{Pid: a.Pid, Comm: a.Comm, Dest: a.Dest, DestScope: destScope(a.Dest), Signals: names(a)})
		}
	}

	f := []string{fmt.Sprintf("chain rooted at pid %d: %d new executions, %d new outgoing connections; highest score %.1f, computed severity %s",
		ch.ID, len(d.Executions), len(d.Connections), ch.MaxScore, d.ComputedSeverity)}
	if len(volatile) > 0 {
		f = append(f, "executables launched from volatile, world-writable directories: "+strings.Join(volatile, ", "))
	}
	if len(rootUids) > 0 {
		f = append(f, "executions as root (uid 0) by pid "+strings.Join(rootUids, ", "))
	}
	for _, c := range d.Connections {
		f = append(f, fmt.Sprintf("pid %d (%q) connected to %q, a %s address", c.Pid, c.Comm, c.Dest, c.DestScope))
	}
	f = append(f, "next: call process_info on the inspectable pids and file_info on the inspectable paths to learn their current state")
	d.Facts = f
	return marshalDigest(d)
}

func names(a alert.Alert) []string {
	if n := a.Signals.Names(); n != nil {
		return n
	}
	return []string{}
}

// process_info

type processDigest struct {
	Tool                    string   `json:"tool"`
	Pid                     uint32   `json:"pid"`
	Role                    string   `json:"role_in_chain"` // root, alerted_process, parent_of_chain_process, child_of_chain_process
	StillRunning            bool     `json:"still_running"`
	Facts                   []string `json:"facts"`
	Name                    string   `json:"name,omitempty"`
	State                   string   `json:"state,omitempty"`
	Uid                     string   `json:"uid,omitempty"`
	EffectiveUid            string   `json:"effective_uid,omitempty"`
	RunsAsRoot              bool     `json:"runs_as_root"` // by effective uid
	Command                 string   `json:"command,omitempty"`
	Executable              string   `json:"executable,omitempty"`
	ExecutableDeleted       bool     `json:"executable_deleted"`
	ExecutableInVolatileDir bool     `json:"executable_in_volatile_dir"`
	ReparentedToInit        bool     `json:"reparented_to_init"`
	Children                []uint32 `json:"children"` // verified running
	ChildrenExited          []uint32 `json:"children_exited,omitempty"`
	ChildrenUnverified      []uint32 `json:"children_unverified,omitempty"`
	Ancestry                []string `json:"ancestry"` // "name(pid)", parent first
}

func roleOf(ch Chain, pid uint32) string {
	if pid == ch.ID {
		return "root"
	}
	isParent := false
	for _, a := range ch.Alerts {
		if a.Pid == pid || a.RootPid == pid {
			return "alerted_process"
		}
		if a.Ppid == pid {
			isParent = true
		}
	}
	if isParent {
		return "parent_of_chain_process"
	}
	return "child_of_chain_process"
}

func digestGoneProcess(ch Chain, pid uint32) (string, error) {
	role := roleOf(ch, pid)
	return marshalDigest(processDigest{
		Tool: "process_info", Pid: pid, Role: role, StillRunning: false,
		Facts:    []string{fmt.Sprintf("process %d (%s) is NOT running any more: it has exited or was killed", pid, strings.ReplaceAll(role, "_", " "))},
		Children: []uint32{}, Ancestry: []string{},
	})
}

// digestExitedProcess describes a process that has exited but is still listed
// in /proc. Its executable and command line are already gone.
func digestExitedProcess(ch Chain, ps ProcessState) (string, error) {
	role := roleOf(ch, ps.Pid)
	return marshalDigest(processDigest{
		Tool: "process_info", Pid: ps.Pid, Role: role, StillRunning: false,
		Name: ps.Name, State: ps.State, Uid: ps.Uid, EffectiveUid: ps.effectiveUid(),
		Facts: []string{fmt.Sprintf("process %d (%s) is NOT running any more: it has exited and only its entry in the process table is left (state %s), until its parent (pid %d) reaps it",
			ps.Pid, strings.ReplaceAll(role, "_", " "), ps.State, ps.PPid)},
		Children: []uint32{}, Ancestry: []string{},
	})
}

// alertedPpid returns the parent pid the sensor saw for pid at exec time.
func alertedPpid(ch Chain, pid uint32) uint32 {
	for _, a := range ch.Alerts {
		if a.Pid == pid && a.Ppid != 0 {
			return a.Ppid
		}
	}
	return 0
}

// maxChildChecks bounds the /proc reads spent on the children of a process.
const maxChildChecks = 32

// relatives are the processes around the one the model asked about. They are
// derived, not chosen by the model: only pids, states and the names of the
// parents, read-only, bounded. Both output styles report them.
type relatives struct {
	Running, Exited, Unverified []uint32 // children
	Ancestry                    []string // "name(pid)", parent first
}

func relativesOf(ctx context.Context, host Host, ps ProcessState) relatives {
	r := relatives{Running: []uint32{}, Ancestry: []string{}}
	for i, f := range strings.Fields(ps.Children) {
		n, err := strconv.ParseUint(f, 10, 32)
		if err != nil {
			continue
		}
		pid := uint32(n)
		if i >= maxChildChecks {
			r.Unverified = append(r.Unverified, pid)
			continue
		}
		// /proc lists zombies among the children, and a child can exit
		// between the two reads.
		child, err := host.Process(ctx, pid)
		switch {
		case isNotExist(err), err == nil && child.Exited():
			r.Exited = append(r.Exited, pid)
		case err != nil:
			r.Unverified = append(r.Unverified, pid)
		default:
			r.Running = append(r.Running, pid)
		}
	}
	for p, n := ps.PPid, 0; p != 0 && n < maxAncestry; n++ {
		anc, err := host.Process(ctx, p)
		if err != nil {
			r.Ancestry = append(r.Ancestry, fmt.Sprintf("?(%d)", p))
			break
		}
		r.Ancestry = append(r.Ancestry, fmt.Sprintf("%s(%d)", anc.Name, p))
		if p == 1 {
			break
		}
		p = anc.PPid
	}
	return r
}

func digestProcess(ctx context.Context, host Host, ch Chain, ps ProcessState) (string, error) {
	role := roleOf(ch, ps.Pid)
	exe, deleted := strings.CutSuffix(ps.Exe, " (deleted)")
	rel := relativesOf(ctx, host, ps)
	d := processDigest{
		Tool: "process_info", Pid: ps.Pid, Role: role, StillRunning: true,
		Name: ps.Name, State: ps.State, Uid: ps.Uid, EffectiveUid: ps.effectiveUid(), RunsAsRoot: ps.effectiveUid() == "0",
		Command: ps.Cmdline, Executable: exe, ExecutableDeleted: deleted && exe != "",
		ExecutableInVolatileDir: alert.VolatilePath(exe),
		Children:                rel.Running, ChildrenExited: rel.Exited, ChildrenUnverified: rel.Unverified,
		Ancestry: rel.Ancestry,
	}
	if before := alertedPpid(ch, ps.Pid); ps.PPid == 1 && before > 1 {
		d.ReparentedToInit = true
	}
	f := []string{fmt.Sprintf("process %d (%s) is STILL RUNNING as %q with uid %s", ps.Pid, strings.ReplaceAll(role, "_", " "), ps.Name, ps.Uid)}
	switch {
	case d.RunsAsRoot && ps.Uid != "0":
		f = append(f, fmt.Sprintf("it runs as root: its effective uid is 0, although uid %s started it", ps.Uid))
	case d.RunsAsRoot:
		f = append(f, "it runs as root (uid 0)")
	case d.EffectiveUid != ps.Uid:
		f = append(f, fmt.Sprintf("its effective uid is %s", d.EffectiveUid))
	}
	if d.ExecutableDeleted {
		f = append(f, fmt.Sprintf("its executable %q was DELETED from disk while the process keeps running: a common way for a payload to hide", exe))
	}
	if d.ExecutableInVolatileDir {
		f = append(f, fmt.Sprintf("its executable %q lives in a volatile, world-writable directory", exe))
	}
	if d.ReparentedToInit {
		f = append(f, fmt.Sprintf("its original parent (pid %d) is gone and it was re-parented to init (pid 1); whether it detached on purpose or its parent just exited is not known", alertedPpid(ch, ps.Pid)))
	}
	if len(d.Children) > 0 {
		f = append(f, fmt.Sprintf("it has %d running child process(es): %v", len(d.Children), d.Children))
	}
	if len(d.ChildrenExited) > 0 {
		f = append(f, fmt.Sprintf("%d child process(es) have already exited: %v", len(d.ChildrenExited), d.ChildrenExited))
	}
	if len(d.ChildrenUnverified) > 0 {
		f = append(f, fmt.Sprintf("%d more child process(es) are listed, their state was not verified: %v", len(d.ChildrenUnverified), d.ChildrenUnverified))
	}
	if len(d.Ancestry) > 0 {
		f = append(f, "launched by: "+strings.Join(quoteAll(d.Ancestry), " <- "))
	}
	if ps.CmdlineErr != "" || ps.ExeErr != "" {
		f = append(f, "some details are unreadable (missing privileges?)")
	}
	d.Facts = f
	return marshalDigest(d)
}

func quoteAll(s []string) []string {
	out := make([]string, len(s))
	for i, v := range s {
		out[i] = strconv.Quote(v)
	}
	return out
}

// file_info

type fileDigest struct {
	Tool               string   `json:"tool"`
	Path               string   `json:"path"`
	Exists             bool     `json:"exists"`
	Facts              []string `json:"facts"`
	Type               string   `json:"type,omitempty"`
	Permissions        string   `json:"permissions,omitempty"`
	Size               int64    `json:"size"`
	Modified           string   `json:"modified,omitempty"`
	OwnerUid           *uint32  `json:"owner_uid,omitempty"`
	InVolatileDir      bool     `json:"in_volatile_dir"`
	SHA256             string   `json:"sha256,omitempty"`
	HashKnown          string   `json:"hash_known"` // yes, no, not_checked, no_hash
	HashKnownAs        string   `json:"hash_known_as,omitempty"`
	RenamedKnownBinary bool     `json:"renamed_known_binary"`
}

// hashPrefixLen is how many hex characters of a SHA-256 the report must quote,
// as the agent prompt asks.
const hashPrefixLen = 12

// citeHash puts the short prefix first, ready to copy: a 7B model reports the
// verdict of a fact and drops a 64-character hash it would have to copy.
func citeHash(sum string) string {
	if len(sum) <= hashPrefixLen {
		return "SHA-256 " + sum + " (quote it in the report)"
	}
	return fmt.Sprintf("SHA-256 starting %s (quote these %d characters in the report; full value %s)", sum[:hashPrefixLen], hashPrefixLen, sum)
}

func digestMissingFile(p string) (string, error) {
	return marshalDigest(fileDigest{
		Tool: "file_info", Path: p, Exists: false, InVolatileDir: alert.VolatilePath(p), HashKnown: "no_hash",
		Facts: []string{fmt.Sprintf("the file %q NO LONGER EXISTS at this path, so no fingerprint can be taken; whether it was deleted, renamed or moved is not known", p)},
	})
}

func digestFile(st FileState, known KnownHashes) (string, error) {
	v := known.judge(st)
	d := fileDigest{
		Tool: "file_info", Path: st.Path, Exists: true, Type: st.Kind, Permissions: st.Perm.String(),
		Size: st.Size, Modified: st.ModTime.UTC().Format(time.RFC3339), InVolatileDir: alert.VolatilePath(st.Path),
		SHA256: st.SHA256, HashKnown: v.Status, HashKnownAs: v.As, RenamedKnownBinary: v.Renamed,
	}
	if st.HasOwner {
		uid := st.Uid
		d.OwnerUid = &uid
	}
	f := []string{fmt.Sprintf("the file %q exists: %s, %d bytes, permissions %s, modified %s", st.Path, st.Kind, st.Size, d.Permissions, d.Modified)}
	if d.OwnerUid != nil {
		f[0] += fmt.Sprintf(", owner uid %d", st.Uid)
	}
	if d.InVolatileDir {
		f = append(f, "it lies in a volatile, world-writable directory")
	}
	switch {
	case st.Kind == "symlink":
		f = append(f, fmt.Sprintf("it is a symbolic link to %q (not followed, not hashed)", st.LinkTarget))
	case v.Status == "no_hash":
		if st.HashNote != "" {
			f = append(f, "no SHA-256: "+st.HashNote)
		}
	case v.Status == "not_checked":
		f = append(f, citeHash(st.SHA256)+"; no known-good hash list is configured, so the hash cannot be judged")
	case v.Status == "no":
		f = append(f, fmt.Sprintf("%s: it is NOT in the known-good list (%d entries): an unknown binary", citeHash(st.SHA256), len(known)))
	default:
		match := fmt.Sprintf("%s: it MATCHES the known-good file %q", citeHash(st.SHA256), v.As)
		if v.Others > 0 {
			match += fmt.Sprintf(" (and %d more known file(s) with the same contents)", v.Others)
		}
		f = append(f, match)
		if v.Renamed {
			f = append(f, fmt.Sprintf("but this copy is named %q, not %q: a known program renamed to look like something else", path.Base(st.Path), path.Base(firstField(v.As))))
		} else if d.InVolatileDir {
			f = append(f, "it is an unmodified copy of a known program, run from a temporary directory")
		}
	}
	d.Facts = f
	return marshalDigest(d)
}
