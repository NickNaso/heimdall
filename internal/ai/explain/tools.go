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
	"sort"
	"strings"
	"syscall"
	"time"
)

// Every tool is read-only and scoped to the chain under investigation: their
// arguments come from the model, which reads data chosen by an attacker, so
// they must not be usable to explore the host.

// ToolNames lists the available tools, in the order they are offered.
var ToolNames = []string{"chain_alerts", "process_info", "file_info"}

// ToolStyle selects how tool results are presented to the model.
type ToolStyle string

const (
	// StyleRaw returns key=value text as read from the host: the model has to
	// work out what each value means. It is the zero value of a tool's style.
	StyleRaw ToolStyle = "raw"
	// StyleDigest returns JSON with a fixed schema whose "facts" field states,
	// in plain sentences, what the values mean (still running, binary deleted,
	// hash unknown, ...): a small model reasons over stated facts far more
	// reliably than over raw values.
	StyleDigest ToolStyle = "digest"
)

// ParseToolStyle validates a style name (e.g. from a flag).
func ParseToolStyle(s string) (ToolStyle, error) {
	switch ToolStyle(s) {
	case StyleRaw, StyleDigest:
		return ToolStyle(s), nil
	}
	return "", fmt.Errorf("unknown tool output style %q (raw, digest)", s)
}

// ToolOptions configures the tools built by NewTools.
type ToolOptions struct {
	Host        Host        // nil = the live host
	Style       ToolStyle   // empty = StyleDigest
	KnownHashes KnownHashes // known-good SHA-256 list for file_info; nil = not checked
}

// ToolsByName builds the requested allowlist on the live host with the
// default options.
func ToolsByName(names []string) ([]Tool, error) { return NewTools(names, ToolOptions{}) }

// NewTools builds the requested allowlist (e.g. from the -tools flag).
func NewTools(names []string, o ToolOptions) ([]Tool, error) {
	if o.Host == nil {
		o.Host = NewLiveHost()
	}
	if o.Style == "" {
		o.Style = StyleDigest
	}
	if _, err := ParseToolStyle(string(o.Style)); err != nil {
		return nil, err
	}
	all := map[string]Tool{
		"chain_alerts": chainAlertsTool{style: o.Style},
		"process_info": processInfoTool{host: o.Host, style: o.Style},
		"file_info":    fileInfoTool{host: o.Host, style: o.Style, known: o.KnownHashes},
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

// chainAlerts returns the alerts of the chain.

type chainAlertsTool struct{ style ToolStyle }

func (chainAlertsTool) Name() string { return "chain_alerts" }
func (chainAlertsTool) Description() string {
	return "Lists every alert of the chain under investigation, with signals, pids, paths and destinations."
}
func (chainAlertsTool) Parameters() map[string]any { return objectSchema(map[string]any{}) }

func (t chainAlertsTool) Run(_ context.Context, ch Chain, _ json.RawMessage) (string, error) {
	if t.style == StyleDigest {
		return digestChain(ch)
	}
	return BuildPrompt(ch)
}

// processInfo reads state, command and executable of a chain process.

type processInfoTool struct {
	procRoot string // /proc root of the live host, used when host is nil
	host     Host
	style    ToolStyle
}

func (processInfoTool) Name() string { return "process_info" }
func (processInfoTool) Description() string {
	return "Current state of a process in the chain (or one of its direct children): whether it is still running, name, user, command line, executable and children."
}
func (processInfoTool) Parameters() map[string]any {
	return objectSchema(map[string]any{
		"pid": map[string]any{"type": "integer", "description": "process id, one of those in the chain"},
	}, "pid")
}

func (t processInfoTool) hostOrLive() Host {
	if t.host != nil {
		return t.host
	}
	h := NewLiveHost()
	if t.procRoot != "" {
		h.ProcRoot = t.procRoot
	}
	return h
}

// chainPids returns the pids that may be inspected and those whose direct
// children may be inspected too. Parents (Ppid) may be inspected, but not
// their children: the root's parent is often a shell or init, and its
// children are half the system, unrelated to the chain.
func chainPids(ch Chain) (inspect, parents map[uint32]bool) {
	inspect, parents = map[uint32]bool{}, map[uint32]bool{}
	add := func(p uint32, asParent bool) {
		if p == 0 {
			return
		}
		inspect[p] = true
		if asParent {
			parents[p] = true
		}
	}
	add(ch.ID, true)
	for _, a := range ch.Alerts {
		add(a.Pid, true)
		add(a.RootPid, true)
		add(a.Ppid, false)
	}
	return inspect, parents
}

func (t processInfoTool) Run(ctx context.Context, ch Chain, raw json.RawMessage) (string, error) {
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
	host := t.hostOrLive()

	inspect, parents := chainPids(ch)
	ps, err := host.Process(ctx, pid)
	if isNotExist(err) {
		if !inspect[pid] {
			return "", fmt.Errorf("pid %d does not belong to the chain", pid)
		}
		if t.style == StyleDigest {
			return digestGoneProcess(ch, pid)
		}
		return fmt.Sprintf("process %d is no longer running", pid), nil
	}
	if err != nil {
		return "", fmt.Errorf("reading status: %w", err)
	}
	if !inspect[pid] && !parents[ps.PPid] {
		return "", fmt.Errorf("pid %d does not belong to the chain", pid)
	}
	if t.style == StyleDigest {
		if ps.Exited() {
			return digestExitedProcess(ch, ps)
		}
		return digestProcess(ctx, host, ch, ps)
	}
	if ps.Exited() {
		return fmt.Sprintf("pid=%d running=no name=%s state=%s ppid=%d uid=%s euid=%s (exited, not yet reaped by its parent)\n",
			pid, ps.Name, ps.State, ps.PPid, ps.Uid, ps.effectiveUid()), nil
	}

	var b strings.Builder
	fmt.Fprintf(&b, "pid=%d running=yes name=%s state=%s ppid=%d uid=%s euid=%s\n", pid, ps.Name, ps.State, ps.PPid, ps.Uid, ps.effectiveUid())
	if ps.CmdlineErr == "" {
		fmt.Fprintf(&b, "command=%q\n", ps.Cmdline)
	} else {
		fmt.Fprintf(&b, "command unreadable: %s\n", ps.CmdlineErr)
	}
	if ps.ExeErr == "" {
		fmt.Fprintf(&b, "executable=%s\n", ps.Exe)
	} else {
		fmt.Fprintf(&b, "executable unreadable (privileges required?): %s\n", ps.ExeErr)
	}
	rel := relativesOf(ctx, host, ps)
	for _, kids := range []struct {
		key  string
		pids []uint32
	}{{"children_running", rel.Running}, {"children_exited", rel.Exited}, {"children_unverified", rel.Unverified}} {
		if len(kids.pids) > 0 {
			fmt.Fprintf(&b, "%s=%s\n", kids.key, strings.Trim(fmt.Sprint(kids.pids), "[]"))
		}
	}
	if len(rel.Ancestry) > 0 {
		fmt.Fprintf(&b, "ancestry=%s\n", strings.Join(quoteAll(rel.Ancestry), " <- "))
	}
	return b.String(), nil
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

func readLimited(path string, max int64) (b []byte, err error) {
	f, err := os.Open(path)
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

type fileInfoTool struct {
	maxHash int64 // hash limit of the live host, used when host is nil
	host    Host
	style   ToolStyle
	known   KnownHashes
}

func (fileInfoTool) Name() string { return "file_info" }
func (fileInfoTool) Description() string {
	return "Metadata and SHA-256 fingerprint of an executable named in the chain (type, permissions, owner, size, modification time). Never returns the contents."
}
func (fileInfoTool) Parameters() map[string]any {
	return objectSchema(map[string]any{
		"path": map[string]any{"type": "string", "description": "absolute path, one of those in the chain"},
	}, "path")
}

func (t fileInfoTool) hostOrLive() Host {
	if t.host != nil {
		return t.host
	}
	h := NewLiveHost()
	if t.maxHash > 0 {
		h.MaxHash = t.maxHash
	}
	return h
}

func chainPaths(ch Chain) map[string]bool {
	paths := map[string]bool{}
	for _, a := range ch.Alerts {
		for _, p := range []string{a.Path, a.RootPath} {
			if p != "" {
				paths[filepath.Clean(p)] = true
			}
		}
	}
	return paths
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (t fileInfoTool) Run(ctx context.Context, ch Chain, raw json.RawMessage) (string, error) {
	var args struct {
		Path string `json:"path"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return "", err
	}
	path := filepath.Clean(args.Path)
	if !filepath.IsAbs(path) || !chainPaths(ch)[path] {
		return "", fmt.Errorf("path not in the chain (allowed: %s)", strings.Join(sortedKeys(chainPaths(ch)), ", "))
	}

	st, err := t.hostOrLive().File(ctx, path)
	if isNotExist(err) {
		if t.style == StyleDigest {
			return digestMissingFile(path)
		}
		return fmt.Sprintf("%s no longer exists at this path (deleted, renamed or moved: not known)", path), nil
	}
	if err != nil {
		return "", fmt.Errorf("stat: %w", err)
	}
	if t.style == StyleDigest {
		return digestFile(st, t.known)
	}

	var b strings.Builder
	owner := ""
	if st.HasOwner {
		owner = fmt.Sprintf(" uid=%d gid=%d", st.Uid, st.Gid)
	}
	fmt.Fprintf(&b, "path=%s type=%s permissions=%s size=%d modified=%s%s\n",
		path, st.Kind, st.Perm, st.Size, st.ModTime.UTC().Format(time.RFC3339), owner)
	switch {
	case st.Kind == "symlink":
		if st.LinkTarget != "" {
			fmt.Fprintf(&b, "symbolic link to %s (not followed)\n", st.LinkTarget)
		}
	case st.SHA256 != "":
		v := t.known.judge(st)
		fmt.Fprintf(&b, "sha256=%s\nknown_good=%s", st.SHA256, v.Status)
		if v.Status == "yes" {
			fmt.Fprintf(&b, " known_as=%q other_known_names=%d renamed=%t", v.As, v.Others, v.Renamed)
		}
		b.WriteByte('\n')
	case st.HashNote != "":
		fmt.Fprintf(&b, "sha256 not computed: %s\n", st.HashNote)
	}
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
