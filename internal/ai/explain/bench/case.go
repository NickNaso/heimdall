// Package bench measures the quality of the cold path's diagnoses on recorded
// alert chains. Every case freezes what the tools would observe (processes,
// files, known hashes), so runs are reproducible and different models or tool
// styles can be compared on exactly the same facts. Scoring is automatic and
// deterministic: see ScoreAnswer.
package bench

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/NickNaso/heimdall/internal/ai/explain"
	"github.com/NickNaso/heimdall/internal/alert"
)

// Case is one recorded chain with its expected diagnosis.
type Case struct {
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Label       string        `json:"label"` // malicious or benign
	Alerts      []alert.Alert `json:"alerts"`
	Host        RecordedHost  `json:"host"`
	Expect      Expect        `json:"expect"`
}

// Expect is the ground truth a diagnosis is scored against.
type Expect struct {
	// Severity lists the acceptable severities (e.g. ["high","critical"]).
	Severity []string `json:"severity"`
	// Running lists processes whose current state the diagnosis must report
	// correctly; empty = not scored.
	Running []RunningExpect `json:"running"`
	// CiteHashes lists SHA-256 values the diagnosis must quote (the first 12
	// hex digits are enough); empty = not scored.
	CiteHashes []string `json:"cite_hashes"`
}

type RunningExpect struct {
	Pid     uint32 `json:"pid"`
	Running bool   `json:"running"`
}

// RecordedHost is a frozen view of the host: it implements explain.Host.
// A pid or path missing from the maps does not exist.
type RecordedHost struct {
	Processes   map[uint32]explain.ProcessState `json:"processes"`
	Files       map[string]RecordedFile         `json:"files"`
	KnownHashes map[string]string               `json:"known_hashes"` // sha256 -> label; null = no list configured
}

// RecordedFile is FileState with a human-writable permission string.
type RecordedFile struct {
	Kind       string    `json:"kind"`
	Perm       string    `json:"perm"` // octal, e.g. "0755"
	Size       int64     `json:"size"`
	ModTime    time.Time `json:"mtime"`
	Uid        *uint32   `json:"uid,omitempty"`
	Gid        *uint32   `json:"gid,omitempty"`
	LinkTarget string    `json:"link_target,omitempty"`
	SHA256     string    `json:"sha256,omitempty"`
	HashNote   string    `json:"hash_note,omitempty"`
}

func (h RecordedHost) Process(_ context.Context, pid uint32) (explain.ProcessState, error) {
	ps, ok := h.Processes[pid]
	if !ok {
		return explain.ProcessState{}, fmt.Errorf("process %d: %w", pid, fs.ErrNotExist)
	}
	ps.Pid = pid
	return ps, nil
}

func (h RecordedHost) File(_ context.Context, path string) (explain.FileState, error) {
	f, ok := h.Files[path]
	if !ok {
		return explain.FileState{}, fmt.Errorf("%s: %w", path, fs.ErrNotExist)
	}
	perm, err := strconv.ParseUint(f.Perm, 8, 32)
	if err != nil {
		return explain.FileState{}, fmt.Errorf("%s: perm %q: %w", path, f.Perm, err)
	}
	st := explain.FileState{
		Path: path, Kind: f.Kind, Perm: fs.FileMode(perm).Perm(), Size: f.Size, ModTime: f.ModTime,
		LinkTarget: f.LinkTarget, SHA256: f.SHA256, HashNote: f.HashNote,
	}
	if f.Uid != nil && f.Gid != nil {
		st.HasOwner, st.Uid, st.Gid = true, *f.Uid, *f.Gid
	}
	return st, nil
}

// Known returns the known-good list, nil when the case configures none.
func (h RecordedHost) Known() explain.KnownHashes {
	if h.KnownHashes == nil {
		return nil
	}
	known := make(explain.KnownHashes, len(h.KnownHashes))
	for sum, label := range h.KnownHashes {
		known[sum] = []string{label}
	}
	return known
}

// Chain rebuilds the chain the collector would have handed to the explainer.
func (c Case) Chain() explain.Chain {
	var ch explain.Chain
	for i, a := range c.Alerts {
		if i == 0 {
			ch.ID, ch.First = a.ChainID(), a.Time
		}
		if a.Score > ch.MaxScore {
			ch.MaxScore = a.Score
		}
		ch.Last = a.Time
	}
	ch.Alerts = c.Alerts
	return ch
}

var validSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (c Case) validate() error {
	switch {
	case c.Name == "":
		return fmt.Errorf("case without a name")
	case len(c.Alerts) == 0:
		return fmt.Errorf("%s: no alerts", c.Name)
	case len(c.Expect.Severity) == 0:
		return fmt.Errorf("%s: expect.severity is empty", c.Name)
	case c.Label != "malicious" && c.Label != "benign":
		return fmt.Errorf("%s: label %q must be malicious or benign", c.Name, c.Label)
	}
	for _, s := range c.Expect.Severity {
		if !validSeverity(s) {
			return fmt.Errorf("%s: unknown severity %q", c.Name, s)
		}
	}
	// The ground truth must agree with the recorded host, or a typo would
	// silently grade every model as wrong.
	for _, r := range c.Expect.Running {
		if ps, recorded := c.Host.Processes[r.Pid]; (recorded && !ps.Exited()) != r.Running {
			return fmt.Errorf("%s: expect.running says pid %d running=%t, but the recorded host disagrees", c.Name, r.Pid, r.Running)
		}
	}
	for pid, ps := range c.Host.Processes {
		for _, f := range strings.Fields(ps.Children) {
			k, err := strconv.ParseUint(f, 10, 32)
			if err != nil {
				return fmt.Errorf("%s: process %d: child %q: %w", c.Name, pid, f, err)
			}
			if _, recorded := c.Host.Processes[uint32(k)]; !recorded {
				return fmt.Errorf("%s: process %d lists child %d, which is not recorded: the tools would report it as exited", c.Name, pid, k)
			}
		}
	}
	for sum := range c.Host.KnownHashes {
		if !validSHA256.MatchString(sum) {
			return fmt.Errorf("%s: known_hashes: %q is not a lowercase SHA-256", c.Name, sum)
		}
	}
	hashes := map[string]bool{}
	for p, f := range c.Host.Files {
		if f.SHA256 == "" {
			continue
		}
		if !validSHA256.MatchString(f.SHA256) {
			return fmt.Errorf("%s: %s: %q is not a lowercase SHA-256", c.Name, p, f.SHA256)
		}
		if f.Size > explain.DefaultMaxHash {
			return fmt.Errorf("%s: %s has a SHA-256, but the live host does not hash files over %d bytes: record a hash_note instead", c.Name, p, explain.DefaultMaxHash)
		}
		hashes[f.SHA256] = true
	}
	for _, h := range c.Expect.CiteHashes {
		if !hashes[h] {
			return fmt.Errorf("%s: expect.cite_hashes %s is not the hash of any recorded file", c.Name, h)
		}
	}
	return nil
}

// LoadCases reads every *.json case in dir, sorted by name.
func LoadCases(dir string) ([]Case, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no *.json cases in %s", dir)
	}
	var out []Case
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var c Case
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if err := c.validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
