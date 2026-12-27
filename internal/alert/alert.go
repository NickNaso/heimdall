// Package alert defines Heimdall's alerts and their JSON format: it is the
// contract between the hot path (heimdall) and the cold path (heimdall-explain).
package alert

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Kind classifies the anomaly.
type Kind string

const (
	RateSpike    Kind = "rate_spike"    // a program executes far more than usual
	NovelExec    Kind = "novel_exec"    // a single exec with one or more novelty signals
	NovelConnect Kind = "novel_connect" // an outgoing connection with novelty signals
	// SensorDegraded: one of the sensor's own bounded structures filled up
	// (e.g. a novelty set started evicting). Detection keeps working, but a
	// flood of new keys may be in progress.
	SensorDegraded Kind = "sensor_degraded"
)

// Signal is an elementary indicator. One event can turn on several of them:
// they are merged into a single alert instead of one alert per signal.
type Signal uint8

const (
	SignalNewBinary      Signal = 1 << iota // executable never seen after the learning period
	SignalSuspiciousPath                    // ...launched from a writable or volatile path
	SignalNewLineage                        // parent→child pair never seen
	SignalNewDestPort                       // program connecting to a port it never used
	SignalAfterNovelExec                    // connection from the chain of a recent novel_exec
	SignalDescendant                        // exec by a descendant of a recent novel_exec
)

// Signal weights in the score. They add up: a payload (new binary in /tmp
// with a new lineage) scores 1+2+1 = 4; if it then connects out, the
// novel_connect inherits that score and adds its own signals.
// name is the stable identifier used in JSON, label the text for the operator.
var signals = [...]struct {
	sig    Signal
	weight float64
	name   string
	label  string
}{
	{SignalNewBinary, 1, "new_binary", "new binary"},
	{SignalSuspiciousPath, 2, "suspicious_path", "volatile path"},
	{SignalNewLineage, 1, "new_lineage", "new lineage"},
	{SignalNewDestPort, 1, "new_dest_port", "new destination port"},
	{SignalAfterNovelExec, 2, "after_novel_exec", "after anomalous exec"},
	{SignalDescendant, 2, "descendant", "descendant of anomalous exec"},
}

// Has reports whether s contains every signal in other.
func (s Signal) Has(other Signal) bool { return s&other == other }

// Score is the sum of the weights of the signals that are on.
func (s Signal) Score() float64 {
	var total float64
	for _, w := range signals {
		if s.Has(w.sig) {
			total += w.weight
		}
	}
	return total
}

// String lists the human-readable labels, comma-separated.
func (s Signal) String() string {
	var b strings.Builder
	for _, w := range signals {
		if s.Has(w.sig) {
			if b.Len() > 0 {
				b.WriteString(", ")
			}
			b.WriteString(w.label)
		}
	}
	return b.String()
}

// Names lists the stable identifiers of the signals that are on.
func (s Signal) Names() []string {
	var out []string
	for _, w := range signals {
		if s.Has(w.sig) {
			out = append(out, w.name)
		}
	}
	return out
}

// MarshalJSON writes the signals as a list of names: readable, and stable
// even if the bit order changes in the future.
func (s Signal) MarshalJSON() ([]byte, error) {
	names := s.Names()
	if names == nil {
		names = []string{}
	}
	return json.Marshal(names)
}

func (s *Signal) UnmarshalJSON(b []byte) error {
	var names []string
	if err := json.Unmarshal(b, &names); err != nil {
		return fmt.Errorf("signals: %w", err)
	}
	var out Signal
	for _, n := range names {
		found := false
		for _, w := range signals {
			if w.name == n {
				out |= w.sig
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("signals: unknown signal %q", n)
		}
	}
	*s = out
	return nil
}

// Alert is an anomaly ready for output. It is built only when it fires, so
// its allocations stay off the hot path.
type Alert struct {
	Time     time.Time `json:"time"`
	Kind     Kind      `json:"kind"`
	Score    float64   `json:"score"`
	Signals  Signal    `json:"signals"`
	Pid      uint32    `json:"pid,omitempty"`
	Ppid     uint32    `json:"ppid,omitempty"`
	Uid      uint32    `json:"uid"`
	RootPid  uint32    `json:"root_pid,omitempty"` // chain root, when correlated
	Parent   string    `json:"parent,omitempty"`
	Comm     string    `json:"comm,omitempty"`
	Path     string    `json:"path,omitempty"`
	Dest     string    `json:"dest,omitempty"`      // ip:port for novel_connect
	RootPath string    `json:"root_path,omitempty"` // root's executable, when correlated
	Message  string    `json:"message"`
}

// volatilePrefixes are world-writable or in-memory locations where a dropped
// payload typically lands. The sensor turns on SignalSuspiciousPath for them
// and the cold path reports them as a fact: one list for both.
var volatilePrefixes = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/dev/fd/", "/proc/self/fd/", "memfd:"}

// VolatilePath reports whether p lies in one of the volatile locations.
func VolatilePath(p string) bool {
	for _, pre := range volatilePrefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// ChainID identifies the process chain the alert belongs to: the root when
// known, otherwise the process itself. 0 for alerts not tied to a process
// (rate_spike).
func (a *Alert) ChainID() uint32 {
	if a.RootPid != 0 {
		return a.RootPid
	}
	return a.Pid
}
