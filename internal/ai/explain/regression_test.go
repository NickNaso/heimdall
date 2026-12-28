// SPDX-License-Identifier: Apache-2.0

package explain

import (
	"strings"
	"testing"
	"time"

	"github.com/NickNaso/heimdall/internal/alert"
)

func TestCollectorHandsOutSensorDegraded(t *testing.T) {
	c := NewCollector(DefaultCollectorConfig())
	now := time.Unix(0, 0)
	c.Add(alert.Alert{Kind: alert.SensorDegraded, Score: 9, Message: "full"}, now)
	got := c.Ready(now)
	if len(got) != 1 || got[0].ID != 0 || c.Ignored() != 0 {
		t.Fatalf("got %+v ignored=%d", got, c.Ignored())
	}
}

func TestCollectorLateAlertKeepsContext(t *testing.T) {
	c := NewCollector(DefaultCollectorConfig())
	now := time.Unix(0, 0)
	c.Add(alert.Alert{Pid: 7, Score: 5, Path: "/tmp/p"}, now)
	c.Ready(now.Add(10 * time.Second))
	c.Add(alert.Alert{Pid: 7, Score: 7, Dest: "1.2.3.4:443"}, now.Add(30*time.Second))
	got := c.Drain()
	if len(got) != 1 || len(got[0].Alerts) != 2 || !got[0].FollowUp {
		t.Fatalf("got %+v", got)
	}
}

func TestCollectorFullChainKeepsTheMostSevere(t *testing.T) {
	cfg := DefaultCollectorConfig()
	cfg.MaxAlerts = 2
	c := NewCollector(cfg)
	for _, score := range []float64{5, 2, 9} {
		c.Add(alert.Alert{Pid: 7, Score: score}, time.Unix(0, 0))
	}
	got := c.Drain()[0].Alerts
	if len(got) != 2 || got[0].Score != 5 || got[1].Score != 9 {
		t.Fatalf("got %+v", got)
	}
}

func TestAgentPromptNamesOnlyEnabledTools(t *testing.T) {
	for _, names := range [][]string{nil, {"chain_alerts"}} {
		tools, err := ToolsByName(names)
		if err != nil {
			t.Fatal(err)
		}
		a, err := NewAgent(DefaultAgentConfig(), tools)
		if err != nil {
			t.Fatal(err)
		}
		p := a.agentPrompt()
		if strings.Contains(p, "process_info") || strings.Contains(p, "file_info") ||
			strings.Contains(p, "MUST call") != (len(names) > 0) {
			t.Errorf("tools %v: %s", names, p)
		}
	}
}

func TestCollectorMinorLateAlertIsNotReportedAgain(t *testing.T) {
	c := NewCollector(DefaultCollectorConfig())
	now := time.Unix(0, 0)
	c.Add(alert.Alert{Pid: 7, Score: 7}, now)
	c.Ready(now.Add(10 * time.Second))
	c.Add(alert.Alert{Pid: 7, Score: 1}, now.Add(30*time.Second))
	if got := c.Drain(); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestCollectorDoesNotReopenAChainOfAReusedPid(t *testing.T) {
	c := NewCollector(DefaultCollectorConfig())
	now := time.Unix(0, 0)
	c.Add(alert.Alert{Pid: 7, StartNs: 1, Score: 9}, now)
	c.Ready(now.Add(10 * time.Second))
	c.Add(alert.Alert{Pid: 7, StartNs: 2, Score: 5}, now.Add(20*time.Second))
	got := c.Drain()
	if len(got) != 1 || got[0].FollowUp || got[0].MaxScore != 5 || len(got[0].Alerts) != 1 {
		t.Fatalf("an unrelated process inherited the chain: %+v", got)
	}
	// A descendant names the same root, so it does reopen the chain.
	c.Add(alert.Alert{Pid: 8, StartNs: 3, RootPid: 7, RootStartNs: 1, Score: 6}, now.Add(30*time.Second))
	if got := c.Drain(); len(got) != 1 || !got[0].FollowUp || got[0].MaxScore != 9 {
		t.Fatalf("got %+v", got)
	}
}

func TestCollectorFullFollowUpShowsTheNewAlert(t *testing.T) {
	cfg := DefaultCollectorConfig()
	cfg.MaxAlerts = 4
	for _, late := range []float64{5, 9} { // less severe than the context, or as severe
		c := NewCollector(cfg)
		now := time.Unix(0, 0)
		for _, score := range []float64{7, 9, 9, 9} {
			c.Add(alert.Alert{Pid: 7, Score: score}, now)
		}
		c.Ready(now.Add(10 * time.Second))
		c.Add(alert.Alert{Pid: 7, Score: late, Dest: "new"}, now.Add(20*time.Second))
		got := c.Drain()
		if len(got) != 1 || len(got[0].Alerts) != 4 || got[0].Alerts[3].Dest != "new" {
			t.Fatalf("late score %v: got %+v", late, got)
		}
	}
}

// New alerts have half of the room: a flood of them does not erase a more
// severe context, and minor ones do not touch it.
func TestCollectorFollowUpKeepsSevereContext(t *testing.T) {
	cfg := DefaultCollectorConfig()
	cfg.MaxAlerts = 4
	for late, want := range map[float64]int{1: 4, 5: 2} { // score → 9s still there
		c := NewCollector(cfg)
		now := time.Unix(0, 0)
		for range 4 {
			c.Add(alert.Alert{Pid: 7, Score: 9}, now)
		}
		c.Ready(now.Add(10 * time.Second))
		for range 10 {
			c.Add(alert.Alert{Pid: 7, Score: late}, now.Add(20*time.Second))
		}
		n := 0
		for _, a := range c.chains[chainKey{pid: 7}].Alerts {
			if a.Score == 9 {
				n++
			}
		}
		if n != want {
			t.Errorf("late score %v: %d alerts of context left, want %d", late, n, want)
		}
	}
}

func TestCollectorMakeRoomClosesTheQuietestChain(t *testing.T) {
	cfg := DefaultCollectorConfig()
	cfg.MaxChains = 2
	c := NewCollector(cfg)
	now := time.Unix(0, 0)
	for i, pid := range []uint32{1, 2, 1} {
		a := alert.Alert{Pid: pid, Score: 6}
		if got := c.MakeRoom(a); len(got) != 0 {
			t.Fatalf("there is room, got %+v", got)
		}
		c.Add(a, now.Add(time.Duration(i)*time.Second))
	}
	a := alert.Alert{Pid: 3, Score: 6}
	if got := c.MakeRoom(a); len(got) != 1 || got[0].ID != 2 {
		t.Fatalf("want chain 2, got %+v", got)
	}
	c.Add(a, now)
	if c.Dropped() != 0 || c.Open() != 2 {
		t.Fatalf("dropped=%d open=%d", c.Dropped(), c.Open())
	}
}
