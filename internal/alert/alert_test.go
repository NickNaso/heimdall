package alert

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSignalJSONRoundTrip(t *testing.T) {
	in := SignalNewBinary | SignalSuspiciousPath | SignalAfterNovelExec
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `["new_binary","suspicious_path","after_novel_exec"]` {
		t.Fatalf("unexpected JSON: %s", b)
	}
	var out Signal
	if err := json.Unmarshal(b, &out); err != nil || out != in {
		t.Fatalf("round trip: got %v err=%v", out, err)
	}
}

func TestSignalJSONEmptyAndUnknown(t *testing.T) {
	b, err := json.Marshal(Signal(0))
	if err != nil || string(b) != "[]" {
		t.Fatalf("no signals: want [], got %s err=%v", b, err)
	}
	var s Signal
	if err := json.Unmarshal([]byte(`["bogus"]`), &s); err == nil {
		t.Fatal("want an error for an unknown signal")
	}
	if err := json.Unmarshal([]byte(`"new_binary"`), &s); err == nil {
		t.Fatal("want an error when signals is not a list")
	}
}

func TestAlertJSONRoundTripKeepsUIDZero(t *testing.T) {
	in := Alert{
		Time: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC), Kind: NovelConnect, Score: 7,
		Signals: SignalNewDestPort | SignalAfterNovelExec, Pid: 1433, Uid: 0, RootPid: 1432,
		Comm: "curl", Dest: "127.0.0.1:4444", RootPath: "/tmp/payload", Message: "m",
	}
	b, err := json.Marshal(&in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"uid":0`) {
		t.Fatalf("uid 0 (root) must appear in the JSON: %s", b)
	}
	var out Alert
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("round trip:\n in=%+v\nout=%+v", in, out)
	}
}

func TestChainID(t *testing.T) {
	for _, tc := range []struct {
		a    Alert
		want uint32
	}{
		{Alert{Pid: 10}, 10},
		{Alert{Pid: 10, RootPid: 3}, 3},
		{Alert{Kind: RateSpike}, 0},
	} {
		if got := tc.a.ChainID(); got != tc.want {
			t.Errorf("%+v: ChainID=%d, want %d", tc.a, got, tc.want)
		}
	}
}

func TestSignalScoreAndLabels(t *testing.T) {
	all := SignalNewBinary | SignalSuspiciousPath | SignalNewLineage | SignalNewDestPort | SignalAfterNovelExec | SignalDescendant
	if got := all.Score(); got != 9 {
		t.Fatalf("sum of weights: got %v, want 9", got)
	}
	if got := len(all.Names()); got != 6 {
		t.Fatalf("names: got %d, want 6", got)
	}
	if Signal(0).String() != "" || Signal(0).Names() != nil {
		t.Fatal("no signals: empty text and names")
	}
}
