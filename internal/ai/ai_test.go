// SPDX-License-Identifier: Apache-2.0

package ai

import (
	"math"
	"testing"
)

func TestEWMAConvergesOnConstant(t *testing.T) {
	var e EWMA
	for range 200 {
		e.Update(5, 0.1)
	}
	if math.Abs(e.Mean-5) > 1e-9 || e.Var > 1e-9 {
		t.Fatalf("mean=%v var=%v, want 5 and 0", e.Mean, e.Var)
	}
	if got := e.Std(1); got != 1 {
		t.Fatalf("Std with zero variance must equal minStd, got %v", got)
	}
}

func TestEWMATracksVariance(t *testing.T) {
	var e EWMA
	for i := range 2000 {
		e.Update(float64(10+(i%2)*4-2), 0.02) // alternates 8 and 12: std ≈ 2
	}
	if math.Abs(e.Mean-10) > 0.5 {
		t.Fatalf("mean=%v, want ≈10", e.Mean)
	}
	if std := math.Sqrt(e.Var); math.Abs(std-2) > 0.3 {
		t.Fatalf("std=%v, want ≈2", std)
	}
}

func TestBaselineFlagsSpikeAfterWarmup(t *testing.T) {
	cfg := DefaultBaselineConfig()
	b, err := NewBaseline[string](cfg)
	if err != nil {
		t.Fatal(err)
	}
	var out []Deviation[string]
	for i := range 20 {
		out = b.Observe(map[string]uint64{"bash": uint64(4 + i%3)}, out[:0])
		if len(out) != 0 {
			t.Fatalf("window %d: unexpected alert %+v", i, out)
		}
	}
	out = b.Observe(map[string]uint64{"bash": 80}, out[:0])
	if len(out) != 1 || out[0].Key != "bash" || out[0].Z < cfg.Threshold {
		t.Fatalf("want a spike on bash, got %+v", out)
	}
}

func TestBaselineNoAlertDuringWarmup(t *testing.T) {
	b, err := NewBaseline[string](DefaultBaselineConfig())
	if err != nil {
		t.Fatal(err)
	}
	b.Observe(map[string]uint64{"x": 1}, nil)
	if out := b.Observe(map[string]uint64{"x": 1000}, nil); len(out) != 0 {
		t.Fatalf("want no alert during warm-up, got %+v", out)
	}
}

func TestBaselineAbsentKeyCountsAsZero(t *testing.T) {
	b, err := NewBaseline[string](DefaultBaselineConfig())
	if err != nil {
		t.Fatal(err)
	}
	b.Observe(map[string]uint64{"rare": 1}, nil)
	for range 30 {
		b.Observe(map[string]uint64{}, nil)
	}
	out := b.Observe(map[string]uint64{"rare": 50}, nil)
	if len(out) != 1 {
		t.Fatalf("want a spike on a rare key, got %+v", out)
	}
}

func TestBaselineMaxKeys(t *testing.T) {
	cfg := DefaultBaselineConfig()
	cfg.MaxKeys = 2
	b, err := NewBaseline[int](cfg)
	if err != nil {
		t.Fatal(err)
	}
	b.Observe(map[int]uint64{1: 1, 2: 1, 3: 1}, nil)
	if b.Keys() != 2 || b.Overflow() != 1 {
		t.Fatalf("keys=%d overflow=%d, want 2 and 1", b.Keys(), b.Overflow())
	}
}

func TestBaselineRejectsBadConfig(t *testing.T) {
	cfg := DefaultBaselineConfig()
	cfg.Alpha = 0
	if _, err := NewBaseline[int](cfg); err == nil {
		t.Fatal("want an error with alpha=0")
	}
}

func TestBaselineThresholdIsInclusive(t *testing.T) {
	cfg := DefaultBaselineConfig()
	cfg.Warmup = 1
	b, err := NewBaseline[string](cfg)
	if err != nil {
		t.Fatal(err)
	}
	b.Observe(map[string]uint64{"k": 10}, nil) // mean 10, variance 0 → std = MinStd = 1
	// z = (14-10)/1 = 4 = Threshold: must fire (>=).
	if out := b.Observe(map[string]uint64{"k": 14}, nil); len(out) != 1 {
		t.Fatalf("z == threshold must fire, got %+v", out)
	}
}

func TestBaselineBelowThresholdIsQuiet(t *testing.T) {
	cfg := DefaultBaselineConfig()
	cfg.Warmup = 1
	b, err := NewBaseline[string](cfg)
	if err != nil {
		t.Fatal(err)
	}
	b.Observe(map[string]uint64{"k": 10}, nil)
	if out := b.Observe(map[string]uint64{"k": 13}, nil); len(out) != 0 { // z = 3
		t.Fatalf("z below threshold must stay quiet, got %+v", out)
	}
}

func TestBaselineEmptyWindow(t *testing.T) {
	b, err := NewBaseline[string](DefaultBaselineConfig())
	if err != nil {
		t.Fatal(err)
	}
	if out := b.Observe(map[string]uint64{}, nil); len(out) != 0 || b.Keys() != 0 {
		t.Fatalf("empty window: want 0 alerts and 0 keys, got %+v keys=%d", out, b.Keys())
	}
	if out := b.Observe(nil, nil); len(out) != 0 {
		t.Fatalf("nil map: want 0 alerts, got %+v", out)
	}
}

func TestBaselineAlphaBounds(t *testing.T) {
	for _, tc := range []struct {
		alpha float64
		ok    bool
	}{{0, false}, {-0.1, false}, {1e-9, true}, {1, true}, {1.0001, false}} {
		cfg := DefaultBaselineConfig()
		cfg.Alpha = tc.alpha
		if _, err := NewBaseline[int](cfg); (err == nil) != tc.ok {
			t.Errorf("alpha=%v: want ok=%v, err=%v", tc.alpha, tc.ok, err)
		}
	}
}

func TestEWMAAlphaOneFollowsLastValue(t *testing.T) {
	var e EWMA
	e.Update(3, 1)
	e.Update(7, 1)
	if e.Mean != 7 || e.Var != 0 {
		t.Fatalf("alpha=1: mean=%v var=%v, want 7 and 0", e.Mean, e.Var)
	}
}

func TestNoveltyEmptyKeyIsTrackedLikeAnyOther(t *testing.T) {
	n := NewNovelty[string](4)
	if !n.Observe("") || n.Observe("") || n.Len() != 1 {
		t.Fatalf("empty key: want new exactly once, len=%d", n.Len())
	}
}

func TestNoveltyReportsFirstSeen(t *testing.T) {
	n := NewNovelty[string](4)
	if !n.Observe("a") || n.Observe("a") {
		t.Fatal("a: new the first time, known afterwards")
	}
	if !n.Observe("b") || n.Len() != 2 || n.Evicted() != 0 {
		t.Fatalf("b: want new, len 2, no eviction; len=%d evicted=%d", n.Len(), n.Evicted())
	}
}

// GHSA-pq9w-hwf3-c2fc: a full set must never report an unseen key as known.
func TestNoveltyFullSetStillReportsNewKeys(t *testing.T) {
	const max = 4
	n := NewNovelty[string](max)
	for _, k := range []string{"a", "b", "c", "d"} {
		n.Observe(k)
	}
	if !n.Observe("payload") {
		t.Fatal("full set: a never-seen key must be reported as new")
	}
	if n.Observe("payload") {
		t.Fatal("payload: known once stored")
	}
	if n.Len() > max {
		t.Fatalf("len=%d exceeds the bound %d", n.Len(), max)
	}
	if n.Evicted() == 0 {
		t.Fatal("filling the set must be visible in Evicted")
	}
}

func TestNoveltyFloodKeepsDetectingAndStaysBounded(t *testing.T) {
	const max = 64
	n := NewNovelty[int](max)
	for i := 0; i < 100_000; i++ { // the advisory's flood: far more keys than fit
		if !n.Observe(i) {
			t.Fatalf("flood key %d: want new", i)
		}
		if n.Len() > max {
			t.Fatalf("len=%d exceeds the bound %d", n.Len(), max)
		}
	}
	if !n.Observe(-1) {
		t.Fatal("after the flood, a new key must still be reported as new")
	}
	if got, want := n.Evicted(), uint64(100_001-n.Len()); got != want {
		t.Fatalf("evicted=%d, want %d (every key not remembered)", got, want)
	}
}

func TestNoveltyKeepsKeysInUse(t *testing.T) {
	const max = 8
	n := NewNovelty[int](max)
	n.Observe(-1) // a legitimate key, used again and again
	for i := 0; i < 1000; i++ {
		n.Observe(i)
		if n.Observe(-1) {
			t.Fatalf("after %d other keys: a key in steady use must not be evicted", i+1)
		}
	}
}

func TestNoveltyEvictionReportsKeyAgain(t *testing.T) {
	n := NewNovelty[int](2) // generations of one key
	n.Observe(1)
	n.Observe(2) // 1 moves to the old generation
	n.Observe(3) // 1 is evicted
	if !n.Observe(1) {
		t.Fatal("an evicted key must be reported as new again (fail loud)")
	}
}

func TestNoveltyObserveZeroAllocWhenRotating(t *testing.T) {
	n := NewNovelty[int](64)
	i := 0
	for ; i < 1000; i++ { // warm up both generations' maps
		n.Observe(i)
	}
	if allocs := testing.AllocsPerRun(1000, func() { n.Observe(i); i++ }); allocs != 0 {
		t.Fatalf("Observe allocates %v times in steady state", allocs)
	}
}

func TestBaselineObserveZeroAlloc(t *testing.T) {
	b, err := NewBaseline[string](DefaultBaselineConfig())
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]uint64{"a": 3, "b": 5}
	out := make([]Deviation[string], 0, 4)
	b.Observe(counts, out)
	if allocs := testing.AllocsPerRun(100, func() { out = b.Observe(counts, out[:0]) }); allocs != 0 {
		t.Fatalf("steady-state Observe allocates %v times", allocs)
	}
}

func TestBaselineForgetsIdleKeysWhenFull(t *testing.T) {
	cfg := DefaultBaselineConfig()
	cfg.MaxKeys = 2
	b, err := NewBaseline[int](cfg)
	if err != nil {
		t.Fatal(err)
	}
	b.Observe(map[int]uint64{1: 1, 2: 1}, nil)
	for range 200 {
		b.Observe(nil, nil)
	}
	b.Observe(map[int]uint64{3: 1}, nil)
	if b.Keys() != 1 || b.Overflow() != 0 {
		t.Fatalf("keys=%d overflow=%d, want 1 and 0", b.Keys(), b.Overflow())
	}
}
