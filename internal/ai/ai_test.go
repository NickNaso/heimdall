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
		t.Fatalf("mean=%v var=%v, attesi 5 e 0", e.Mean, e.Var)
	}
	if got := e.Std(1); got != 1 {
		t.Fatalf("Std con varianza 0 deve valere minStd, got %v", got)
	}
}

func TestEWMATracksVariance(t *testing.T) {
	var e EWMA
	for i := range 2000 {
		e.Update(float64(10+(i%2)*4-2), 0.02) // alterna 8 e 12: std ≈ 2
	}
	if math.Abs(e.Mean-10) > 0.5 {
		t.Fatalf("mean=%v, atteso ≈10", e.Mean)
	}
	if std := math.Sqrt(e.Var); math.Abs(std-2) > 0.3 {
		t.Fatalf("std=%v, atteso ≈2", std)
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
			t.Fatalf("finestra %d: alert inatteso %+v", i, out)
		}
	}
	out = b.Observe(map[string]uint64{"bash": 80}, out[:0])
	if len(out) != 1 || out[0].Key != "bash" || out[0].Z < cfg.Threshold {
		t.Fatalf("atteso un picco su bash, got %+v", out)
	}
}

func TestBaselineNoAlertDuringWarmup(t *testing.T) {
	b, err := NewBaseline[string](DefaultBaselineConfig())
	if err != nil {
		t.Fatal(err)
	}
	b.Observe(map[string]uint64{"x": 1}, nil)
	if out := b.Observe(map[string]uint64{"x": 1000}, nil); len(out) != 0 {
		t.Fatalf("nessun alert atteso durante il warmup, got %+v", out)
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
		t.Fatalf("atteso picco su chiave rara, got %+v", out)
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
		t.Fatalf("keys=%d overflow=%d, attesi 2 e 1", b.Keys(), b.Overflow())
	}
}

func TestBaselineRejectsBadConfig(t *testing.T) {
	cfg := DefaultBaselineConfig()
	cfg.Alpha = 0
	if _, err := NewBaseline[int](cfg); err == nil {
		t.Fatal("atteso errore con alpha=0")
	}
}

func TestBaselineThresholdIsInclusive(t *testing.T) {
	cfg := DefaultBaselineConfig()
	cfg.Warmup = 1
	b, err := NewBaseline[string](cfg)
	if err != nil {
		t.Fatal(err)
	}
	b.Observe(map[string]uint64{"k": 10}, nil) // media 10, varianza 0 → std = MinStd = 1
	// z = (14-10)/1 = 4 = Threshold: deve scattare (>=).
	if out := b.Observe(map[string]uint64{"k": 14}, nil); len(out) != 1 {
		t.Fatalf("z == threshold deve segnalare, got %+v", out)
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
		t.Fatalf("z sotto soglia non deve segnalare, got %+v", out)
	}
}

func TestBaselineEmptyWindow(t *testing.T) {
	b, err := NewBaseline[string](DefaultBaselineConfig())
	if err != nil {
		t.Fatal(err)
	}
	if out := b.Observe(map[string]uint64{}, nil); len(out) != 0 || b.Keys() != 0 {
		t.Fatalf("finestra vuota: attesi 0 alert e 0 chiavi, got %+v keys=%d", out, b.Keys())
	}
	if out := b.Observe(nil, nil); len(out) != 0 {
		t.Fatalf("mappa nil: attesi 0 alert, got %+v", out)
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
			t.Errorf("alpha=%v: ok atteso %v, err=%v", tc.alpha, tc.ok, err)
		}
	}
}

func TestEWMAAlphaOneFollowsLastValue(t *testing.T) {
	var e EWMA
	e.Update(3, 1)
	e.Update(7, 1)
	if e.Mean != 7 || e.Var != 0 {
		t.Fatalf("alpha=1: mean=%v var=%v, attesi 7 e 0", e.Mean, e.Var)
	}
}

func TestNoveltyEmptyKeyIsTrackedLikeAnyOther(t *testing.T) {
	n := NewNovelty[string](4)
	if !n.Observe("") || n.Observe("") || n.Len() != 1 {
		t.Fatalf("chiave vuota: attesa nuova una sola volta, len=%d", n.Len())
	}
}

func TestNoveltyReportsFirstSeenAndCapacityOverflow(t *testing.T) {
	n := NewNovelty[string](2)
	if !n.Observe("a") || n.Observe("a") {
		t.Fatal("a: prima volta nuova, poi nota")
	}
	n.Observe("b")
	if n.Observe("c") || n.Overflow() != 1 {
		t.Fatalf("oltre la capacità: atteso false e overflow 1, got overflow=%d", n.Overflow())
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
		t.Fatalf("Observe a regime alloca %v volte", allocs)
	}
}
