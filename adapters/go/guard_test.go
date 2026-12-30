package guard_test

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	guard "depend-shirudo.local/adapters/go"
)

func mustApply(t *testing.T, s *guard.Slot, p guard.Policy) {
	t.Helper()
	if err := s.Apply(p); err != nil {
		t.Fatal(err)
	}
}

func TestFrozenPolicyAndValidation(t *testing.T) {
	var s guard.Slot
	if p := s.Pin().State(); p.Generation != 0 || p.Mode != guard.Off {
		t.Fatal(p)
	}
	accepted := guard.Policy{Generation: 7, Mode: guard.Enforce, Limit: 4096, Prefix: "AbCdEfGhIJklMNop"}
	p := accepted
	mustApply(t, &s, p)
	p.Limit = 11
	copy := s.Pin().State()
	copy.Limit = 12
	if s.Pin().State() != accepted {
		t.Fatal("caller changed accepted policy")
	}
	for _, bad := range []guard.Policy{
		{Generation: 0, Mode: guard.Off, Prefix: "-"},
		{Generation: 2147483648, Mode: guard.Off, Prefix: "-"},
		{Generation: 8, Mode: guard.Off, Prefix: "A"},
		{Generation: 8, Mode: guard.Off, Prefix: "-", Limit: 1},
		{Generation: 8, Mode: guard.Observe, Prefix: "", Limit: 1},
		{Generation: 8, Mode: guard.Observe, Prefix: "A", Limit: 0},
		{Generation: 8, Mode: guard.Enforce, Prefix: "A", Limit: 4097},
		{Generation: 8, Mode: guard.Enforce, Prefix: "é", Limit: 1},
		{Generation: 8, Mode: guard.Enforce, Prefix: "A1", Limit: 1},
		{Generation: 8, Mode: guard.Enforce, Prefix: "ABCDEFGHIJKLMNOPQ", Limit: 1},
		{Generation: 8, Mode: "unknown", Prefix: "A", Limit: 1},
	} {
		if err := s.Apply(bad); err != guard.ErrInvalid || s.Pin().State() != accepted {
			t.Fatal("accepted invalid policy", bad, err)
		}
	}
	for _, gen := range []uint32{7, 6} {
		if err := s.Apply(guard.Policy{Generation: gen, Mode: guard.Off, Prefix: "-"}); err != guard.ErrStale || s.Pin().State() != accepted {
			t.Fatal("accepted stale policy", gen, err)
		}
	}
	mustApply(t, &s, guard.Policy{Generation: 2147483647, Mode: guard.Off, Prefix: "-"})
}

func TestCallbackOutcomes(t *testing.T) {
	var s guard.Slot
	returned := &struct{ ID int }{17}
	originalError := errors.New("catalog unavailable")
	calls := 0
	original := func() (*struct{ ID int }, error) {
		calls++
		return returned, originalError
	}
	for _, tc := range []struct {
		mode     guard.Mode
		label    string
		expected guard.Decision
	}{
		{guard.Off, "ABCD", guard.Pass},
		{guard.Observe, "A", guard.WouldBlock},
		{guard.Observe, "a", guard.Pass},
		{guard.Enforce, "A", guard.Blocked},
		{guard.Enforce, "商品", guard.Blocked},
		{guard.Enforce, "商", guard.Pass},
		{guard.Enforce, "AB", guard.Blocked},
	} {
		var slot guard.Slot
		if tc.mode != guard.Off {
			mustApply(t, &slot, guard.Policy{Generation: 1, Mode: tc.mode, Limit: 3, Prefix: "A"})
		}
		calls = 0
		got, decision, err := guard.Call(slot.Pin(), tc.label, original)
		if decision.Decision != tc.expected || decision.Mode != tc.mode {
			t.Fatal(tc, decision)
		}
		if tc.expected == guard.Blocked {
			if calls != 0 || got != nil || err != guard.ErrBlocked {
				t.Fatal("refusal failed")
			}
		} else if calls != 1 || got != returned || err != originalError {
			t.Fatal("lost original behavior")
		}
	}
	mustApply(t, &s, guard.Policy{Generation: 1, Mode: guard.Observe, Limit: 1, Prefix: "X"})
	defer func() {
		if v := recover(); v != originalError {
			t.Fatal("original panic not preserved")
		}
	}()
	guard.Call(s.Pin(), "X", func() (int, error) { panic(originalError) })
}

func TestInFlight(t *testing.T) {
	var s guard.Slot
	mustApply(t, &s, guard.Policy{Generation: 1, Mode: guard.Observe, Limit: 3, Prefix: "A"})
	started, release := make(chan struct{}), make(chan struct{})
	finished := make(chan guard.Outcome)
	retained := func() guard.Outcome {
		_, decision, _ := guard.Call(s.Pin(), "A", func() (string, error) {
			close(started)
			<-release
			return "complete", nil
		})
		return decision
	}
	go func() { finished <- retained() }()
	<-started
	mustApply(t, &s, guard.Policy{Generation: 2, Mode: guard.Enforce, Limit: 1, Prefix: "A"})
	if now := retained(); now.Generation != 2 || now.Decision != guard.Blocked {
		t.Fatal(now)
	}
	old := s.Pin()
	mustApply(t, &s, guard.Policy{Generation: 3, Mode: guard.Off, Prefix: "-"})
	close(release)
	if first := <-finished; first.Generation != 1 || first.Decision != guard.WouldBlock {
		t.Fatal(first)
	}
	if old.Decide("A").Decision != guard.Blocked || s.Pin().Decide("A").Decision != guard.Pass {
		t.Fatal("withdrawal changed a pinned call")
	}
}

func TestConcurrentWritersAndReaders(t *testing.T) {
	var s guard.Slot
	start := make(chan struct{})
	var tasks sync.WaitGroup
	policy := func(n uint32) guard.Policy {
		if n == 0 {
			return guard.Policy{Mode: guard.Off, Prefix: "-"}
		}
		if n%2 == 1 {
			return guard.Policy{Generation: n, Mode: guard.Observe, Limit: int(n), Prefix: "first"}
		}
		return guard.Policy{Generation: n, Mode: guard.Enforce, Limit: int(n), Prefix: "second"}
	}
	for i := 1; i <= 8; i++ {
		tasks.Add(2)
		go func(first uint32) {
			defer tasks.Done()
			<-start
			for n := first; n <= 4096; n += 8 {
				if err := s.Apply(policy(n)); err != nil && err != guard.ErrStale {
					t.Error(err)
					return
				}
			}
		}(uint32(i))
		go func() {
			defer tasks.Done()
			<-start
			var prev uint32
			for j := 0; j < 4096; j++ {
				p := s.Pin().State()
				if p.Generation < prev || p != policy(p.Generation) {
					t.Errorf("non-atomic snapshot %+v", p)
					return
				}
				prev = p.Generation
			}
		}()
	}
	close(start)
	tasks.Wait()
	if p := s.Pin().State(); p != policy(4096) {
		t.Fatal(p)
	}
}

func ExampleCall() {
	var catalog guard.Slot
	_ = catalog.Apply(guard.Policy{Generation: 1, Mode: guard.Observe, Limit: 20, Prefix: "Sample"})
	lookup := func() (int, error) { return 42, nil }
	id, outcome, err := guard.Call(catalog.Pin(), "Sample", lookup)
	fmt.Println(id, outcome.Generation, outcome.Decision, err)
	// Output: 42 1 would_block <nil>
}
