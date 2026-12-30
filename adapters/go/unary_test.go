package guard_test

import (
	"context"
	"testing"

	guard "depend-shirudo.local/adapters/go"
)

func TestRetainedUnary(t *testing.T) {
	type record struct{ Label string }
	var catalog, checkout guard.Slot
	rec := &record{Label: "TEST"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	original := func(c context.Context, request *record) (*record, error) {
		if c != ctx || request != rec {
			t.Fatal("lost request or context")
		}
		calls++
		return request, nil
	}
	label := func(request *record) string { return request.Label }
	var last guard.Outcome
	getProduct := guard.BindUnary(&catalog, label, original, func(outcome guard.Outcome) { last = outcome })
	placeOrder := guard.BindUnary(&checkout, label, original, func(guard.Outcome) { panic("report offline") })
	p := guard.Policy{Generation: 1, Mode: guard.Observe, Limit: 4, Prefix: "TEST"}
	mustApply(t, &catalog, p)
	if got, err := getProduct(ctx, rec); err != nil || got != rec || last.Decision != guard.WouldBlock || calls != 1 {
		t.Fatal(got, err, last, calls)
	}
	p.Generation = 2
	p.Mode = guard.Enforce
	mustApply(t, &catalog, p)
	if got, err := getProduct(ctx, rec); err != guard.ErrBlocked || got != nil || last.Decision != guard.Blocked || calls != 1 {
		t.Fatal(got, err, last, calls)
	}
	if got, err := placeOrder(ctx, rec); err != nil || got != rec || calls != 2 {
		t.Fatal(got, err, calls)
	}
	mustApply(t, &catalog, guard.Policy{Generation: 3, Mode: guard.Off, Prefix: "-"})
	if got, err := getProduct(ctx, rec); err != nil || got != rec || last.Decision != guard.Pass || calls != 3 {
		t.Fatal(got, err, last, calls)
	}
}
