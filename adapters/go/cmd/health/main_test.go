package main

import (
	guard "depend-shirudo.local/adapters/go"
	"testing"
)

func TestSameReadingAcrossMethodActivationAndWithdrawal(t *testing.T) {
	m := guard.NewMethod(resident, workingSet)
	reading := Reading{Current: 500, Inactive: 120, Limit: 1000, ProcessTicks: 9, Pids: 3}
	if err := m.Apply(1, guard.Observe, 1, 0); err != nil {
		t.Fatal(err)
	}
	before := m.Pin()
	if err := m.Apply(2, guard.Enforce, 1, 0); err != nil {
		t.Fatal(err)
	}
	during := m.Pin().Body(reading)
	if during.Reading != reading || during.Schema != "working-set-v2" || during.Used != 380 || during.BasisPoints != 3800 {
		t.Fatalf("bad working set: %+v", during)
	}
	if err := m.Apply(3, guard.Off, 0, 0); err != nil {
		t.Fatal(err)
	}
	original, restored := before.Body(reading), m.Pin().Body(reading)
	if original != restored || original.Schema != "cgroup-total-v1" || original.Used != 500 || original.BasisPoints != 5000 {
		t.Fatalf("bad rollback: %+v", restored)
	}
}

func TestNoWrapWhenMeasurementsCross(t *testing.T) {
	for _, n := range []uint64{100, 101} {
		if workingSet(Reading{Current: 100, Inactive: n, Limit: 1024}).Used != 0 {
			t.Fatal("overlapping reads should not underflow")
		}
	}
}
