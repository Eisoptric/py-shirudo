// Package guard supplies a registered hot-swap point for a Go service.
// Only the trusted application boundary supplies verified policies.
package guard

import (
	"errors"
	"strings"
	"sync/atomic"
)

type Mode string

const (
	Off     Mode = "off"
	Observe Mode = "observe"
	Enforce Mode = "enforce"
)

type Decision string

const (
	Pass       Decision = "pass"
	WouldBlock Decision = "would_block"
	Blocked    Decision = "blocked"
)

var (
	ErrInvalid = errors.New("invalid guard policy")
	ErrStale   = errors.New("generation is not newer")
	ErrBlocked = errors.New("refused by guard")
)

// Policy is passed by value. No mutable application data is retained.
type Policy struct {
	Generation uint32
	Mode       Mode
	Limit      int
	Prefix     string
}

func (p Policy) valid() bool {
	if p.Generation == 0 || p.Generation > 2147483647 {
		return false
	}
	switch p.Mode {
	case Off:
		return p.Limit == 0 && p.Prefix == "-"
	case Observe, Enforce:
		if p.Limit < 1 || p.Limit > 4096 || len(p.Prefix) < 1 || len(p.Prefix) > 16 {
			return false
		}
		for _, r := range p.Prefix {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// A Slot belongs to one registered service entry. Its zero value is ready
// and starts off. Do not copy a Slot after first use.
type Slot struct {
	current atomic.Pointer[Policy]
}

// Apply validates shape and generation, not provenance. A racing writer
// must recheck generation against the winning policy before retrying.
func (s *Slot) Apply(p Policy) error {
	if !p.valid() {
		return ErrInvalid
	}
	for {
		prior := s.current.Load()
		if prior != nil && p.Generation <= prior.Generation {
			return ErrStale
		}
		if s.current.CompareAndSwap(prior, &p) {
			return nil
		}
	}
}

// Snapshot pins one immutable policy until the last referencing call ends.
// The zero snapshot is equivalent to Pin on an uninitialized slot.
type Snapshot struct {
	current *Policy
}

func (s *Slot) Pin() Snapshot {
	return Snapshot{current: s.current.Load()}
}

func (s Snapshot) State() Policy {
	if s.current == nil {
		return Policy{Mode: Off, Prefix: "-"}
	}
	return *s.current
}

// Outcome intentionally contains no caller data or return value.
type Outcome struct {
	Generation uint32
	Mode       Mode
	Decision   Decision
}

// Decide measures the byte length of the UTF-8 label and matches case exactly.
func (s Snapshot) Decide(label string) Outcome {
	p := s.State()
	result := Outcome{Generation: p.Generation, Mode: p.Mode, Decision: Pass}
	if p.Mode != Off && (len(label) > p.Limit || strings.HasPrefix(label, p.Prefix)) {
		if p.Mode == Observe {
			result.Decision = WouldBlock
		} else {
			result.Decision = Blocked
		}
	}
	return result
}

// Call runs the original once or refuses before calling it. Returned errors
// and panics from the original are never translated into guard refusals.
func Call[T any](s Snapshot, label string, original func() (T, error)) (T, Outcome, error) {
	result := s.Decide(label)
	if result.Decision == Blocked {
		var zero T
		return zero, result, ErrBlocked
	}
	value, err := original()
	return value, result, err
}
