package guard

import (
	"reflect"
	"sync/atomic"
)

// Method binds one local table of functions with an identical Go signature.
// An entry method calls Pin().Body(...) with its receiver and arguments.
type Method[F any] struct {
	table   []F
	current atomic.Pointer[MethodRevision[F]]
}

type MethodRevision[F any] struct {
	Generation uint32
	Mode       Mode
	Variant    uint32
	Active     uint32
	Body       F
}

func NewMethod[F any](base F, variants ...F) *Method[F] {
	m := &Method[F]{table: append([]F{base}, variants...)}
	if len(variants) > 65535 || reflect.TypeOf((*F)(nil)).Elem().Kind() != reflect.Func {
		panic("invalid method table")
	}
	for _, fn := range m.table {
		if reflect.ValueOf(fn).IsNil() {
			panic("nil method")
		}
	}
	m.current.Store(&MethodRevision[F]{Mode: Off, Body: base})
	return m
}

func (m *Method[F]) Pin() MethodRevision[F] { return *m.current.Load() }

func (m *Method[F]) Apply(generation uint32, mode Mode, variant uint32, previous ...uint32) error {
	if generation == 0 || generation > 2147483647 || variant >= uint32(len(m.table)) ||
		len(previous) > 1 || (len(previous) == 1 && previous[0] >= uint32(len(m.table))) ||
		(mode != Observe && mode != Enforce && mode != Off) || (mode == Off) != (variant == 0) {
		return ErrInvalid
	}
	for {
		old := m.current.Load()
		if generation <= old.Generation {
			return ErrStale
		}
		active := variant
		if mode == Observe {
			active = old.Active
			if len(previous) == 1 {
				active = previous[0]
			}
		}
		next := &MethodRevision[F]{generation, mode, variant, active, m.table[active]}
		if m.current.CompareAndSwap(old, next) {
			return nil
		}
	}
}
