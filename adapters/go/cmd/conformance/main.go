// Command conformance is a local test fixture for R1. It never mutates a service.
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	guard "depend-shirudo.local/adapters/go"
)

type pending struct {
	snapshot guard.Snapshot
	label    string
}

func (p pending) complete() string {
	calls := 0
	_, result, _ := guard.Call(p.snapshot, p.label, func() (string, error) {
		calls++
		return p.label, nil
	})
	return fmt.Sprintf("RESULT %d %s %d", result.Generation, result.Decision, calls)
}

type fixture struct {
	slot  guard.Slot
	pins  map[string]pending
	unit  *guard.Method[func(int) int]
	held  func(int) int
	total func() int
}

func (f *fixture) price() int { return f.unit.Pin().Body(7) }

func number(s string) (uint32, bool) {
	n, err := strconv.ParseUint(s, 10, 31)
	return uint32(n), err == nil && strconv.FormatUint(n, 10) == s
}

func validID(id string) bool {
	if len(id) == 0 || len(id) > 32 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func validLabel(s string) bool {
	return len(s) != 0 && utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsSpace) == -1
}

func (f *fixture) execute(line string) string {
	fields := strings.Split(line, " ")
	switch {
	case (len(fields) == 4 || len(fields) == 5) && fields[0] == "MSET":
		gen, ok := number(fields[1])
		id, valid := number(fields[3])
		var previous []uint32
		if len(fields) == 5 {
			prev, parsed := number(fields[4])
			if !parsed {
				return "ERROR"
			}
			previous = append(previous, prev)
		}
		if ok && valid && f.unit.Apply(gen, guard.Mode(fields[2]), id, previous...) == nil {
			return "OK " + fields[1]
		}
	case line == "MGET":
		return fmt.Sprintf("VALUE %d", f.total())
	case line == "MSTATE":
		p := f.unit.Pin()
		return fmt.Sprintf("METHOD %d %s %d %d", p.Generation, p.Mode, p.Variant, p.Active)
	case line == "MPIN" && f.held == nil:
		p := f.unit.Pin()
		f.held = p.Body
		return fmt.Sprintf("HELD %d", p.Generation)
	case line == "MEND" && f.held != nil:
		old := f.held
		f.held = nil
		return fmt.Sprintf("VALUE %d", old(7))
	case len(fields) == 5 && fields[0] == "APPLY":
		gen, validGen := number(fields[1])
		limit, validLimit := number(fields[3])
		p := guard.Policy{Generation: gen, Mode: guard.Mode(fields[2]), Limit: int(limit), Prefix: fields[4]}
		if validGen && validLimit && f.slot.Apply(p) == nil {
			return "OK " + fields[1]
		}
	case len(fields) == 3 && fields[0] == "BEGIN" && validID(fields[1]) && validLabel(fields[2]):
		if _, exists := f.pins[fields[1]]; !exists {
			call := pending{f.slot.Pin(), fields[2]}
			f.pins[fields[1]] = call
			return fmt.Sprintf("PIN %d", call.snapshot.State().Generation)
		}
	case len(fields) == 2 && fields[0] == "END":
		if call, found := f.pins[fields[1]]; found {
			delete(f.pins, fields[1])
			return call.complete()
		}
	case len(fields) == 2 && fields[0] == "CALL" && validLabel(fields[1]):
		return pending{f.slot.Pin(), fields[1]}.complete()
	case line == "STATE":
		p := f.slot.Pin().State()
		return fmt.Sprintf("STATE %d %s", p.Generation, p.Mode)
	case line == "QUIT":
		return "BYE"
	}
	return "ERROR"
}

func serve(in io.Reader, out io.Writer) {
	f := fixture{pins: make(map[string]pending)}
	f.unit = guard.NewMethod(func(x int) int { return x },
		func(x int) int { return 2 * x }, func(x int) int { return 3 * x })
	f.total = f.price
	input := bufio.NewReader(in)
	for {
		line, err := input.ReadString('\n')
		if len(line) > 0 {
			if strings.HasSuffix(line, "\r\n") {
				line = strings.TrimSuffix(line, "\r\n")
			} else {
				line = strings.TrimSuffix(line, "\n")
			}
			response := f.execute(line)
			if _, e := fmt.Fprintln(out, response); e != nil || response == "BYE" {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func main() {
	serve(os.Stdin, os.Stdout)
}
