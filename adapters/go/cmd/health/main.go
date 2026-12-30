// Container-local M1 health reporting. No listener, dynamic loading or credentials.
// Its parent is the local target agent, which verifies the signed M1 selectors.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	guard "depend-shirudo.local/adapters/go"
)

type Reading struct {
	ProcessTicks uint64 `json:"pid1_start_ticks"`
	Current      uint64 `json:"memory_bytes"`
	Inactive     uint64 `json:"inactive_file_bytes"`
	Limit        uint64 `json:"limit_bytes"`
	Pids         uint64 `json:"processes_and_threads"`
}
type Health struct {
	Reading
	Schema      string `json:"schema"`
	Used        uint64 `json:"used_bytes"`
	BasisPoints uint64 `json:"usage_bp"`
}
type Body = func(Reading) Health

func value(path string) (uint64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
}

func readHealth() (Reading, error) {
	var r Reading
	stat, err := os.ReadFile("/proc/1/stat")
	if err != nil {
		return r, err
	}
	fields := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	if len(fields) < 20 || fields[0] == "Z" {
		return r, fmt.Errorf("no live service")
	}
	r.ProcessTicks, err = strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return r, err
	}
	const root = "/sys/fs/cgroup/"
	if r.Current, err = value(root + "memory.current"); err != nil {
		return r, err
	}
	if r.Limit, err = value(root + "memory.max"); err != nil {
		return r, err
	}
	if r.Pids, err = value(root + "pids.current"); err != nil {
		return r, err
	}
	b, err := os.ReadFile(root + "memory.stat")
	if err != nil {
		return r, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "inactive_file "); ok {
			r.Inactive, err = strconv.ParseUint(v, 10, 64)
			if err != nil {
				return r, err
			}
			if r.Current == 0 || r.Limit == 0 || r.Pids == 0 || r.ProcessTicks == 0 {
				return r, fmt.Errorf("missing metrics")
			}
			return r, nil
		}
	}
	return r, fmt.Errorf("missing inactive_file")
}

func resident(r Reading) Health {
	return Health{r, "cgroup-total-v1", r.Current, r.Current * 10000 / r.Limit}
}

func workingSet(r Reading) Health {
	used := r.Current
	// The two cgroup files can change between reads. Never wrap on subtraction.
	if r.Inactive < used {
		used -= r.Inactive
	} else {
		used = 0
	}
	return Health{r, "working-set-v2", used, used * 10000 / r.Limit}
}

type State struct {
	PID          int        `json:"pid"`
	Generation   uint32     `json:"generation"`
	Variant      uint32     `json:"variant"`
	Active       uint32     `json:"active"`
	Mode         guard.Mode `json:"mode"`
	Calls        uint64     `json:"calls"`
	Faults       uint64     `json:"faults"`
	Incompatible uint64     `json:"would_block"`
	SampleTime   int64      `json:"sample_ms"`
	Report       Health     `json:"report"`
}

func (s *State) sample(m *guard.Method[Body]) {
	p := m.Pin()
	r, err := readHealth()
	if err != nil {
		s.Faults++
		return
	}
	s.Report = p.Body(r)
	s.Calls++
	s.SampleTime = time.Now().UnixMilli()
	if p.Mode == guard.Observe {
		// Both functions are pure. Only one invocation of the actual reporting
		// method per live reading counts; evaluating the candidate adds no call.
		alt := workingSet(r)
		if alt.Reading != r || alt.Used > r.Current || alt.Schema != "working-set-v2" ||
			alt.BasisPoints != alt.Used*10000/r.Limit {
			s.Incompatible++
		}
	}
}

func main() {
	method := guard.NewMethod(resident, workingSet)
	s := State{PID: os.Getpid(), Mode: guard.Off}
	s.sample(method)
	commands := make(chan string)
	go func() {
		defer close(commands)
		input := bufio.NewScanner(os.Stdin)
		input.Buffer(make([]byte, 256), 256)
		for input.Scan() {
			commands <- input.Text()
		}
	}()
	beat := time.NewTicker(2 * time.Second)
	defer beat.Stop()
	out := json.NewEncoder(os.Stdout)
	for {
		select {
		case <-beat.C:
			s.sample(method)
		case line, ok := <-commands:
			if !ok {
				return
			}
			if line != "state" {
				var g, v, prev uint32
				var mode guard.Mode
				n, err := fmt.Sscanf(line, "select %d %s %d %d", &g, &mode, &v, &prev)
				if err != nil || n != 4 || fmt.Sprintf("select %d %s %d %d", g, mode, v, prev) != line ||
					method.Apply(g, mode, v, prev) != nil {
					fmt.Println("{\"error\":\"invalid_revision\"}")
					continue
				}
				p := method.Pin()
				s = State{PID: s.PID, Generation: p.Generation, Mode: p.Mode, Variant: p.Variant, Active: p.Active}
				// A control message is never counted as an observation.
			}
			if out.Encode(s) != nil {
				return
			}
		}
	}
}
