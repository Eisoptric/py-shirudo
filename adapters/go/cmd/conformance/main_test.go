package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestProtocol(t *testing.T) {
	transcript := []struct{ request, reply string }{
		{"STATE", "STATE 0 off"}, {"CALL hello", "RESULT 0 pass 1"},
		{"APPLY 1 observe 3 A", "OK 1"}, {"BEGIN a2 AB", "PIN 1"},
		{"BEGIN a2 hi", "ERROR"}, {"BEGIN x_2 word", "ERROR"},
		{"BEGIN " + strings.Repeat("x", 33) + " word", "ERROR"},
		{"APPLY 2 enforce 3 B", "OK 2"}, {"CALL AB", "RESULT 2 pass 1"},
		{"CALL B", "RESULT 2 blocked 0"}, {"CALL 貓", "RESULT 2 pass 1"},
		{"CALL 貓咪", "RESULT 2 blocked 0"}, {"END a2", "RESULT 1 would_block 1"},
		{"END a2", "ERROR"}, {"APPLY 2 off 0 -", "ERROR"},
		{"APPLY 03 off 0 -", "ERROR"}, {"APPLY +3 off 0 -", "ERROR"},
		{"APPLY 3 off 00 -", "ERROR"}, {"APPLY 3 enforce 3 -", "ERROR"},
		{"APPLY 3 off 0 - ", "ERROR"}, {"CALL \xff", "ERROR"}, {"CALL one\ttwo", "ERROR"},
		{"CALL one\u00a0two", "ERROR"}, {"CALL  two", "ERROR"}, {" CALL x", "ERROR"},
		{"", "ERROR"}, {"QUIT now", "ERROR"}, {"STATE", "STATE 2 enforce"},
		{"CALL " + strings.Repeat("a", 65537), "RESULT 2 blocked 0"},
		{"APPLY 3 off 0 -", "OK 3"}, {"STATE", "STATE 3 off"},
		{"CALL B", "RESULT 3 pass 1"}, {"QUIT", "BYE"},
	}
	var in, want, got bytes.Buffer
	for _, pair := range transcript {
		in.WriteString(pair.request + "\n")
		want.WriteString(pair.reply + "\n")
	}
	in.WriteString("STATE\n")
	serve(&in, &got)
	if got.String() != want.String() {
		t.Fatalf("got:\n%s\nwant:\n%s", got.String(), want.String())
	}
}
