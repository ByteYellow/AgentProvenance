package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/codexexec"
)

func TestConnectionReservesEveryPossibleVetoAndFooter(t *testing.T) {
	base := observation{Schema: codexexec.Schema, PIDNamespace: "pid:[4294967295]", Boot: strings.Repeat("a", 36),
		Binary: strings.Repeat("b", 64), Connection: "AAAAAAAAAAAAAAAAAAAAAA"}
	r := base
	r.Handle = "2147483647-1f86cb11-dc07-49d6-b703-84d4bc56c405"
	r.Terminal = "2147483647"
	r.PID, r.Ticks = math.MaxInt, math.MaxUint64
	r.Shell = &codexexec.ShellLaunch{Program: "/usr/bin/bash", Mode: "-lc"}
	r.Marker = r.ExpectedMarker()
	b := newReceiptBudget(base)
	var packet bytes.Buffer
	enc := json.NewEncoder(&packet)
	n := 0
	for b.reserve(r) {
		for _, state := range []string{"start_unconfirmed", "execution_modified"} {
			r.State = state
			if err := enc.Encode(r); err != nil {
				t.Fatal(err)
			}
			n++
		}
	}
	base.State, base.Records, base.RecordsHash = "connection_closed", n, strings.Repeat("0", 64)
	if err := enc.Encode(base); err != nil || n <= 32 || n > codexexec.MaxRecords || packet.Len() > maxReceiptPacket {
		t.Fatalf("records=%d bytes=%d error=%v", n, packet.Len(), err)
	}
}

func TestReceiptSinkDoesNotStopNativeExecution(t *testing.T) {
	want := errors.New("native command error")
	n := 0
	got := withHostReceipt("/no-such-agentprov-socket", func(w io.Writer) error { n++; _, _ = w.Write([]byte("test")); return want })
	if n != 1 || !errors.Is(got, want) {
		t.Fatalf("executions=%d error=%v", n, got)
	}
	b := new(receiptBuffer)
	p := bytes.Repeat([]byte{'x'}, maxReceiptPacket)
	b.Write(p)
	if b.full || b.data.Len() != len(p) {
		t.Fatal("valid packet dropped")
	}
	b.Write([]byte("next"))
	b.Write([]byte("after overflow"))
	if !b.full || b.data.Len() != 0 {
		t.Fatal("partial evidence retained after overflow")
	}
}
