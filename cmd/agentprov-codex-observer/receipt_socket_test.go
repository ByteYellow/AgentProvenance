package main

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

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
