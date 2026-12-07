package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strings"
	"time"

	"github.com/byteyellow/agentprovenance/internal/codexexec"
)

const maxReceiptPacket = 64 << 10

// Reserve space before creating a worker. A late invalidation must never push
// the already observed launches or the closing digest out of the host packet.
type receiptBudget struct {
	bytes, records int
}

func newReceiptBudget(base observation) receiptBudget {
	base.State = "connection_closed"
	base.Records = codexexec.MaxRecords
	base.RecordsHash = strings.Repeat("0", 64)
	footer, _ := json.Marshal(base)
	return receiptBudget{maxReceiptPacket - len(footer) - 1, codexexec.MaxRecords}
}

func (b *receiptBudget) reserve(r observation) bool {
	r.PID, r.Ticks = math.MaxInt, math.MaxUint64
	r.State = "execution_modified" // longest of the start and invalidation states
	body, err := json.Marshal(r)
	need := 2 * (len(body) + 1)
	if err != nil || b.bytes < need || b.records < 2 {
		return false
	}
	b.bytes -= need
	b.records -= 2
	return true
}

type receiptBuffer struct {
	data bytes.Buffer
	full bool
}

func (b *receiptBuffer) Write(p []byte) (int, error) {
	if !b.full && len(p) <= maxReceiptPacket-b.data.Len() {
		return b.data.Write(p)
	}
	b.full = true
	b.data.Reset()
	return len(p), nil // Observability failure must not interrupt a native command.
}

func acknowledged(c net.Conn, want byte) bool {
	var b [2]byte
	n, err := c.Read(b[:])
	return err == nil && n == 1 && b[0] == want
}

func withHostReceipt(path string, execute func(io.Writer) error) error {
	c, err := net.DialTimeout("unixpacket", path, 3*time.Second)
	if err == nil {
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
	}
	if err != nil || !acknowledged(c, 'R') {
		fmt.Fprintln(os.Stderr, "host receipt unavailable; continuing without registered execution evidence")
		return execute(io.Discard)
	}
	var b receiptBuffer
	if err := execute(&b); err != nil {
		return err
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if !b.full && b.data.Len() != 0 {
		if n, e := c.Write(b.data.Bytes()); e == nil && n == b.data.Len() && acknowledged(c, 'S') {
			return nil
		}
	}
	fmt.Fprintln(os.Stderr, "host receipt was not confirmed; check the operator's receipt directory")
	return nil
}
