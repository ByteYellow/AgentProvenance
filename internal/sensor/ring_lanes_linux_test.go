//go:build linux && (amd64 || arm64)

package sensor

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
)

func TestMergeRetainsLocalOrderAndCancelsPartialMarker(t *testing.T) {
	var s sensorInput
	s.count = 2
	for i := range s.lanes {
		ch := make(chan sensorbpfSensorEvent, 40)
		end := make(chan error, 1)
		s.lanes[i] = sensorLane{events: ch, result: end}
		if i == 0 {
			ch <- sensorbpfSensorEvent{Kind: eventCaptureBoundary, Conn: 1}
		}
		for k := 1; k <= 32; k++ {
			ch <- sensorbpfSensorEvent{Kind: uint32(i + 1), KtimeNs: uint64(i + k*2)}
		}
		ch <- sensorbpfSensorEvent{Kind: eventCaptureBoundary, Conn: 2, KtimeNs: uint64(101 + i)}
		close(ch)
		end <- ringbuf.ErrFlushed
	}
	var n [2]int
	for {
		e, err := s.next()
		if err != nil {
			t.Fatal(err)
		}
		if e.Kind == eventCaptureBoundary {
			if e.Conn != 2 || e.KtimeNs != 101 || n != [2]int{32, 32} || s.late == 0 {
				t.Fatalf("premature seal: %+v %+v", e, n)
			}
			break
		}
		i := int(e.Kind) - 1
		n[i]++
		if e.KtimeNs != uint64(i+n[i]*2) || n[0] > 16 && n[1] == 0 {
			t.Fatalf("lane starvation or reorder %v", n)
		}
	}
	if _, err := s.next(); !errors.Is(err, ringbuf.ErrFlushed) {
		t.Fatal(err)
	}
}

func TestLiveDualRingBoundary(t *testing.T) {
	if os.Getenv("AGENTPROV_TEST_SENSOR_BOUNDARY") != "1" {
		t.Skip("requires BPF permissions")
	}
	var objs sensorbpfObjects
	for _, p := range []**ebpf.Map{&objs.Events, &objs.OrdinaryEvents} {
		m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.RingBuf, MaxEntries: uint32(os.Getpagesize())})
		if err != nil {
			t.Fatal(err)
		}
		*p = m
		defer m.Close()
	}
	s, err := newSensorInput(&objs, true, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.stop()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.lanes[0].marker.inject(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.inject(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if err := s.flush(); err != nil {
		t.Fatal(err)
	}
	e, err := s.next()
	if err != nil || e.Conn != 2 || s.fence[1].Conn != 2 {
		t.Fatalf("missing second marker: %d %v", e.Conn, err)
	}
	if _, err = s.next(); !errors.Is(err, ringbuf.ErrFlushed) {
		t.Fatal(err)
	}
}

func TestRepeatAggregationSeparatesIdentities(t *testing.T) {
	s := workspaceReadCapture{config: WorkspaceReadOptions{Profile: WorkspaceAggregate}}
	k := repeatKey{path: "config.json", birth: 1, thread: 2, number: 56, result: 3}
	s.retained(k, 100, 55)
	if !s.repeated(k, 200) || !s.repeated(k, 250) || s.collapsed != 2 || s.groups != 1 || s.repeated(k, 99) || s.repeated(k, 100+uint64(100*time.Millisecond)) {
		t.Fatal("invalid window")
	}
	k.birth++
	if s.repeated(k, 200) {
		t.Fatal("merged across process lifetime")
	}
}
