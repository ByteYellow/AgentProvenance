//go:build linux && (amd64 || arm64)

package sensor

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
)

func decodeSensorEvent(data []byte) (e sensorbpfSensorEvent, err error) {
	if len(data) != sensorEventBytes {
		return e, fmt.Errorf("invalid sensor record size %d, expected %d", len(data), sensorEventBytes)
	}
	e.Kind = binary.LittleEndian.Uint32(data[0:4])
	e.Pid = binary.LittleEndian.Uint32(data[4:8])
	e.Tid = binary.LittleEndian.Uint32(data[8:12])
	e.Ppid = binary.LittleEndian.Uint32(data[12:16])
	e.CgroupId = binary.LittleEndian.Uint64(data[16:24])
	e.KtimeNs = binary.LittleEndian.Uint64(data[24:32])
	e.ProcessStartNs = binary.LittleEndian.Uint64(data[32:40])
	e.ParentStartNs = binary.LittleEndian.Uint64(data[40:48])
	e.ThreadStartNs = binary.LittleEndian.Uint64(data[48:56])
	e.SyscallStartNs = binary.LittleEndian.Uint64(data[56:64])
	e.SyscallNr = int64(binary.LittleEndian.Uint64(data[64:72]))
	e.SyscallResult = int64(binary.LittleEndian.Uint64(data[72:80]))
	e.SyscallKind = binary.LittleEndian.Uint32(data[80:84])
	e.RawExitStatus = binary.LittleEndian.Uint32(data[84:88])
	e.Conn = binary.LittleEndian.Uint64(data[88:96])
	e.ConnEpoch = binary.LittleEndian.Uint64(data[96:104])
	e.TlsStream = binary.LittleEndian.Uint64(data[104:112])
	e.TlsCall = binary.LittleEndian.Uint64(data[112:120])
	e.TlsOffset = binary.LittleEndian.Uint32(data[120:124])
	e.Daddr = binary.LittleEndian.Uint32(data[124:128])
	e.Dport = binary.LittleEndian.Uint16(data[128:130])
	e.ExitCode = int32(binary.LittleEndian.Uint32(data[132:136]))
	copy(e.Comm[:], data[136:152])
	copy(e.Path[:], data[152:408])
	copy(e.Args[:], data[408:920])
	e.OpFlags = binary.LittleEndian.Uint64(data[920:928])
	e.OpenResolve = binary.LittleEndian.Uint64(data[928:936])
	e.Dirfd = int32(binary.LittleEndian.Uint32(data[936:940]))
	e.ScopeId = binary.LittleEndian.Uint32(data[940:944])
	copy(e.Addr6[:], data[944:960])
	e.Family = binary.LittleEndian.Uint16(data[960:962])
	return e, nil
}

// There is one producer and one consumer, preserving TLS chunk and syscall
// order. ReadInto reuses the sample allocation; queued structs own their bytes.
func readSensorEvents(rd *ringbuf.Reader, capacity int) (<-chan sensorbpfSensorEvent, <-chan error, func()) {
	records := make(chan sensorbpfSensorEvent, capacity)
	result := make(chan error, 1)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(records)
		var sample ringbuf.Record
		for {
			if err := rd.ReadInto(&sample); err != nil {
				result <- err
				return
			}
			e, err := decodeSensorEvent(sample.RawSample)
			if err != nil {
				result <- err
				return
			}
			select {
			case records <- e:
			case <-stop:
				result <- ringbuf.ErrClosed
				return
			}
		}
	}()
	return records, result, func() { close(stop); _ = rd.Close(); <-done }
}

// Each lane has its own kernel reservation space and bounded FIFO. A marker
// commits only after both FIFO prefixes have been consumed, even after a
// canceled injection left an unmatched marker in one lane.
type sensorLane struct {
	reader *ringbuf.Reader
	events <-chan sensorbpfSensorEvent
	result <-chan error
	stop   func()
	marker *kernelCheckpointer
	peak   int
}

type sensorInput struct {
	batchDeadline   <-chan time.Time
	lanes           [2]sensorLane
	count, hotBurst int
	fence           [2]sensorbpfSensorEvent
	watermark, late uint64
}

func newSensorInput(objs *sensorbpfObjects, split, mark bool) (*sensorInput, error) {
	maps := []*ebpf.Map{objs.Events}
	if split {
		maps = append(maps, objs.OrdinaryEvents)
	}
	s := &sensorInput{count: len(maps)}
	for i, m := range maps {
		l := &s.lanes[i]
		var err error
		if l.reader, err = ringbuf.NewReader(m); err != nil {
			s.stop()
			return nil, err
		}
		l.events, l.result, l.stop = readSensorEvents(l.reader, sensorQueueCapacity/s.count)
		if mark {
			if l.marker, err = newKernelCheckpointer(m); err != nil {
				s.stop()
				return nil, err
			}
		}
	}
	return s, nil
}

func (s *sensorInput) closeReaders() {
	for i := 0; i < s.count; i++ {
		_ = s.lanes[i].reader.Close()
	}
}

func (s *sensorInput) flush() error {
	var err error
	for i := 0; i < s.count; i++ {
		err = errors.Join(err, s.lanes[i].reader.Flush())
	}
	return err
}

func (s *sensorInput) stop() {
	for i := range s.lanes {
		l := &s.lanes[i]
		if l.stop != nil {
			l.stop()
		}
		if l.marker != nil {
			l.marker.close()
		}
	}
}

func (s *sensorInput) inject(ctx context.Context, seq uint64) error {
	for i := 0; i < s.count; i++ {
		if err := s.lanes[i].marker.inject(ctx, seq); err != nil {
			return err
		}
	}
	return nil
}

func (s *sensorInput) markerReady(i int, e sensorbpfSensorEvent) bool {
	s.fence[i] = e
	return s.count == 1 || s.fence[0].Conn == s.fence[1].Conn
}

func (s *sensorInput) receive() (int, sensorbpfSensorEvent, bool) {
	a, b := s.lanes[0].events, s.lanes[1].events
	if b == nil && s.batchDeadline == nil {
		e, ok := <-a
		return 0, e, ok
	}
	if s.batchDeadline != nil {
		select {
		case <-s.batchDeadline:
			return -1, sensorbpfSensorEvent{}, false
		default:
		}
	}
	// Favor protected events, but service an available read at least once
	// per sixteen protected records. Capture time stays independent of order.
	if s.hotBurst >= 16 {
		select {
		case e, ok := <-b:
			return 1, e, ok
		default:
		}
	} else {
		select {
		case e, ok := <-a:
			return 0, e, ok
		default:
		}
	}
	select {
	case e, ok := <-a:
		return 0, e, ok
	case e, ok := <-b:
		return 1, e, ok
	case <-s.batchDeadline:
		return -1, sensorbpfSensorEvent{}, false
	}
}

var errBatchDue = errors.New("ordinary read batch due")

func (s *sensorInput) next() (sensorbpfSensorEvent, error) {
	for {
		i, e, ok := s.receive()
		if i < 0 {
			s.batchDeadline = nil
			return e, errBatchDue
		}
		l := &s.lanes[i]
		if !ok {
			err := <-l.result
			l.events = nil
			if (errors.Is(err, ringbuf.ErrFlushed) || errors.Is(err, ringbuf.ErrClosed)) && s.lanes[1-i].events != nil {
				continue
			}
			return e, err
		}
		if s.count == 1 {
			return e, nil
		}
		if i == 0 {
			s.hotBurst++
		} else {
			s.hotBurst = 0
		}
		l.peak = max(l.peak, 1+len(l.events))
		if e.Kind == eventCaptureBoundary {
			if !s.markerReady(i, e) {
				continue
			}
			return s.fence[0], nil
		}
		if e.KtimeNs < s.watermark {
			s.late++
		}
		s.watermark = max(s.watermark, e.KtimeNs)
		return e, nil
	}
}
