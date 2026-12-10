//go:build linux && (amd64 || arm64)

package sensor

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestCapturedTimestampPrecedesDrain(t *testing.T) {
	var monotonic unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &monotonic); err != nil {
		t.Fatal(err)
	}
	at, err := time.Parse(time.RFC3339Nano, captureWallSample(sensorbpfSensorEvent{KtimeNs: uint64(monotonic.Nano() - int64(2*time.Second))}).timestamp())
	if err != nil || time.Since(at) < time.Second || time.Since(at) > 3*time.Second {
		t.Fatalf("lost kernel timestamp: %s %v", at, err)
	}
}

func TestEventTimestampSurvivesClockReadPreemption(t *testing.T) {
	for _, delayedRead := range []int{1, 2} {
		t.Run(fmt.Sprintf("monotonic_read_%d", delayedRead), func(t *testing.T) {
			base := time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC)
			elapsed := 10 * time.Second
			reads := 0
			got := eventWallTime(uint64(7*time.Second), func() time.Time { return base.Add(elapsed) }, func() (int64, error) {
				reads++
				if reads == delayedRead {
					elapsed += 8 * time.Millisecond
				}
				return int64(elapsed), nil
			})
			if !got.at.Equal(base.Add(7 * time.Second)) {
				t.Fatalf("scheduler delay shifted the event: got %v want %v", got, base.Add(7*time.Second))
			}
		})
	}
}

func TestEventTimestampMissingClockFallsBackToObservation(t *testing.T) {
	now := time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC)
	for _, ktime := range []uint64{0, uint64(time.Second)} {
		reads := 0
		got := eventWallTime(ktime, func() time.Time { return now }, func() (int64, error) {
			reads++
			return 0, errors.New("clock unavailable")
		})
		ev := map[string]any{}
		got.writeTo(ev)
		if !got.at.Equal(now) || ev["timestamp_source"] != "userspace_observation" || ev["clock_sample_span_ns"] != nil || (ktime == 0 && reads != 0) {
			t.Fatalf("clock fallback: %v reads=%d", got, reads)
		}
	}
}

func TestEventTimestampRejectsBriefAsymmetricPreemption(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	for _, delayBeforeWall := range []bool{false, true} {
		elapsed := 10 * time.Second
		reads := 0
		wall := func() time.Time {
			if reads == 1 && delayBeforeWall {
				elapsed += 48 * time.Microsecond
			}
			return base.Add(elapsed)
		}
		mono := func() (int64, error) {
			reads++
			if reads == 2 && !delayBeforeWall {
				elapsed += 48 * time.Microsecond
			}
			return int64(elapsed), nil
		}
		got := eventWallTime(uint64(time.Second), wall, mono)
		if want := base.Add(time.Second); !got.at.Equal(want) || reads != 4 {
			t.Fatalf("delay before wall=%t: event shifted by %v; mono reads=%d", delayBeforeWall, got.at.Sub(want), reads)
		}
	}
}

func TestEventTimestampReportsNarrowestWideSample(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	samples := []int64{10000, 18000, 20000, 24000, 30000, 35000, 40000, 50000, 60000, 71000}
	reads := 0
	got := eventWallTime(1, func() time.Time { return base.Add(time.Duration(samples[reads-1])) }, func() (int64, error) {
		reads++
		return samples[reads-1], nil
	})
	ev := map[string]any{}
	got.writeTo(ev)
	if reads != 10 || got.span != 4000 || !got.at.Equal(base.Add(-1999*time.Nanosecond)) ||
		ev["timestamp_source"] != "kernel_monotonic_wide_sample" || ev["clock_sample_span_ns"] != got.span {
		t.Fatalf("wrong selected clock sample: reads=%d sample=%+v fields=%v", reads, got, ev)
	}
	ev = map[string]any{}
	wallSample{base, clockSampleTarget}.writeTo(ev)
	if len(ev) != 1 || ev["timestamp"] == nil {
		t.Fatalf("unexpected normal timestamp fields: %v", ev)
	}
}

func TestNormalizedMachineIdentity(t *testing.T) {
	for _, bad := range []string{"", "uninitialized", "host-name", "00000000000000000000000000000000", "0123456789abcdef0123456789abcdeg"} {
		if got := normalizedMachineID(bad); got != "" {
			t.Fatalf("accepted invalid machine identity %q", got)
		}
	}
	if got := normalizedMachineID("0123456789ABCDEF0123456789ABCDEF\n"); got != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("machine identity=%q", got)
	}
}

func TestOpenRetryRetainsObservedFailure(t *testing.T) {
	e := sensorbpfSensorEvent{Kind: eventOpen, Dport: 1, Conn: ^uint64(5)} // -ENXIO
	copy(e.Path[:], "/dev/tty")
	row := normalize(e, newCgroupResolver())
	if row["path"] != "/dev/tty" || row["path_observation"] != "syscall_exit_retry" || row["syscall_result"] != int64(-6) {
		t.Fatalf("retry became a successful write: %+v", row)
	}
}
