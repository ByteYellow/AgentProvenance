package sensor

import "testing"

func TestReadReserveBurst(t *testing.T) {
	const maxCount, size = 16384, 2048
	for _, tc := range []struct {
		name      string
		directory bool
		maxBytes  uint64
		wantEarly uint64
	}{
		{"directory", true, 16 << 20, 6144},
		{"regular", false, 16 << 20, 7168},
		{"missing", false, 4 << 20, 1792},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The same two bursts, in arrival order. Time is not an input.
			replay := func(reserved bool) (early, late uint64) {
				var r readReserve
				var count, bytes uint64
				keep := func(pid uint32, directory bool) bool {
					if count >= maxCount || bytes+size > tc.maxBytes {
						return false
					}
					if reserved {
						event, space := r.admit(pid, 1, directory, count, bytes, size, maxCount, tc.maxBytes)
						if event || space {
							return false
						}
					}
					count++
					bytes += size
					return true
				}
				for i := uint64(0); i < tc.maxBytes/size; i++ {
					if keep(1, tc.directory) {
						early++
					}
				}
				for i := 0; i < 32; i++ {
					if keep(2, false) {
						late++
					}
				}
				return early, late
			}
			first, last := replay(false)
			early, late := replay(true)
			t.Logf("early/late: first-come=%d/%d reserved=%d/%d", first, last, early, late)
			if first != tc.maxBytes/size || last != 0 || early != tc.wantEarly || late != 32 {
				t.Fatal("unexpected allocation between the two processes")
			}
		})
	}
}

func TestReadReserveDirectoryUsesOwnTotals(t *testing.T) {
	const maxCount, maxBytes = 256, 256 << 10
	for _, tc := range []struct {
		name        string
		size, limit uint64
		wantEvent   bool
	}{
		{"count", 512, 192, true},
		{"bytes", 2048, 96, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var r readReserve
			var count, bytes uint64
			keep := func(directory bool, size uint64) {
				t.Helper()
				if e, b := r.admit(1, 1, directory, count, bytes, size, maxCount, maxBytes); e || b {
					t.Fatalf("early denial at count=%d bytes=%d", count, bytes)
				}
				count++
				bytes += size
			}
			for i := 0; i < 16; i++ {
				keep(false, 1024)
			}
			for i := uint64(0); i < tc.limit; i++ {
				keep(true, tc.size)
			}
			// Even a new process cannot borrow the regular-file quarter.
			e, b := r.admit(2, 2, true, count, bytes, 1, maxCount, maxBytes)
			if e != tc.wantEvent || b == tc.wantEvent || len(r.kept) != 1 || r.dirCount != tc.limit || r.dirBytes != tc.limit*tc.size {
				t.Fatalf("directory limit or accounting: event=%t byte=%t", e, b)
			}
			keep(false, 1024)
		})
	}
}

func TestReadReserveProcessPrefix(t *testing.T) {
	const maxCount, maxBytes = 512, 512 << 10
	for _, tc := range []struct {
		name      string
		size      uint64
		wantEvent bool
	}{
		{"count", 512, true},
		{"bytes", 2048, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var r readReserve
			var count, bytes uint64
			try := func(pid uint32, birth, size uint64, want bool) {
				t.Helper()
				e, b := r.admit(pid, birth, false, count, bytes, size, maxCount, maxBytes)
				if e != (!want && tc.wantEvent) || b != (!want && !tc.wantEvent) {
					t.Fatalf("count=%d bytes=%d: event=%t byte=%t, want admission=%t", count, bytes, e, b, want)
				}
				if want {
					count++
					bytes += size
				}
			}
			// One generation starts just before the protected eighth.
			for count+1 < maxCount*7/8 && bytes+tc.size < maxBytes*7/8 {
				try(1, 10, tc.size, true)
			}
			try(2, 10, tc.size, true)
			try(1, 10, 1, false)
			try(0, 10, 1, false)
			try(2, 0, 1, false)
			for i := 0; i < 31; i++ {
				try(2, 10, 512, true)
			}
			try(2, 10, 512, false)
			try(2, 11, 512, true)
			try(3, 10, 512, true)
		})
	}
}

func TestReadReserveFullLedgerDoesNotRotate(t *testing.T) {
	const maxCount, maxBytes = 4096, 4 << 20
	var r readReserve
	admit := func(pid uint32, count uint64) bool {
		e, b := r.admit(pid, 1, false, count, count*512, 512, maxCount, maxBytes)
		return !e && !b
	}
	const tail = maxCount * 7 / 8
	for i := uint64(0); i < tail; i++ {
		if !admit(uint32(i+1), i) {
			t.Fatal("full ledger blocked shared capacity")
		}
	}
	for i := uint32(0); i < 2*readReserveMaxProcesses; i++ {
		if admit(tail+1+i, tail) {
			t.Fatal("untracked generation used protected capacity")
		}
	}
	for i := uint64(0); i < 31; i++ {
		if !admit(1, tail+i) {
			t.Fatal("rotation evicted an earlier generation")
		}
	}
	if admit(1, tail+31) || len(r.kept) != readReserveMaxProcesses {
		t.Fatal("rotation refreshed a generation or changed the bound")
	}
}

func TestReadReserveCrossingAndStreamIsolation(t *testing.T) {
	const maxCount, maxBytes = 1024, 512 << 10
	const shared = maxBytes * 7 / 8
	const size = shared/32 - 1
	var reads, missing readReserve
	for i := uint64(0); i < 32; i++ {
		if e, b := reads.admit(7, 10, false, i, i*size, size, maxCount, maxBytes); e || b {
			t.Fatal("regular read denied in shared capacity")
		}
		if e, b := missing.admit(0, 0, false, i, i*size, size, maxCount, maxBytes); e || b {
			t.Fatal("unknown identity denied in shared capacity")
		}
	}
	// A 33-byte directory would overshoot the shared budget by one byte.
	if e, b := reads.admit(7, 10, true, 32, shared-32, 33, maxCount, maxBytes); e || !b || reads.dirCount != 0 || reads.dirBytes != 0 {
		t.Fatal("crossing the boundary should only deny bytes, without charging the directory")
	}
	if e, b := reads.admit(7, 10, true, 32, shared-32, 32, maxCount, maxBytes); e || b {
		t.Fatal("exact fit denied")
	}
	if e, b := missing.admit(7, 10, false, 32, shared-32, 33, maxCount, maxBytes); e || b {
		t.Fatal("successful reads consumed the missing lookup prefix")
	}
}

func TestReadReserveSmallBudgetBypass(t *testing.T) {
	for _, limits := range [][2]uint64{{255, 1 << 20}, {1024, (256 << 10) - 1}} {
		var r readReserve
		n, bytes := limits[0], limits[1]
		if e, b := r.admit(0, 0, true, n-1, bytes-1, 1, n, bytes); e || b || r.kept != nil {
			t.Fatal("small budgets should use the original hard limits only")
		}
	}
}
