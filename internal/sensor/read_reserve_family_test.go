package sensor

import "testing"

func TestLateReadFamily(t *testing.T) {
	t.Run("bytes", func(t *testing.T) { checkFamilyShare(t, 16384, 16<<20) })
	t.Run("events", func(t *testing.T) { checkFamilyShare(t, 8192, 32<<20) })
}

func checkFamilyShare(t *testing.T, events, bytes uint64) {
	const size = 2048
	var r readReserve
	var used uint64
	burst := func(parent, pid uint32, requests int, want uint64, directory bool) {
		t.Helper()
		start := used
		for range requests {
			full, over := r.admitFamily(readProcess{pid, uint64(pid)}, readProcess{parent, uint64(parent)},
				directory, used, used*size, size, events, bytes)
			if !full && !over {
				used++
			}
		}
		if got := used - start; got != want {
			t.Fatalf("family %d, process %d: retained %d, want %d", parent, pid, got, want)
		}
	}
	burst(1, 2, 8192, 7168, false) // Exhaust the shared 14 MiB.
	burst(3, 4, 224, 224, true)
	burst(3, 5, 100, 32, false) // The two children share 512 KiB.
	burst(1, 6, 100, 32, true)  // A sibling of the original reader only gets its prefix.
	burst(7, 8, 512, 224, false)
	burst(9, 10, 100, 32, true) // The last MiB protects new generations.
}

// Identical total ceilings must leave room for later, unrelated families.
// Charge each parent by its birth identity, never by PID alone.
func TestSiblingDirectoryScanCannotStarveNewFamily(t *testing.T) {
	const maxCount, maxBytes = 8192, 8192 << 10
	for _, size := range []uint64{512, 2048} {
		var r readReserve
		var count, used uint64
		admit := func(pid uint32, birth uint64, dir bool) bool {
			key := readProcess{pid, uint64(pid) + birth}
			parent := readProcess{1, birth}
			event, space := r.admitFamily(key, parent, dir, count, used, size, maxCount, maxBytes)
			if event || space {
				return false
			}
			count++
			used += size
			return true
		}
		for pid := uint32(2); pid < 6; pid++ {
			for i := 0; i < 2048; i++ {
				admit(pid, 1, true)
			}
		}
		if admit(2, 1, true) {
			t.Fatal("first sibling resumed past the family limit")
		}
		if count == 0 || count > maxCount/2 || used > maxBytes/2 {
			t.Fatalf("one family held %d rows, %d bytes", count, used)
		}
		for i := 0; i < 256; i++ {
			if !admit(10, 2, true) || !admit(11, 2, false) {
				t.Fatalf("later family starved after %d rows", i)
			}
		}
		for i := 0; i < maxCount; i++ {
			admit(12, 3, true)
		}
		if r.dirCount > maxCount*3/4 || r.dirBytes > maxBytes*3/4 {
			t.Fatal("borrowed the regular-file quarter")
		}
	}
}
