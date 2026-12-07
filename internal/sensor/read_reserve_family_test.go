package sensor

import "testing"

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
