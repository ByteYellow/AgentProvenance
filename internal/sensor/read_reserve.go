package sensor

const (
	readReserveInitial      = 32
	readReserveMaxProcesses = 1024
)

type readProcess struct {
	pid   uint32
	birth uint64
}

// One zero-value reserve per balanced capture and stream. A missing lookup
// verifies a parent directory, but is not itself a directory read.
type readReserve struct {
	dirCount, dirBytes uint64
	kept               map[readProcess]uint8
	families           map[readProcess]familyUsage
}

type familyUsage struct {
	first        readProcess
	shared, late bool
	count, bytes uint64
}

// admit is the final check after privacy, hard limits and any spread policy.
// Pass the validated stream limits and totals before this record. A successful
// call commits the reservation; the caller must retain the record.
func (r *readReserve) admit(pid uint32, birth uint64, directory bool, usedCount, usedBytes, size, maxCount, maxBytes uint64) (eventDenied, byteDenied bool) {
	return r.admitFamily(readProcess{pid, birth}, readProcess{}, directory, usedCount, usedBytes, size, maxCount, maxBytes)
}

func (r *readReserve) admitFamily(key, parent readProcess, directory bool, usedCount, usedBytes, size, maxCount, maxBytes uint64) (eventDenied, byteDenied bool) {
	// Leave small budgets alone unless an eighth holds 32 slots and 32 KiB.
	if maxCount < 8*readReserveInitial || maxBytes < 256<<10 {
		return false, false
	}

	// Count the first 32 admissions across the entire stream, not just its
	// tail. Never evict a generation: rotating PIDs must not refresh its quota.
	n, known := r.kept[key]
	initial := key.pid != 0 && key.birth != 0 && n < readReserveInitial && (known || len(r.kept) < readReserveMaxProcesses)
	// Repeated directory walks by sibling workers must not fill the whole
	// directory allowance before a later job starts. Parentage affects only
	// admission. It never assigns an event to a tool call.
	sharedCount, sharedBytes := maxCount*7/8, maxBytes*7/8
	tracked := parent.pid != 0 && parent.pid != key.pid && parent.birth != 0 && parent.birth < key.birth
	var group familyUsage
	if tracked {
		var found bool
		group, found = r.families[parent]
		if !found {
			tracked = len(r.families) < readReserveMaxProcesses
			group.late = usedCount >= sharedCount || usedBytes+size > sharedBytes
		}
		if directory && group.first.pid == 0 {
			group.first = key
		} else if directory && !group.shared && group.first != key {
			group.shared = true
			r.families[parent] = group
		}
		// Families first seen in the reserve share its first half, at
		// most a quarter per parent. The last half remains prefix-only.
		if tracked && group.late && known && group.count < maxCount/32 && group.bytes+size <= maxBytes/32 {
			sharedCount, sharedBytes = maxCount*15/16, maxBytes*15/16
		}
	}
	sibling := directory && group.shared

	// Charge only directories to the 3/4 ceiling. As with the hard checks,
	// report just one denial reason, with record count taking precedence.
	if (directory && r.dirCount >= maxCount*3/4) || (sibling && group.count >= maxCount/2) || (!initial && usedCount >= sharedCount) {
		return true, false
	}
	if (directory && r.dirBytes+size > maxBytes*3/4) || (sibling && group.bytes+size > maxBytes/2) || (!initial && usedBytes+size > sharedBytes) {
		return false, true
	}

	if directory {
		r.dirCount++
		r.dirBytes += size
	}
	if tracked {
		if r.families == nil {
			r.families = make(map[readProcess]familyUsage)
		}
		// Early families share a directory quota; late ones share all reads.
		if directory || group.late {
			group.count++
			group.bytes += size
		}
		r.families[parent] = group
	}
	if initial {
		if r.kept == nil {
			r.kept = make(map[readProcess]uint8)
		}
		r.kept[key] = n + 1
	}
	return false, false
}
