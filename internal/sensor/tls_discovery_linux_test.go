//go:build linux && (amd64 || arm64)

package sensor

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTLSClassifierRegularDefinitions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func([]byte)
		want   string
	}{
		{"defined", nil, "openssl"},
		{"undefined", func(b []byte) { binary.LittleEndian.PutUint16(b[0x2000+24+6:], 0) }, ""},
		{"object", func(b []byte) { b[0x2000+24+4] = byte(elf.STT_OBJECT) }, ""},
		{"prefix only", func(b []byte) { b[0x2100+10] = 'r' }, ""},
		{"invalid name", func(b []byte) { binary.LittleEndian.PutUint32(b[0x2000+24:], 0xffffffff) }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := dynamicTLSFixture(t, func(b []byte) {
				binary.LittleEndian.PutUint32(b[128+2*64+4:], uint32(elf.SHT_SYMTAB))
				binary.LittleEndian.PutUint64(b[128+4*64+32:], 0)
				if tc.change != nil {
					tc.change(b)
				}
			})
			f, err := elf.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			symbols, err := f.Symbols()
			kind, ok := regularTLSKind(f)
			if err != nil || !ok || kind != tc.want || kind != tlsSymbolKind(symbols) || classifyTLSExecutable(path).kind != tc.want {
				t.Fatalf("classification: %q, err=%v", kind, err)
			}
		})
	}
}

func BenchmarkClassifyTLSExecutable(b *testing.B) {
	exe, err := os.Executable()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		classifyTLSExecutable(exe)
	}
}

func fakeTLSProcess(t *testing.T, root, pid, source string) string {
	t.Helper()
	lib := filepath.Join(root, pid, "root/usr/lib/libssl.so.3")
	if err := os.MkdirAll(filepath.Dir(lib), 0755); err != nil {
		t.Fatal(err)
	}
	if source == "" {
		if err := os.WriteFile(lib, []byte("fixture"), 0644); err != nil {
			t.Fatal(err)
		}
	} else if err := os.Link(source, lib); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, pid, "mountinfo"), []byte("1 0 8:1 / / rw - ext4 /dev/root rw\n"), 0644); err != nil {
		t.Fatal(err)
	}
	maps := "1000-2000 r-xp 00000000 08:01 1 /usr/lib/libssl.so.3\n2000-3000 rw-p 00001000 08:01 1 /usr/lib/libssl.so.3\n"
	if err := os.WriteFile(filepath.Join(root, pid, "maps"), []byte(maps), 0644); err != nil {
		t.Fatal(err)
	}
	return lib
}

func writeTLSProcIdentity(t *testing.T, root, pid, ticks string) {
	t.Helper()
	fields := append([]string{"S"}, strings.Fields(strings.Repeat("0 ", 18))...)
	fields = append(fields, ticks)
	if err := os.WriteFile(filepath.Join(root, pid, "stat"), []byte(pid+" (fixture with ) spaces) "+strings.Join(fields, " ")), 0600); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(root, pid, "exe")
	if _, err := os.Stat(exe); os.IsNotExist(err) {
		if err := os.WriteFile(exe, []byte("fixture executable"), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTLSProcessScannerTargetsPIDWithoutAdvancingSweep(t *testing.T) {
	root := t.TempDir()
	for i := 100; i < 120; i++ {
		pid := fmt.Sprint(i)
		fakeTLSProcess(t, root, pid, "")
		writeTLSProcIdentity(t, root, pid, "123")
	}
	s := newTLSProcessScanner(root, 1, 8)
	defer s.close()
	targets, _, identity, err := s.scanPID(119, tlsProcessIdentity{})
	if err != nil || len(targets) != 1 || identity.ticks != "123" || s.stats.ProcessesScanned != 0 || len(s.seen) != 0 {
		t.Fatalf("targeted scan: targets=%v id=%+v err=%v sweep=%+v", targets, identity, err, s.stats)
	}
	for _, target := range targets {
		if !strings.Contains(target.Path, "/119/root/") || strings.Contains(target.Path, "/proc/self/fd/") {
			t.Fatalf("temporary proc descriptor escaped: %+v", target)
		}
	}
	writeTLSProcIdentity(t, root, "119", "124")
	targets, _, _, err = s.scanPID(119, identity)
	if !errors.Is(err, errTLSProcessChanged) || len(targets) != 0 {
		t.Fatalf("reused PID accepted: targets=%v err=%v", targets, err)
	}
	if _, _, _, err = s.scanPID(999, tlsProcessIdentity{}); !os.IsNotExist(err) {
		t.Fatalf("exited process: %v", err)
	}
}

func TestTLSProcessScannerDetectsExecBetweenRetries(t *testing.T) {
	root := t.TempDir()
	fakeTLSProcess(t, root, "101", "")
	writeTLSProcIdentity(t, root, "101", "123")
	s := newTLSProcessScanner(root, 1, 8)
	_, _, identity, err := s.scanPID(101, tlsProcessIdentity{})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "101", "exe")
	if err := os.WriteFile(path+".next", []byte("next executable"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".next", path); err != nil {
		t.Fatal(err)
	}
	if targets, _, _, err := s.scanPID(101, identity); !errors.Is(err, errTLSProcessChanged) || len(targets) != 0 {
		t.Fatalf("new image reused pending discovery: %v %v", targets, err)
	}
}

func TestTLSTrackerReusesIdleInodesWithinExistingBudget(t *testing.T) {
	var links []*countingTLSLink
	tracker := newTLSTracker(1, func(target tlsTarget, _ map[string]bool) *tlsAttachment {
		l := &countingTLSLink{}
		links = append(links, l)
		return &tlsAttachment{target: target, links: []tlsLink{l}, probes: []ProbeCapability{{Name: "SSL_write", Status: "attached"}}}
	})
	defer tracker.close()
	tracker.retainFor = 30 * time.Second
	now := time.Now()
	first := map[string]tlsTarget{"one": {Key: "one", Path: "/first"}}
	tracker.reconcile(first, true, now)
	tracker.reconcile(nil, true, now.Add(time.Second))
	tracker.reconcile(first, false, now.Add(2*time.Second))
	if len(links) != 1 || links[0].closed != 0 {
		t.Fatal("warm inode was detached or attached twice")
	}
	tracker.reconcile(nil, true, now.Add(3*time.Second))
	tracker.reconcile(map[string]tlsTarget{"two": {Key: "two", Path: "/second"}}, false, now.Add(4*time.Second))
	if len(tracker.entries) != 1 || tracker.entries["two"] == nil || links[0].closed != 1 {
		t.Fatal("idle cache blocked new work or exceeded target budget")
	}
	tracker.reconcile(nil, true, now.Add(time.Minute))
	if len(tracker.entries) != 0 || links[1].closed != 1 {
		t.Fatal("idle cache never expired")
	}
}

func completeTLSScan(t *testing.T, s *tlsProcessScanner) (map[string]tlsTarget, TLSDiscoveryReport) {
	t.Helper()
	for i := 0; i < 100; i++ {
		targets, stats := s.scan()
		if stats.ScanComplete {
			return targets, stats
		}
	}
	t.Fatal("bounded scanner never completed its sweep")
	return nil, TLSDiscoveryReport{}
}

func TestTLSProcessScannerUsesContainerRootsAndDeduplicatesInodes(t *testing.T) {
	root := t.TempDir()
	first := fakeTLSProcess(t, root, "101", "")
	fakeTLSProcess(t, root, "102", first)
	s := newTLSProcessScanner(root, 1, 8)
	defer s.close()
	targets, stats := completeTLSScan(t, s)
	if len(targets) != 1 || stats.ProcessesScanned != 2 {
		t.Fatalf("targets=%v stats=%+v", targets, stats)
	}
	for _, target := range targets {
		if target.Kind != "openssl" {
			t.Fatalf("target=%+v", target)
		}
	}
	if err := os.RemoveAll(filepath.Join(root, "101")); err != nil {
		t.Fatal(err)
	}
	targets, stats = completeTLSScan(t, s)
	if len(targets) != 1 || stats.ProcessesScanned != 1 {
		t.Fatalf("live duplicate was lost: %v %+v", targets, stats)
	}
}

func TestTLSProcessScannerBoundsTargetsAndRevisitsLaterPIDs(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 5; i++ {
		fakeTLSProcess(t, root, fmt.Sprint(100+i), "")
	}
	s := newTLSProcessScanner(root, 1, 2)
	defer s.close()
	_, first := s.scan()
	if first.ProcessesScanned > 1 || first.ScanComplete {
		t.Fatalf("scan budget not honored: %+v", first)
	}
	targets, stats := completeTLSScan(t, s)
	if stats.ProcessesScanned != 5 || len(targets) != 2 || stats.SkippedTargets != 3 {
		t.Fatalf("bounded sweep: targets=%d stats=%+v", len(targets), stats)
	}
}

func TestTLSFileIdentityChangesAfterAtomicReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tls")
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	before, err := tlsFileIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".new", []byte("new"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	after, err := tlsFileIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	if before == after {
		t.Fatal("replacement reused the old attachment identity")
	}
}

type countingTLSLink struct{ closed int }

func (l *countingTLSLink) Close() error { l.closed++; return nil }

func TestTLSTrackerReleasesDepartedTargetsAndDoesNotDuplicateActiveProbe(t *testing.T) {
	var created []*countingTLSLink
	attach := func(target tlsTarget, skip map[string]bool) *tlsAttachment {
		if skip["SSL_write"] {
			t.Fatal("successful target should not be reattached")
		}
		l := &countingTLSLink{}
		created = append(created, l)
		return &tlsAttachment{target: target, links: []tlsLink{l}, lastAttempt: time.Now(), probes: []ProbeCapability{{Name: "SSL_write", Status: "attached"}}}
	}
	tracker := newTLSTracker(2, attach)
	one := tlsTarget{Key: "inode1", Path: "/proc/1/root/libssl", Kind: "openssl"}
	tracker.reconcile(map[string]tlsTarget{one.Key: one}, true, time.Now())
	one.Path = "/proc/2/root/libssl"
	tracker.reconcile(map[string]tlsTarget{one.Key: one}, true, time.Now().Add(time.Hour))
	if len(created) != 1 {
		t.Fatalf("duplicate inode attachment: %d", len(created))
	}
	tracker.reconcile(nil, false, time.Now())
	if created[0].closed != 0 {
		t.Fatal("partial sweep detached an unseen live target")
	}
	two := tlsTarget{Key: "inode2", Path: "/proc/3/root/libssl", Kind: "openssl"}
	tracker.reconcile(map[string]tlsTarget{two.Key: two}, true, time.Now())
	if created[0].closed != 1 || len(tracker.entries) != 1 || len(created) != 2 {
		t.Fatalf("stale attachment survived: %+v", tracker.entries)
	}
	tracker.close()
	if created[1].closed != 1 {
		t.Fatal("shutdown leaked a TLS link")
	}
}

func TestTLSTrackerRetriesOnlyFailedProbes(t *testing.T) {
	calls := 0
	tracker := newTLSTracker(1, func(target tlsTarget, skip map[string]bool) *tlsAttachment {
		calls++
		if calls == 1 {
			return &tlsAttachment{target: target, lastAttempt: time.Now().Add(-time.Hour), probes: []ProbeCapability{{Name: "SSL_write", Status: "attached"}, {Name: "SSL_read", Status: "failed"}}}
		}
		if !skip["SSL_write"] || skip["SSL_read"] {
			t.Fatalf("retry would duplicate active probe: %v", skip)
		}
		return &tlsAttachment{target: target, probes: []ProbeCapability{{Name: "SSL_read", Status: "attached"}}}
	})
	target := tlsTarget{Key: "file", Path: "fixture"}
	observed := map[string]tlsTarget{target.Key: target}
	tracker.reconcile(observed, true, time.Now())
	tracker.reconcile(observed, true, time.Now())
	tracker.reconcile(observed, true, time.Now().Add(time.Hour))
	if calls != 2 {
		t.Fatalf("retry count=%d", calls)
	}
}

func TestTLSTrackerKeepsExplicitTargetsAndBoundsResources(t *testing.T) {
	tracker := newTLSTracker(1, func(target tlsTarget, _ map[string]bool) *tlsAttachment {
		return &tlsAttachment{target: target, probes: []ProbeCapability{{Name: "test", Status: "attached"}}}
	})
	target := tlsTarget{Key: "z", Path: "explicit"}
	tracker.pinned[target.Key] = target
	if skipped := tracker.reconcile(map[string]tlsTarget{"b": {Key: "b"}}, true, time.Now()); skipped != 1 {
		t.Fatalf("skipped=%d", skipped)
	}
	tracker.reconcile(nil, true, time.Now())
	if len(tracker.entries) != 1 || tracker.entries["z"] == nil {
		t.Fatalf("explicit attachment lost: %v", tracker.entries)
	}
}
