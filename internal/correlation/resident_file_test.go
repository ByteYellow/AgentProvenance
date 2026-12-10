package correlation

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Deliberately synthetic parser inputs. The independent live trace is produced
// by scripts/capture_resident_file.py, not by this fixture.
func fileTraceFixture() linuxPipeTrace {
	req := traceSHA([]byte("a request"))
	return linuxPipeTrace{Schema: ResidentFileRule, Run: "run", Boot: "00000000-2222-3333-4444-000000000000",
		ParentStat: "41 (worker name) S " + strings.Repeat("0 ", 18) + "123 0", Child: 42, At: "2026-12-09T01:02:03Z",
		Pipe:   "pipe2([3<pipe:[99]>, 4<pipe:[99]>], O_DIRECT|O_CLOEXEC) = 0",
		Fork:   "clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x1010) = 42",
		Writes: []string{fmt.Sprintf("write(4<pipe:[99]>, %q, 64) = 64", req)},
		Trace: []string{"set_robust_list(0x1000, 24) = 0", "close(4<pipe:[99]>) = 0",
			fmt.Sprintf("read(3<pipe:[99]>, %q, 512) = 64", req),
			`openat(AT_FDCWD</tmp>, "/tmp/new", O_WRONLY|O_CREAT|O_EXCL, 0600) = 4</tmp/new>`,
			`write(4</tmp/new>, "ok\n", 3) = 3`, "close(4</tmp/new>) = 0", "exit_group(0) = ?", "+++ exited with 0 +++"},
		FileSHA: traceSHA([]byte("ok\n"))}
}

func TestResidentFileTraceIsClosedOverHandoffAndEffect(t *testing.T) {
	encode := func(x linuxPipeTrace) []byte {
		b, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	f, err := ParseResidentFile(encode(fileTraceFixture()), "run")
	if err != nil || f.Path != "/tmp/new" || f.Child != 42 || f.Pipe != "99" || f.Bytes != 3 || f.FD != 4 || len(f.Requests) != 1 {
		t.Fatal(f, err)
	}
	for name, mutate := range map[string]func(*linuxPipeTrace){
		"wrong run":    func(x *linuxPipeTrace) { x.Run = "foreign" },
		"wrong child":  func(x *linuxPipeTrace) { x.Child++ },
		"same pid":     func(x *linuxPipeTrace) { x.Child = 41 },
		"wrong flags":  func(x *linuxPipeTrace) { x.Fork = strings.Replace(x.Fork, "SIGCHLD", "CLONE_VM|SIGCHLD", 1) },
		"wrong writer": func(x *linuxPipeTrace) { x.Writes[0] = strings.Replace(x.Writes[0], "[99]", "[100]", 1) },
		"wrong packet": func(x *linuxPipeTrace) {
			x.Trace[2] = strings.Replace(x.Trace[2], traceSHA([]byte("a request")), traceSHA([]byte("other")), 1)
		},
		"extra syscall": func(x *linuxPipeTrace) { x.Trace = append([]string{"read(0, \"x\", 1) = 1"}, x.Trace...) },
		"no dispatch":   func(x *linuxPipeTrace) { x.Writes = nil; x.Trace = append(x.Trace[:2], x.Trace[3:]...) },
		"duplicate request": func(x *linuxPipeTrace) {
			x.Writes = append(x.Writes, x.Writes[0])
			x.Trace = append(x.Trace[:2], append([]string{x.Trace[2]}, x.Trace[2:]...)...)
		},
		"short write": func(x *linuxPipeTrace) { x.Trace[4] = strings.Replace(x.Trace[4], "= 3", "= 2", 1) },
		"wrong fd":    func(x *linuxPipeTrace) { x.Trace[4] = strings.Replace(x.Trace[4], "4<", "5<", 1) },
		"wrong path":  func(x *linuxPipeTrace) { x.Trace[3] = strings.Replace(x.Trace[3], "/tmp/new>", "/tmp/other>", 1) },
		"wrong bytes": func(x *linuxPipeTrace) { x.FileSHA = traceSHA([]byte("other")) },
		"truncated":   func(x *linuxPipeTrace) { x.Trace = x.Trace[:len(x.Trace)-1] },
		"failure":     func(x *linuxPipeTrace) { x.Trace[len(x.Trace)-1] = "+++ exited with 1 +++" },
	} {
		t.Run(name, func(t *testing.T) {
			x := fileTraceFixture()
			mutate(&x)
			if _, err := ParseResidentFile(encode(x), "run"); err == nil {
				t.Fatal("accepted inconsistent witness")
			}
		})
	}
}
