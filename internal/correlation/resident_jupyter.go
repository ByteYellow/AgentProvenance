package correlation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"time"
)

const ResidentJupyterRule = "agentprov.linux_jupyter_write/v1"

type linuxJupyterTrace struct {
	Schema     string   `json:"schema"`
	Run        string   `json:"run"`
	Boot       string   `json:"boot_id"`
	KernelStat string   `json:"kernel_stat"`
	Thread     int      `json:"tid"`
	Trace      []string `json:"trace"`
	FileSHA    string   `json:"file_sha256"`
	At         string   `json:"observed_at"`
}

var (
	jupyterMarker = regexp.MustCompile(`^write\(([0-9]+<pipe:\[[1-9][0-9]*\]>), "APJ1:(begin|end):([a-zA-Z0-9._-]+):([a-zA-Z0-9._-]+):([a-f0-9]{64})", ([0-9]+)\)$`)
	jupyterOpen   = regexp.MustCompile(`^openat\(AT_FDCWD</[a-zA-Z0-9._/-]*>, "(/[a-zA-Z0-9._/-]+)", O_WRONLY\|O_CREAT\|O_EXCL\|O_CLOEXEC, 0600\)$`)
)

// A trusted kernel adapter emits the actual shell parent and executed code
// digest at both ends of synchronous dispatch. Join those markers within one
// independently traced thread; a path or a matching time is not a handoff.
func parseJupyterTrace(raw []byte, run string) (ResidentFile, error) {
	bad := errors.New("incomplete or inconsistent Jupyter kernel file witness")
	var t linuxJupyterTrace
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&t) != nil || t.Schema != ResidentJupyterRule || t.Run != run || !residentID.MatchString(run) ||
		!bootID.MatchString(t.Boot) || len(t.Trace) != 5 {
		return ResidentFile{}, bad
	}
	pid, parent, start, ok := linuxProcessStat(t.KernelStat)
	if _, err := time.Parse(time.RFC3339Nano, t.At); err != nil || !ok || pid != t.Thread || parent <= 0 || parent == pid {
		return ResidentFile{}, bad
	}
	call, result := traceResult(t.Trace[0])
	begin := jupyterMarker.FindStringSubmatch(call)
	if begin == nil || begin[2] != "begin" || !residentID.MatchString(begin[3]) || !residentID.MatchString(begin[4]) {
		return ResidentFile{}, bad
	}
	id := begin[3] + ":" + begin[4]
	mark := func(phase string) string { return "APJ1:" + phase + ":" + id + ":" + begin[5] }
	if !residentID.MatchString(id) || result != begin[6] || result != strconv.Itoa(len(mark("begin"))) ||
		!traceIs(t.Trace[4], fmt.Sprintf("write(%s, %q, %d)", begin[1], mark("end"), len(mark("end"))), strconv.Itoa(len(mark("end")))) {
		return ResidentFile{}, bad
	}
	call, fd := traceResult(t.Trace[1])
	target := jupyterOpen.FindStringSubmatch(call)
	if target == nil || path.Clean(target[1]) != target[1] {
		return ResidentFile{}, bad
	}
	descriptor := fileFD.FindStringSubmatch(fd)
	if descriptor == nil || descriptor[2] != target[1] {
		return ResidentFile{}, bad
	}
	n, err := strconv.Atoi(descriptor[1])
	size, ok := completeFileWrite(fd, t.Trace[2], t.Trace[3], t.FileSHA)
	if err != nil || !ok {
		return ResidentFile{}, bad
	}
	return ResidentFile{Witness: ResidentFileWitness + "-" + traceSHA(raw), Path: target[1], FD: n, Bytes: size,
		FileSHA: t.FileSHA, Child: pid, Parent: parent, At: t.At, Executor: fmt.Sprintf("linux:%s:%d:%d", t.Boot, pid, start),
		RequestID: id, CodeSHA: begin[5]}, nil
}
