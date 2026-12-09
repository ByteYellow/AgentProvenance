package correlation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/byteyellow/agentprovenance/internal/contentread"
)

const (
	ResidentFileRule    = "agentprov.linux_pipe_write/v1"
	ResidentFileSource  = "resident_linux_strace"
	ResidentFileWrite   = "resident_file_write"
	ResidentFileWitness = "resident_pipe_trace"
	ResidentFileEdge    = "resident_os_effect"
	ResidentTraceLimit  = 16384
)

type linuxPipeTrace struct {
	Schema     string   `json:"schema"`
	Run        string   `json:"run"`
	Boot       string   `json:"boot_id"`
	ParentStat string   `json:"parent_stat"`
	Pipe       string   `json:"pipe2"`
	Fork       string   `json:"fork"`
	Child      int      `json:"child_pid"`
	Writes     []string `json:"writes"`
	Trace      []string `json:"child_trace"`
	FileSHA    string   `json:"file_sha256"`
	At         string   `json:"observed_at"`
}

// The portable effect is a projection. Approval and every read reconstruct it
// from the separately pinned syscall record and compare it byte for byte.
type ResidentFile struct {
	Witness  string   `json:"witness"`
	Path     string   `json:"path"`
	FD       int      `json:"fd"`
	Bytes    int      `json:"bytes"`
	FileSHA  string   `json:"file_sha256"`
	Pipe     string   `json:"pipe_inode"`
	Child    int      `json:"child_pid"`
	Parent   int      `json:"parent_pid"`
	Executor string   `json:"executor"`
	At       string   `json:"observed_at"`
	Requests []string `json:"request_digests"`
}

var (
	bootID        = regexp.MustCompile(`^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
	pipeCall      = regexp.MustCompile(`^pipe2\(\[([0-9]+)<pipe:\[([1-9][0-9]*)\]>, ([0-9]+)<pipe:\[([1-9][0-9]*)\]>\], O_DIRECT\|O_CLOEXEC\)$`)
	forkCall      = regexp.MustCompile(`^clone\(child_stack=NULL, flags=CLONE_CHILD_CLEARTID\|CLONE_CHILD_SETTID\|SIGCHLD, child_tidptr=0x[0-9a-f]+\)$`)
	robustCall    = regexp.MustCompile(`^set_robust_list\(0x[0-9a-f]+, 24\)$`)
	openCall      = regexp.MustCompile(`^openat\(AT_FDCWD</[a-zA-Z0-9._/-]*>, "(/[a-zA-Z0-9._/-]+)", O_WRONLY\|O_CREAT\|O_EXCL, 0600\)$`)
	fileFD        = regexp.MustCompile(`^([0-9]+)<(/[a-zA-Z0-9._/-]+)>$`)
	packetCall    = regexp.MustCompile(`^write\(([0-9]+<pipe:\[[0-9]+\]>), "([0-9a-f]{64})", 64\)$`)
	fileWriteCall = regexp.MustCompile(`^write\(([0-9]+</[a-zA-Z0-9._/-]+>), ("(?:[^"\\]|\\.)*"), ([0-9]+)\)$`)
)

func traceResult(line string) (string, string) {
	i := strings.LastIndex(line, " = ")
	if i < 0 {
		return "", ""
	}
	return strings.TrimRight(line[:i], " "), line[i+3:]
}

func traceIs(line, call, ret string) bool {
	a, b := traceResult(line)
	return a == call && b == ret
}

func traceSHA(b []byte) string            { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func ResidentFileID(digest string) string { return ResidentFileWrite + "-" + digest }
func IsResidentFile(id, kind string) bool {
	return kind == ResidentFileWrite || strings.HasPrefix(id, ResidentFileWrite+"-")
}
func (f ResidentFile) Process() string {
	return fmt.Sprintf("%s:child:%d:pipe:%s", f.Executor, f.Child, f.Pipe)
}
func (f ResidentFile) Payload() string { b, _ := json.Marshal(f); return string(b) }

// This narrow grammar consumes the complete fork-to-exit child trace. An
// extra read, another syscall, a partial write or an unfinished trace fails
// closed. Only the parent pipe setup, fork and matching writes are projected.
func ParseResidentFile(raw []byte, run string) (ResidentFile, error) {
	var f ResidentFile
	bad := errors.New("incomplete or inconsistent Linux packet-pipe/file witness")
	var t linuxPipeTrace
	if len(raw) > ResidentTraceLimit || !validResidentJSON(raw) {
		return f, bad
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&t) != nil || t.Schema != ResidentFileRule || t.Run != run || !residentID.MatchString(run) || !bootID.MatchString(t.Boot) ||
		t.Child <= 0 || len(t.Writes) < 1 || len(t.Writes) > 2 || len(t.Trace) != len(t.Writes)+7 {
		return f, bad
	}
	if _, err := time.Parse(time.RFC3339Nano, t.At); err != nil {
		return f, bad
	}
	pid, rest, ok := strings.Cut(t.ParentStat, " (")
	end := strings.LastIndex(rest, ") ")
	if !ok || end < 1 {
		return f, bad
	}
	parent, e := strconv.Atoi(pid)
	fields := strings.Fields(rest[end+2:])
	if e != nil || parent <= 0 || parent == t.Child || len(fields) < 20 {
		return f, bad
	}
	start, e := strconv.ParseUint(fields[19], 10, 64)
	if e != nil || start == 0 {
		return f, bad
	}
	fork, ret := traceResult(t.Fork)
	if !forkCall.MatchString(fork) || ret != strconv.Itoa(t.Child) {
		return f, bad
	}
	p, ret := traceResult(t.Pipe)
	m := pipeCall.FindStringSubmatch(p)
	if m == nil || ret != "0" || m[1] == m[3] || m[2] != m[4] {
		return f, bad
	}
	readFD, writeFD := m[1]+"<pipe:["+m[2]+"]>", m[3]+"<pipe:["+m[2]+"]>"
	first, ret := traceResult(t.Trace[0])
	if !robustCall.MatchString(first) || ret != "0" || !traceIs(t.Trace[1], "close("+writeFD+")", "0") {
		return f, bad
	}
	for i, w := range t.Writes {
		call, n := traceResult(w)
		v := packetCall.FindStringSubmatch(call)
		if v == nil || v[1] != writeFD || n != "64" || slices.Contains(f.Requests, v[2]) ||
			!traceIs(t.Trace[2+i], fmt.Sprintf("read(%s, %q, 512)", readFD, v[2]), "64") {
			return ResidentFile{}, bad
		}
		f.Requests = append(f.Requests, v[2])
	}
	tail := t.Trace[2+len(t.Writes):]
	open, ret := traceResult(tail[0])
	target := openCall.FindStringSubmatch(open)
	fd := fileFD.FindStringSubmatch(ret)
	if target == nil || fd == nil || fd[2] != target[1] || path.Clean(fd[2]) != fd[2] || fd[1] == m[1] {
		return ResidentFile{}, bad
	}
	write, n := traceResult(tail[1])
	written := fileWriteCall.FindStringSubmatch(write)
	if written == nil || written[1] != ret || written[3] != n {
		return ResidentFile{}, bad
	}
	data, err := strconv.Unquote(written[2])
	if err != nil || len(data) == 0 || len(data) > 4096 || strconv.Itoa(len(data)) != n ||
		!traceIs(tail[2], "close("+ret+")", "0") || !traceIs(tail[3], "exit_group(0)", "?") || tail[4] != "+++ exited with 0 +++" ||
		t.FileSHA != traceSHA([]byte(data)) {
		return ResidentFile{}, bad
	}
	f.FD, e = strconv.Atoi(fd[1])
	if e != nil {
		return ResidentFile{}, bad
	}
	f.Path, f.Bytes, f.FileSHA, f.Pipe, f.Child, f.Parent, f.At = fd[2], len(data), t.FileSHA, m[2], t.Child, parent, t.At
	f.Executor = fmt.Sprintf("linux:%s:%d:%d", t.Boot, parent, start)
	f.Witness = ResidentFileWitness + "-" + traceSHA(raw)
	return f, nil
}

func VerifyResidentFile(db contentread.ObjectReader, run, event string) Attribution {
	missing := MissingResident(event)
	missing.Hops[0].Rule = ResidentFileRule
	digest := strings.TrimPrefix(event, ResidentFileWrite+"-")
	if event != ResidentFileID(digest) || !residentHash.MatchString(digest) {
		return missing
	}
	witness := ResidentFileWitness + "-" + digest
	var raw, payload, session, proc, at string
	var pid, ppid int
	err := db.QueryRow(`SELECT w.payload,e.payload,e.session_id,e.process_id,e.pid,e.ppid,e.created_at
		FROM events e JOIN events w ON w.run_id=e.run_id AND w.id=? AND w.session_id=e.session_id
		WHERE e.run_id=? AND e.id=? AND e.event_type=? AND w.event_type=? AND e.source=? AND w.source=e.source
		AND e.tool_call_id='' AND w.tool_call_id='' AND e.tgid=e.pid AND w.created_at=e.created_at
		AND w.process_id=e.process_id AND w.pid=e.pid AND w.tgid=e.tgid AND w.ppid=e.ppid
		AND length(w.payload)<=? AND length(e.payload)<=4096`,
		witness, run, event, ResidentFileWrite, ResidentFileWitness, ResidentFileSource, ResidentTraceLimit).Scan(&raw, &payload, &session, &proc, &pid, &ppid, &at)
	if err != nil || traceSHA([]byte(raw)) != digest {
		return missing
	}
	f, err := ParseResidentFile([]byte(raw), run)
	if err != nil || payload != f.Payload() || proc != f.Process() || f.Child != pid || f.Parent != ppid || f.At != at {
		return missing
	}
	coords := Coordinates{Mechanism: MechanismResident, Invocation: InvocationIPC, Location: LocationLocal}
	h := Hop{From: "executor/" + f.Executor, To: "process/" + proc, Coordinates: coords, Rule: ResidentFileRule, Grade: Verified, Origin: Independent, Verification: "checked", Refs: []string{witness}}
	last := Hop{From: h.To, To: "event/" + event, Coordinates: coords, Rule: ResidentFileRule, Grade: Verified, Origin: Independent, Verification: "checked", Refs: []string{witness, event}}
	var first Hop
	var from string
	for _, req := range f.Requests {
		var id, call, anchor string
		err = db.QueryRow(`SELECT p.event_id,p.call_node,p.request_ref FROM local_resident_ipc_pins p
			JOIN events e ON e.id=p.event_id AND e.run_id=p.run_id WHERE p.run_id=? AND p.executor=? AND e.session_id=?
			AND CASE WHEN json_valid(e.payload) AND length(e.payload)<=4096 THEN
			json_extract(e.payload,'$.request_sha256')=? AND json_extract(e.payload,'$.linux_trace_sha256')=? END
			GROUP BY p.executor HAVING COUNT(*)=1`, run, f.Executor, session, req, digest).Scan(&id, &call, &anchor)
		if err != nil {
			return missing
		}
		budget := int64(2 * 65536)
		a := VerifyResidentIPC(db, run, id, call, anchor, &budget)
		if a.Grade != Bound {
			return missing
		}
		first, from = a.Hops[0], call
		h.Refs = append(h.Refs, id)
	}
	if len(f.Requests) > 1 {
		h.Grade = Ambiguous
		h.Reasons = []Diagnostic{SharedWorker, MultipleCandidates}
		return Compose(h, last)
	}
	var count, canonical int
	if db.QueryRow(`SELECT count(*),coalesce(sum(id=? AND from_id=? AND edge_type=? AND source_event_id=?),0)
		FROM graph_edges WHERE run_id=? AND to_id=? AND edge_type IN (?, 'agent_syscall')`,
		"edge-"+event, from, ResidentFileEdge, witness, run, "runtime_event/"+event, ResidentFileEdge).Scan(&count, &canonical) != nil || count != 1 || canonical != 1 {
		return missing
	}
	return Compose(first, h, last)
}
