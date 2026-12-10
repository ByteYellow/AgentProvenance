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
	ResidentFileRule       = "agentprov.linux_pipe_write/v1"
	ResidentFileSource     = "resident_linux_strace"
	ResidentFileWrite      = "resident_file_write"
	ResidentFileWitness    = "resident_pipe_trace"
	ResidentFilePublish    = "resident_file_publish"
	ResidentBrowserWitness = "resident_browser_trace"
	ResidentFileEdge       = "resident_os_effect"
	ResidentTraceLimit     = 16384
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
	Witness   string   `json:"witness"`
	Path      string   `json:"path"`
	FD        int      `json:"fd"`
	Bytes     int      `json:"bytes"`
	FileSHA   string   `json:"file_sha256"`
	Pipe      string   `json:"pipe_inode"`
	Child     int      `json:"child_pid"`
	Parent    int      `json:"parent_pid"`
	Executor  string   `json:"executor"`
	At        string   `json:"observed_at"`
	Requests  []string `json:"request_digests,omitempty"`
	RequestID string   `json:"request_id,omitempty"`
	CodeSHA   string   `json:"code_sha256,omitempty"`
	browser   *residentBrowserDownload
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

func ResidentEffectID(protocol, digest string) string {
	if protocol == ResidentCDPDownloadProtocol {
		return ResidentFilePublish + "-" + digest
	}
	return ResidentFileID(digest)
}

func IsResidentFile(id, kind string) bool {
	return kind == ResidentFileWrite || kind == ResidentFilePublish ||
		strings.HasPrefix(id, ResidentFileWrite+"-") || strings.HasPrefix(id, ResidentFilePublish+"-")
}

func (f ResidentFile) EventKind() string {
	if f.browser != nil {
		return ResidentFilePublish
	}
	return ResidentFileWrite
}

func (f ResidentFile) WitnessKind() string {
	if f.browser != nil {
		return ResidentBrowserWitness
	}
	return ResidentFileWitness
}

func (f ResidentFile) Process() string {
	if f.RequestID != "" {
		return f.Executor
	}
	return fmt.Sprintf("%s:child:%d:pipe:%s", f.Executor, f.Child, f.Pipe)
}
func (f ResidentFile) Payload() string {
	if f.browser != nil {
		p := struct {
			Witness   string `json:"witness"`
			Path      string `json:"path"`
			From      string `json:"from_path"`
			Bytes     int    `json:"bytes"`
			FileSHA   string `json:"file_sha256"`
			Download  string `json:"download_id"`
			RequestID string `json:"request_id"`
			TID       int    `json:"tid"`
			At        string `json:"observed_at"`
		}{f.Witness, f.Path, f.browser.from, f.Bytes, f.FileSHA, f.browser.guid, f.RequestID, f.browser.tid, f.At}
		b, _ := json.Marshal(p)
		return string(b)
	}
	b, _ := json.Marshal(f)
	return string(b)
}

func (f ResidentFile) MatchesExchange(x ResidentExchange) bool {
	if f.Executor != x.Executor {
		return false
	}
	if f.browser != nil {
		return x.Protocol == ResidentCDPDownloadProtocol && f.RequestID == x.RequestID
	}
	if f.RequestID != "" {
		return x.Protocol == "jupyter-shell" && f.RequestID == x.RequestID
	}
	return x.Protocol == "jsonrpc-stdio" && slices.Contains(f.Requests, x.RequestSHA)
}

func (f ResidentFile) SingleRequest() bool {
	return f.RequestID != "" || len(f.Requests) == 1
}

func ParseResidentFile(raw []byte, run string) (ResidentFile, error) {
	var h struct{ Schema string }
	if len(raw) > ResidentTraceLimit || !validResidentJSON(raw) || json.Unmarshal(raw, &h) != nil {
		return ResidentFile{}, errors.New("invalid resident Linux file witness")
	}
	switch h.Schema {
	case ResidentJupyterRule:
		return parseJupyterTrace(raw, run)
	case ResidentBrowserRule:
		return parseCDPBrowserTrace(raw, run)
	default:
		return parsePipeTrace(raw, run)
	}
}

func linuxProcessStat(stat string) (pid, parent int, start uint64, ok bool) {
	prefix, rest, found := strings.Cut(stat, " (")
	end := strings.LastIndex(rest, ") ")
	if !found || end < 1 {
		return
	}
	fields := strings.Fields(rest[end+2:])
	if len(fields) < 20 {
		return
	}
	pid, e1 := strconv.Atoi(prefix)
	parent, e2 := strconv.Atoi(fields[1])
	start, e3 := strconv.ParseUint(fields[19], 10, 64)
	return pid, parent, start, e1 == nil && e2 == nil && e3 == nil && pid > 0 && start > 0
}

func completeFileWrite(fd, write, close, digest string) (int, bool) {
	call, result := traceResult(write)
	m := fileWriteCall.FindStringSubmatch(call)
	if m == nil || m[1] != fd || m[3] != result || !traceIs(close, "close("+fd+")", "0") {
		return 0, false
	}
	body, err := strconv.Unquote(m[2])
	n := len(body)
	return n, err == nil && n > 0 && n <= 4096 && strconv.Itoa(n) == result && digest == traceSHA([]byte(body))
}

// This narrow grammar consumes the complete fork-to-exit child trace. An
// extra read, another syscall, a partial write or an unfinished trace fails
// closed. Only the parent pipe setup, fork and matching writes are projected.
func parsePipeTrace(raw []byte, run string) (ResidentFile, error) {
	var f ResidentFile
	bad := errors.New("incomplete or inconsistent Linux packet-pipe/file witness")
	var t linuxPipeTrace
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&t) != nil || t.Schema != ResidentFileRule || t.Run != run || !residentID.MatchString(run) || !bootID.MatchString(t.Boot) ||
		t.Child <= 0 || len(t.Writes) < 1 || len(t.Writes) > 2 || len(t.Trace) != len(t.Writes)+7 {
		return f, bad
	}
	if _, err := time.Parse(time.RFC3339Nano, t.At); err != nil {
		return f, bad
	}
	parent, _, start, ok := linuxProcessStat(t.ParentStat)
	if !ok || parent == t.Child {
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
	size, ok := completeFileWrite(ret, tail[1], tail[2], t.FileSHA)
	if !ok || !traceIs(tail[3], "exit_group(0)", "?") || tail[4] != "+++ exited with 0 +++" {
		return ResidentFile{}, bad
	}
	var e error
	f.FD, e = strconv.Atoi(fd[1])
	if e != nil {
		return ResidentFile{}, bad
	}
	f.Path, f.Bytes, f.FileSHA, f.Pipe, f.Child, f.Parent, f.At = fd[2], size, t.FileSHA, m[2], t.Child, parent, t.At
	f.Executor = fmt.Sprintf("linux:%s:%d:%d", t.Boot, parent, start)
	f.Witness = ResidentFileWitness + "-" + traceSHA(raw)
	return f, nil
}

func VerifyResidentFile(db contentread.ObjectReader, run, event string) Attribution {
	missing := MissingResident(event)
	missing.Hops[0].Rule = ResidentFileRule
	kind, proof := ResidentFileWrite, ResidentFileWitness
	if strings.HasPrefix(event, ResidentFilePublish+"-") {
		kind, proof = ResidentFilePublish, ResidentBrowserWitness
		missing.Hops[0].Rule = ResidentBrowserRule
	}
	digest := strings.TrimPrefix(event, kind+"-")
	if event != kind+"-"+digest || !residentHash.MatchString(digest) {
		return missing
	}
	witness := proof + "-" + digest
	var raw, payload, session, proc, at string
	var pid, ppid int
	err := db.QueryRow(`SELECT w.payload,e.payload,e.session_id,e.process_id,e.pid,e.ppid,e.created_at
		FROM events e JOIN events w ON w.run_id=e.run_id AND w.id=? AND w.session_id=e.session_id
		WHERE e.run_id=? AND e.id=? AND e.event_type=? AND w.event_type=? AND e.source=? AND w.source=e.source
		AND e.tool_call_id='' AND w.tool_call_id='' AND e.tgid=e.pid AND w.created_at=e.created_at
		AND w.process_id=e.process_id AND w.pid=e.pid AND w.tgid=e.tgid AND w.ppid=e.ppid
		AND length(w.payload)<=? AND length(e.payload)<=4096`,
		witness, run, event, kind, proof, ResidentFileSource, ResidentTraceLimit).Scan(&raw, &payload, &session, &proc, &pid, &ppid, &at)
	if err != nil || traceSHA([]byte(raw)) != digest {
		return missing
	}
	f, err := ParseResidentFile([]byte(raw), run)
	if err != nil || f.EventKind() != kind || f.Witness != witness || payload != f.Payload() || proc != f.Process() || f.Child != pid || f.Parent != ppid || f.At != at {
		return missing
	}
	coords := Coordinates{Mechanism: MechanismResident, Invocation: InvocationIPC, Location: LocationLocal}
	rule, protocol, field, requests := ResidentFileRule, "jsonrpc-stdio", "$.request_sha256", f.Requests
	if f.RequestID != "" {
		rule, protocol, field, requests = ResidentJupyterRule, "jupyter-shell", "$.request_id", []string{f.RequestID}
		coords.Invocation = InvocationRPC
	}
	if f.browser != nil {
		rule, protocol = ResidentBrowserRule, ResidentCDPDownloadProtocol
		var claims int
		if db.QueryRow(`SELECT count(*) FROM events WHERE run_id=? AND process_id=? AND event_type=? AND source=?
			AND CASE WHEN json_valid(payload) AND length(payload)<=4096 THEN
			json_extract(payload,'$.download_id')=? OR json_extract(payload,'$.request_id')=? END`,
			run, proc, kind, ResidentFileSource, f.browser.guid, f.RequestID).Scan(&claims) != nil || claims != 1 {
			return missing
		}
	}
	missing.Hops[0].Rule = rule
	h := Hop{From: "executor/" + f.Executor, To: "process/" + proc, Coordinates: coords, Rule: rule, Grade: Verified, Origin: Independent, Verification: "checked", Refs: []string{witness}}
	last := Hop{From: h.To, To: "event/" + event, Coordinates: coords, Rule: rule, Grade: Verified, Origin: Independent, Verification: "checked", Refs: []string{witness, event}}
	var first Hop
	var from string
	for _, req := range requests {
		var id, call, anchor string
		err = db.QueryRow(`SELECT p.event_id,p.call_node,p.request_ref FROM local_resident_ipc_pins p
			JOIN events e ON e.id=p.event_id AND e.run_id=p.run_id WHERE p.run_id=? AND p.executor=? AND e.session_id=?
			AND CASE WHEN json_valid(e.payload) AND length(e.payload)<=4096 THEN
				json_extract(e.payload,'$.protocol')=? AND json_extract(e.payload,?)=? AND json_extract(e.payload,'$.linux_trace_sha256')=? END
			GROUP BY p.executor HAVING COUNT(*)=1`, run, f.Executor, session, protocol, field, req, digest).Scan(&id, &call, &anchor)
		if err != nil {
			return missing
		}
		budget := int64(2 * 65536)
		a, frame := verifyResidentIPC(db, run, id, call, anchor, &budget)
		if a.Grade != Bound || f.CodeSHA != "" && f.CodeSHA != frame.CodeSHA {
			return missing
		}
		if f.browser != nil && (f.browser.frame != frame.CDPFrame || f.browser.urlSHA != frame.CDPURLSHA) {
			return missing
		}
		first, from = a.Hops[0], call
		h.Refs = append(h.Refs, id)
	}
	if !f.SingleRequest() {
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
