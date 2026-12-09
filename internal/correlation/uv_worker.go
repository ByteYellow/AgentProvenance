package correlation

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/byteyellow/agentprovenance/internal/sensor/uvhandoff"
)

// The private receiver writes this optional table only from an in-process
// sensor Finish. Forensics import and generic telemetry never populate it.
const UVPinDDL = "CREATE TABLE IF NOT EXISTS local_uv_pins (run_id TEXT NOT NULL,event_id TEXT NOT NULL, sha256 TEXT NOT NULL, PRIMARY KEY(run_id,event_id))"
const UVRowDDL = "CREATE TABLE IF NOT EXISTS local_uv_rows (run_id TEXT NOT NULL,event_id TEXT NOT NULL,body TEXT NOT NULL,PRIMARY KEY(run_id,event_id))"
const UVBatchDDL = "CREATE TABLE IF NOT EXISTS local_uv_batches (run_id TEXT NOT NULL,epoch TEXT NOT NULL,sha256 TEXT NOT NULL,body TEXT NOT NULL,PRIMARY KEY(run_id,epoch))"
const (
	UVSource       = "local_cooperative_node"
	UVOpen         = "uv_worker_openat"
	UVRegistration = "uv_worker_registration"
	UVGap          = "uv_worker_coverage"
	UVEdge         = "uv_worker_dispatch"
)

type UVScope struct {
	Run        string `json:"run"`
	Session    string `json:"session"`
	Epoch      string `json:"epoch"`
	Boot       string `json:"boot_id"`
	PID        int    `json:"pid"`
	StartTicks uint64 `json:"process_start_ticks"`
	Birth      uint64 `json:"process_birth_boottime_ns"`
	Image      string `json:"image_sha256"`
	Seal       string `json:"batch_sha256"`
	Mount      uint64 `json:"mount_id"`
	Root       uint64 `json:"parent_inode"`
	Inode      uint64 `json:"file_inode"`
}

func (s UVScope) Process() string { return fmt.Sprintf("%s:%d:%d", s.Boot, s.PID, s.Birth) }

type UVReceipt struct {
	UVScope
	Call       string `json:"call"`
	Request    string `json:"request"`
	Token      uint32 `json:"token"`
	Start, End uint64
}
type UVEffect struct {
	UVScope
	RowSHA        string   `json:"kernel_row_sha256,omitempty"`
	InWorker      bool     `json:"inside_libuv_worker"`
	Thread        uint32   `json:"worker_tid"`
	ThreadBirth   uint64   `json:"worker_birth_boottime_ns"`
	Generation    uint64   `json:"request_generation"`
	At            uint64   `json:"openat_start_monotonic_ns"`
	Token         uint32   `json:"dispatch_token"`
	FD            int32    `json:"installed_fd"`
	Flags         uint32   `json:"open_flags,omitempty"`
	Registrations []string `json:"registration_refs,omitempty"`
	Gap           string   `json:"coverage_reason,omitempty"`
}

func UVDigest(b []byte) string               { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func UVEventID(kind string, b []byte) string { return kind + "-" + UVDigest(b) }
func IsUVEffect(kind string) bool            { return kind == UVOpen || kind == UVGap }

// readUV checks both the local admission and the registered bytes in this
// selected store. Event IDs, portable edges and the source label alone are inert.
func readUV(db *sql.DB, run, id, kind string, dst any) (string, int, string, bool) {
	var raw, digest, session, proc string
	var pid int
	err := db.QueryRow(`SELECT e.payload,p.sha256,e.session_id,e.pid,e.process_id FROM local_uv_pins p JOIN events e
	ON e.id=p.event_id AND e.run_id=p.run_id WHERE p.run_id=? AND p.event_id=? AND e.event_type=? AND e.source=?
	AND e.tool_call_id='' AND e.tgid=e.pid AND length(e.payload)<=16384`, run, id, kind, UVSource).Scan(&raw, &digest, &session, &pid, &proc)
	ok := err == nil && digest == UVDigest([]byte(raw)) && id == kind+"-"+digest && json.Unmarshal([]byte(raw), dst) == nil
	return session, pid, proc, ok
}

func UVAttribution(db *sql.DB, run, event, kind string) Attribution {
	coord := Coordinates{Mechanism: MechanismResident, Invocation: InvocationDirect, Location: LocationLocal}
	h := Hop{Coordinates: coord, From: "run/" + run, To: "event/" + event, Rule: ResidentExecutorMethod, Refs: []string{event}, Origin: Derived, Grade: Unknown, Reasons: []Diagnostic{MissingIdentity}}
	var op UVEffect
	session, pid, proc, ok := readUV(db, run, event, kind, &op)
	if !ok || op.Run != run || op.Session != session || op.PID != pid || op.Process() != proc {
		return Compose(h)
	}
	if kind == UVGap {
		h.Reasons = []Diagnostic{Degraded, MissingIdentity}
		return Compose(h)
	}
	if kind != UVOpen || op.Gap != "" || op.PID <= 0 || op.Birth/10000000 != op.StartTicks || op.Thread == 0 ||
		op.ThreadBirth == 0 || op.At == 0 || op.FD < 0 || len(op.Seal) != 64 || len(op.Image) != 64 || op.Mount == 0 || op.Root == 0 || op.Inode == 0 ||
		(op.Token == 0) != (op.Generation == 0) || len(op.Registrations) > 32 {
		return Compose(h)
	}
	// Re-read the selected kernel row, not the semantic fields of the event.
	var raw string
	var row uvhandoff.Row
	if db.QueryRow(`SELECT body FROM local_uv_rows WHERE run_id=? AND event_id=? AND length(body)<=1024`, run, event).Scan(&raw) != nil ||
		UVDigest([]byte(raw)) != op.RowSHA || json.Unmarshal([]byte(raw), &row) != nil || row.ToolCallID != "" ||
		row.ThreadID != op.Thread || row.ThreadBirthNS != op.ThreadBirth || row.OpenStartNS != op.At || row.Token != op.Token ||
		row.InWorker != op.InWorker || row.Generation != op.Generation || row.FD != op.FD || row.Flags != op.Flags {
		return Compose(h)
	}
	node := "thread"
	if op.InWorker {
		node = "worker"
	} else if op.Token != 0 || len(op.Registrations) != 0 {
		return Compose(h)
	}
	worker := fmt.Sprintf("%s/%s/%d:%d", node, proc, op.Thread, op.ThreadBirth)
	if op.Generation != 0 {
		worker += fmt.Sprintf("/work/%s:%d", op.Epoch, op.Generation)
	}
	effect := Hop{Coordinates: coord, From: worker, To: h.To, Grade: Verified, Origin: Independent, Verification: "checked", Rule: ResidentExecutorMethod, Refs: []string{event}}
	h.To = worker
	var calls []string
	for _, ref := range op.Registrations {
		var r UVReceipt
		rs, rpid, rp, ok := readUV(db, run, ref, UVRegistration, &r)
		if !ok || rs != session || rpid != pid || rp != proc || r.UVScope != op.UVScope || r.Call == "" || r.Token == 0 || r.Start == 0 || r.Start > op.At || op.At > r.End ||
			op.Token != 0 && op.Token != r.Token || slices.Contains(calls, r.Call) {
			return Compose(h, effect)
		}
		var count int
		if db.QueryRow(`SELECT COUNT(*) FROM tool_calls WHERE run_id=? AND id=? AND session_id=? AND args_hash=? AND command='cooperative_node_dispatch'`, run, r.Call, session, ref).Scan(&count) != nil || count != 1 {
			return Compose(h, effect)
		}
		calls = append(calls, r.Call)
		h.Refs = append(h.Refs, ref)
	}
	if op.Token != 0 && len(calls) == 1 {
		h.From, h.Grade, h.Origin, h.Verification, h.Reasons = "tool/"+calls[0], Bound, Executor, "checked", nil
	} else if op.Token == 0 && len(calls) > 1 {
		h.Grade = Ambiguous
		h.Reasons = []Diagnostic{SharedWorker, MultipleCandidates, MissingIdentity}
	}
	return Compose(h, effect)
}
