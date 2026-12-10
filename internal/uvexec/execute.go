// Package uvexec owns one local cooperative Node dispatch group. There is
// deliberately no entry point accepting a serialized batch or a claimed PID.
package uvexec

import (
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	c "github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/sensor/uvhandoff"
)

//go:embed worker.cjs
var bootstrap string

//go:embed preload.cjs
var preloadSource string

// PreloadScript returns the zero-source-edit Node.js preload module usable via
// NODE_OPTIONS="--require <path>" to bracket libuv fs submissions automatically.
func PreloadScript() string { return preloadSource }

type Options struct {
	Run, Session, Node, Marker, Workspace, File, Module string
	Preload                                             bool
	Requests                                            []string
}
type dispatch struct {
	Request, Call string
	Token         uint32
}
type epoch struct {
	scope         c.UVScope
	batch         uvhandoff.Batch
	calls         []dispatch
	begin, end    uint64
	wall, endWall time.Time
	gap           string
}
type Result struct {
	Epoch                 string `json:"epoch"`
	Registrations, Events []string
	Status                string `json:"status"`
	GapReason             string `json:"gap_reason,omitempty"`
}

func Execute(ctx context.Context, db *sql.DB, o Options) (Result, error) {
	if o.Run == "" || o.Session == "" || len(o.Run) > 128 || len(o.Session) > 256 || len(o.Requests) < 1 || len(o.Requests) > 32 ||
		!filepath.IsAbs(o.Workspace) || filepath.Clean(o.Workspace) != o.Workspace || o.Workspace == "/" || o.File == "" || o.File == "." || o.File == ".." || filepath.Base(o.File) != o.File ||
		!filepath.IsAbs(o.Node) || !filepath.IsAbs(o.Marker) || o.Module != "" && !filepath.IsAbs(o.Module) {
		return Result{}, errors.New("explicit run, session, node, marker, workspace, direct file and 1-32 requests required")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Result{}, err
	}
	e := epoch{scope: c.UVScope{Run: o.Run, Session: o.Session, Epoch: fmt.Sprintf("%x", nonce)}, wall: time.Now().UTC()}
	seen := map[string]bool{}
	for i, r := range o.Requests {
		if r == "" || len(r) > 256 || seen[r] {
			return Result{}, errors.New("invalid or duplicate request")
		}
		seen[r] = true
		e.calls = append(e.calls, dispatch{r, fmt.Sprintf("uv-%s-%d", e.scope.Epoch, i+1), uint32(i + 1)})
	}
	if err := captureOwned(ctx, o, &e); err != nil {
		return Result{}, err
	}
	e.endWall = time.Now().UTC()
	return persist(ctx, db, e)
}

func persist(ctx context.Context, db *sql.DB, e epoch) (Result, error) {
	res := Result{Epoch: e.scope.Epoch, Status: "sealed"}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return Result{}, err
	}
	defer tx.Rollback()
	for _, ddl := range []string{c.UVPinDDL, c.UVRowDDL, c.UVBatchDDL} {
		if _, err = tx.Exec(ddl); err != nil {
			return Result{}, err
		}
	}
	at := e.endWall.Format(time.RFC3339Nano)
	event := func(kind string, body any) (string, error) {
		raw, err := json.Marshal(body)
		if err != nil {
			return "", err
		}
		id := c.UVEventID(kind, raw)
		_, err = tx.Exec(`INSERT INTO events(id,run_id,session_id,pid,tgid,process_id,source,event_type,payload,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			id, e.scope.Run, e.scope.Session, e.scope.PID, e.scope.PID, e.scope.Process(), c.UVSource, kind, string(raw), at)
		if err == nil {
			_, err = tx.Exec(`INSERT INTO local_uv_pins VALUES(?,?,?)`, e.scope.Run, id, c.UVDigest(raw))
		}
		return id, err
	}
	if e.gap == "" {
		raw, err := json.Marshal(e.batch)
		if err != nil {
			return Result{}, err
		}
		b := e.batch
		e.scope.Seal, e.scope.Image, e.scope.Mount, e.scope.Root, e.scope.Inode = c.UVDigest(raw), b.ImageSHA256, b.MountID, b.WorkspaceInode, b.FileInode
		e.scope.Birth = b.ProcessBirthNS
		if e.scope.PID != b.PID || e.scope.Boot != b.BootID || e.scope.Run != b.RunID || e.scope.StartTicks != b.StartTicks || b.ProcessBirthNS/10000000 != b.StartTicks || e.end < e.begin {
			return Result{}, errors.New("sealed scope mismatch")
		}
		if _, err = tx.Exec("INSERT INTO local_uv_batches VALUES(?,?,?,?)", e.scope.Run, e.scope.Epoch, e.scope.Seal, string(raw)); err != nil {
			return Result{}, err
		}
	}
	byToken := map[uint32]string{}
	if e.begin != 0 && e.gap == "" {
		for _, d := range e.calls {
			r := c.UVReceipt{UVScope: e.scope, Call: d.Call, Request: d.Request, Token: d.Token, Start: e.begin, End: e.end}
			id, err := event(c.UVRegistration, r)
			if err != nil {
				return Result{}, err
			}
			_, err = tx.Exec(`INSERT INTO tool_calls(id,run_id,session_id,command,args_hash,status,created_at,started_at,ended_at)
				VALUES(?,?,?,'cooperative_node_dispatch',?,'succeeded',?,?,?)`, d.Call, e.scope.Run, e.scope.Session, id, e.wall.Format(time.RFC3339Nano), e.wall.Format(time.RFC3339Nano), at)
			if err != nil {
				return Result{}, err
			}
			byToken[d.Token] = id
			res.Registrations = append(res.Registrations, id)
		}
	}
	observed := map[uint32]bool{}
	for _, row := range e.batch.Rows {
		if row.OpenStartNS < e.begin || row.OpenStartNS > e.end || row.ThreadBirthNS == 0 || row.FD < 0 || (row.Generation == 0) != (row.Token == 0) {
			return Result{}, errors.New("sealed row outside dispatch epoch")
		}
		op := c.UVEffect{UVScope: e.scope, Thread: row.ThreadID, ThreadBirth: row.ThreadBirthNS, InWorker: row.InWorker, Generation: row.Generation, At: row.OpenStartNS, Token: row.Token, FD: row.FD, Flags: row.Flags}
		if row.InWorker {
			op.Registrations = res.Registrations
		}
		if row.Token != 0 {
			if !row.InWorker || byToken[row.Token] == "" || int(row.Token) > len(e.calls) || row.ToolCallID != e.calls[row.Token-1].Call {
				return Result{}, errors.New("sealed token differs from registered dispatch")
			}
			op.Registrations = []string{byToken[row.Token]}
			observed[row.Token] = true
		}
		kernel := row
		kernel.ToolCallID = "" // This label came from registration, not the kernel.
		raw, err := json.Marshal(kernel)
		if err != nil {
			return Result{}, err
		}
		op.RowSHA = c.UVDigest(raw)
		id, err := event(c.UVOpen, op)
		if err != nil {
			return Result{}, err
		}
		res.Events = append(res.Events, id)
		if _, err = tx.Exec("INSERT INTO local_uv_rows VALUES(?,?,?)", e.scope.Run, id, string(raw)); err != nil {
			return Result{}, err
		}
		if row.Token != 0 {
			_, err = tx.Exec(`INSERT INTO graph_edges(id,run_id,from_id,to_id,edge_type,source_event_id,created_at) VALUES(?,?,?,?,?,?,?)`,
				"edge-"+id, e.scope.Run, row.ToolCallID, "runtime_event/"+id, c.UVEdge, byToken[row.Token], at)
			if err != nil {
				return Result{}, err
			}
		}
	}
	if len(res.Events) == 0 || len(observed) != len(e.calls) {
		if e.gap == "" {
			e.gap = "one or more dispatches lacked a supported tagged workspace openat"
		}
		id, err := event(c.UVGap, c.UVEffect{UVScope: e.scope, Gap: e.gap})
		if err != nil {
			return Result{}, err
		}
		res.Events = append(res.Events, id)
		res.Status = "degraded"
		res.GapReason = e.gap
	}
	return res, tx.Commit()
}
