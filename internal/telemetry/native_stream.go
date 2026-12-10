package telemetry

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/i18n"
	"github.com/byteyellow/agentprovenance/internal/ids"
	"github.com/byteyellow/agentprovenance/internal/redact"
	"github.com/byteyellow/agentprovenance/internal/sensor"
	"github.com/byteyellow/agentprovenance/internal/store"
)

// NativeStreamOptions bounds both resident memory and the on-disk backlog.
// PendingTTL starts at capture, not at replay, so restarts cannot renew it.
type NativeStreamOptions struct {
	WorkspaceReadProfile string                `json:"workspace_read_profile,omitempty"`
	CaptureWindow        *NativeCaptureWindow  `json:"capture_window,omitempty"`
	OnCapture            NativeCaptureObserver `json:"-"`
	Ingest               JSONLIngestOptions
	BatchEvents          int
	BatchBytes           int64
	FlushInterval        time.Duration
	PendingTTL           time.Duration
	MaxQueuedBytes       int64
	MaxQueuedBatches     int
	PolicyEnabled        bool
}

func (o NativeStreamOptions) defaults() NativeStreamOptions {
	if o.BatchEvents == 0 {
		o.BatchEvents = 256
	}
	if o.BatchBytes == 0 {
		o.BatchBytes = 1 << 20
	}
	if o.FlushInterval == 0 {
		o.FlushInterval = time.Second
	}
	if o.PendingTTL == 0 {
		o.PendingTTL = 2 * time.Minute
	}
	if o.MaxQueuedBytes == 0 {
		o.MaxQueuedBytes = 256 << 20
	}
	if o.MaxQueuedBatches == 0 {
		o.MaxQueuedBatches = 4096
	}
	o.Ingest.Format = "native"
	return o
}

type NativeStreamStatus struct {
	Counters              map[string]int64 `json:"counters"`
	QueuedBatches         int              `json:"queued_batches"`
	QueuedBytes           int64            `json:"queued_bytes"`
	PendingEvents         int64            `json:"pending_events"`
	CleanupPendingBatches int              `json:"cleanup_pending_batches"`
	LastError             string           `json:"last_error,omitempty"`
}

// NativeStreamRunning tests the process-held collector lock; persisted probe
// reports alone are historical snapshots and cannot establish liveness.
func NativeStreamRunning(paths store.Paths) (bool, error) {
	return nativeStreamRunning(filepath.Join(paths.Spool, "native.lock"))
}

func ReadNativeStreamStatus(db *sql.DB) (NativeStreamStatus, error) {
	return ReadNativeStreamStatusContext(context.Background(), db)
}

func ReadNativeStreamStatusContext(ctx context.Context, db *sql.DB) (NativeStreamStatus, error) {
	return readStreamStatus(ctx, db, "native")
}

func readStreamStatus(ctx context.Context, db *sql.DB, format string) (NativeStreamStatus, error) {
	out := NativeStreamStatus{Counters: map[string]int64{}}
	rows, err := db.QueryContext(ctx, `SELECT name, value FROM telemetry_native_counters`)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var key string
		var value int64
		if err := rows.Scan(&key, &value); err != nil {
			rows.Close()
			return out, err
		}
		if format == "native" && !strings.Contains(key, ".") {
			out.Counters[key] = value
		} else if format != "native" && strings.HasPrefix(key, format+".") {
			out.Counters[strings.TrimPrefix(key, format+".")] = value
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return out, err
	}
	err = db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(size_bytes),0), COALESCE(SUM(event_count-ingested_count-dropped_count-failed_count),0), COALESCE(SUM(CASE WHEN status='processed' THEN 1 ELSE 0 END),0) FROM telemetry_spool_batches WHERE format=? AND (status IN ('initializing','capturing','queued','processing') OR (status='processed' AND spool_path!=''))`, format).Scan(&out.QueuedBatches, &out.QueuedBytes, &out.PendingEvents, &out.CleanupPendingBatches)
	if err != nil {
		return out, err
	}
	var captured int64
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(SUM(event_count),0) FROM telemetry_spool_batches WHERE format=?`, format).Scan(&captured); err != nil {
		return out, err
	}
	out.Counters["captured"] = captured
	err = db.QueryRowContext(ctx, `SELECT error FROM telemetry_spool_batches WHERE format=? AND error!='' AND (status IN ('initializing','capturing','queued','processing') OR (status='processed' AND spool_path!='')) ORDER BY updated_at DESC LIMIT 1`, format).Scan(&out.LastError)
	if err != nil && err != sql.ErrNoRows {
		return out, err
	}
	return out, nil
}

// NativeStream accepts JSONL writes from the sensor, normalizes/redacts them
// before persistence, fsyncs accepted rows, and seals bounded spool batches.
// Only counters and one partial JSON line are retained in memory. A store lock
// prevents two collectors from reclaiming each other's in-flight batches.
type NativeStream struct {
	protectedBatch  bool
	service         SpoolService
	opts            NativeStreamOptions
	format          string
	mu              sync.Mutex
	processing      sync.RWMutex
	claimMu         sync.Mutex
	active          map[string]bool
	file            *os.File
	id              string
	size            int64
	count           int
	partial         []byte
	counters        map[string]int64
	lock            *os.File
	closed          bool
	producerID      string
	capabilities    *sensor.CapabilityReport
	capabilityFirst *sensor.CapabilityReport
	capabilityStart time.Time
	captureWindow   *NativeCaptureWindow
	sequence        uint64
	accepted        uint64
	rejections      []NativeRejection
	removeFile      func(string) error
}

func NewNativeStream(db *sql.DB, paths store.Paths, options NativeStreamOptions) (*NativeStream, error) {
	return newRuntimeStream(db, paths, options, "native")
}

func newRuntimeStream(db *sql.DB, paths store.Paths, options NativeStreamOptions, format string) (*NativeStream, error) {
	opts := options.defaults()
	opts.Ingest.Format = format
	if opts.WorkspaceReadProfile != "" && opts.WorkspaceReadProfile != "legacy" {
		if format != "native" || !(sensor.WorkspaceReadOptions{Profile: opts.WorkspaceReadProfile}).Split() || opts.MaxQueuedBytes < 2*opts.BatchBytes || opts.MaxQueuedBatches < 2 {
			return nil, fmt.Errorf("split workspace capture requires a native queue with room for two batches")
		}
	}
	if opts.BatchEvents < 1 || opts.BatchEvents > 4096 || opts.BatchBytes < 1024 || opts.BatchBytes > 16<<20 || opts.PendingTTL < time.Millisecond || opts.FlushInterval < time.Millisecond || opts.MaxQueuedBytes < opts.BatchBytes || opts.MaxQueuedBatches < 1 {
		return nil, i18n.Errorf("invalid native spool limits: batch events 1..4096, batch bytes 1 KiB..16 MiB, positive intervals, queue >= batch")
	}
	if err := os.MkdirAll(paths.Spool, 0o700); err != nil {
		return nil, err
	}
	lock, err := lockNativeStream(filepath.Join(paths.Spool, format+".lock"))
	if err != nil {
		return nil, err
	}
	n := &NativeStream{service: SpoolService{DB: db, Paths: paths}, opts: opts, format: format, counters: map[string]int64{}, lock: lock, producerID: ids.New("sensor")}
	if err := n.recover(); err != nil {
		n.lock.Close()
		return nil, err
	}
	return n, nil
}

func incrementNative(db sqlStore, name string, value int64) error {
	if value == 0 {
		return nil
	}
	var err error
	const query = `INSERT INTO telemetry_native_counters(name,value) VALUES (?,?) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value`
	if conn, ok := db.(*sql.DB); ok {
		_, err = store.ExecRetry(context.Background(), conn, query, name, value)
	} else {
		_, err = db.Exec(query, name, value)
	}
	return err
}

func (n *NativeStream) flushCountersContext(ctx context.Context) error {
	for name, value := range n.counters {
		if _, err := store.ExecRetry(ctx, n.service.DB, `INSERT INTO telemetry_native_counters(name,value) VALUES (?,?) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value`, n.counterName(name), value); err != nil {
			return err
		}
		delete(n.counters, name)
	}
	return nil
}

func (n *NativeStream) counterName(name string) string {
	if n.format == "native" {
		return name
	}
	return n.format + "." + name
}

func (n *NativeStream) increment(db sqlStore, name string, value int64) error {
	return incrementNative(db, n.counterName(name), value)
}

func (n *NativeStream) openBatch() error {
	return n.reserveBatch(false)
}

func (n *NativeStream) reserveBatch(ordinary bool) error {
	// Reserve a whole batch: queue limits remain conservative even if the
	// process dies between a file write and updating its durable row count.
	// Successfully committed evidence does not free disk capacity until its
	// payload has actually been removed. Count cleanup failures as backlog too.
	id := ids.New(n.format)
	path := filepath.Join(n.service.Paths.Spool, id+".jsonl")
	opts := n.opts
	opts.CaptureWindow = n.newCaptureWindow(id)
	options, err := json.Marshal(opts)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	policy := 0
	if n.opts.PolicyEnabled {
		policy = 1
	}
	collector, first := "", uint64(0)
	sourcePath := n.format + ":stream"
	if n.format == "native" {
		collector, first = n.producerID, n.accepted+1
		sourcePath = "sensor:stream"
	}
	err = store.WithWriteTx(context.Background(), n.service.DB, func(tx *sql.Tx) error {
		var queued int
		var queuedBytes int64
		if err := tx.QueryRow(`SELECT COUNT(*),COALESCE(SUM(size_bytes),0) FROM telemetry_spool_batches WHERE status IN ('initializing','capturing','queued','processing') OR (format IN ('native','gvisor_seccheck') AND status='processed' AND spool_path!='')`).Scan(&queued, &queuedBytes); err != nil {
			return err
		}
		// Reserve at least one batch and one quarter of capacity for the
		// protected lane. Keep one producer sequence across both lanes.
		n.protectedBatch = (sensor.WorkspaceReadOptions{Profile: n.opts.WorkspaceReadProfile}).Split() &&
			(queued+1 > n.opts.MaxQueuedBatches-max(1, n.opts.MaxQueuedBatches/4) ||
				queuedBytes+n.opts.BatchBytes > n.opts.MaxQueuedBytes-max(n.opts.BatchBytes, n.opts.MaxQueuedBytes/4))
		if queued >= n.opts.MaxQueuedBatches || queuedBytes+n.opts.BatchBytes > n.opts.MaxQueuedBytes || (n.protectedBatch && ordinary) {
			return SpoolBackpressureError{Queued: queued, QueuedBytes: queuedBytes, IncomingBytes: n.opts.BatchBytes, MaxQueued: n.opts.MaxQueuedBatches, MaxQueuedBytes: n.opts.MaxQueuedBytes, MaxBatchBytes: n.opts.BatchBytes, Reason: "telemetry_native_spool_capacity_full"}
		}
		_, err := tx.Exec(`INSERT INTO telemetry_spool_batches (id,format,source_path,spool_path,status,size_bytes,native_options,expires_at,policy_enabled,created_at,updated_at,native_collector_id,native_first_sequence) VALUES (?,?,?,?,'initializing',?,?,?,?,?,?,?,?)`, id, n.format, sourcePath, path, n.opts.BatchBytes, string(options), now.Add(n.opts.PendingTTL).UnixMilli(), policy, now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), collector, first)
		return err
	})
	if err != nil {
		return err
	}
	cleanupInit := func() {
		_, _ = store.ExecRetry(context.Background(), n.service.DB, `DELETE FROM telemetry_spool_batches WHERE id=? AND status='initializing'`, id)
		_ = os.Remove(path)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		cleanupInit()
		return err
	}
	if err := syncNativeDirectory(n.service.Paths.Spool); err != nil {
		f.Close()
		cleanupInit()
		return err
	}
	if _, err := store.ExecRetry(context.Background(), n.service.DB, `UPDATE telemetry_spool_batches SET status='capturing' WHERE id=? AND status='initializing'`, id); err != nil {
		f.Close()
		cleanupInit()
		return err
	}
	n.file, n.id, n.size, n.count = f, id, 0, 0
	n.captureWindow = opts.CaptureWindow
	return nil
}

func (n *NativeStream) Write(p []byte) (int, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return 0, os.ErrClosed
	}
	// JSON encoders emit complete lines, but tolerate arbitrary io.Writer
	// splits without allowing a corrupt producer to grow memory without bound.
	for _, b := range p {
		if len(n.partial) >= 1<<20 {
			n.partial = nil
			if err := incrementNative(n.service.DB, "dropped_oversize", 1); err != nil {
				return 0, err
			}
			return 0, i18n.Errorf("native sensor JSON line exceeds 1 MiB")
		}
		if b != '\n' {
			n.partial = append(n.partial, b)
			continue
		}
		line := bytes.TrimSpace(n.partial)
		n.partial = nil
		if len(line) == 0 {
			continue
		}
		rows, err := sensor.ExpandWorkspaceBatch(line)
		if err != nil {
			n.counters["read"]++
			n.counters["invalid"]++
			n.counters["invalid_json"]++
			return 0, fmt.Errorf("workspace batch: %w", err)
		}
		if rows == nil {
			rows = [][]byte{line}
		}
		for _, row := range rows {
			if err := n.appendLine(row); err != nil {
				return 0, err
			}
		}
	}
	return len(p), nil
}

func (n *NativeStream) appendLine(line []byte) error {
	n.counters["read"]++
	var raw map[string]any
	if err := decodeNativeRow(line, &raw); err != nil {
		n.counters["invalid"]++
		n.counters["invalid_json"]++
		return nil
	}
	event, ok, err := mapJSONLEvent(n.opts.Ingest, raw, 0)
	if err != nil {
		n.counters["invalid"]++
		n.counters["invalid_mapping"]++
		return nil
	}
	if !ok {
		n.counters["skipped"]++
		return nil
	}
	if n.opts.Ingest.excludeEvent(raw, event) {
		n.counters["excluded"]++
		return nil
	}
	if firstNonEmpty(stringAt(raw, "id"), stringAt(raw, "uuid"), stringAt(raw, "event_id")) == "" {
		// The generic JSONL mapper uses a file line number. A live stream has
		// many files, so retain a distinct producer-epoch/sequence identity.
		n.sequence++
		event.RawEventID = fmt.Sprintf("%s:%d", n.producerID, n.sequence)
	}
	if event.Timestamp == "" {
		event.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if _, err := time.Parse(time.RFC3339Nano, event.Timestamp); err != nil {
		n.counters["invalid"]++
		n.counters["invalid_timestamp"]++
		return nil
	}
	if err := ValidateRawPayload(event.EventType, event.Payload); err != nil {
		n.counters["invalid"]++
		// Native event types are a fixed allow-list, so diagnostic cardinality
		// stays bounded even during a long-running malformed input stream.
		n.counters["invalid_payload_"+event.EventType]++
		return n.reject(event, err.Error())
	}
	return n.appendEvent(event)
}

// Prepared events share the native spool's durability and recovery, while each
// producer keeps its own mapping, namespace, lock and status accounting.
func (n *NativeStream) appendEvent(event IngestEvent) error {
	event.Payload = redact.RedactString(event.Payload)
	encoded, err := json.Marshal(event)
	if err != nil {
		return err
	}
	ordinary := event.WorkspaceCaptureRun != "" && event.EventType != workspaceCoverageEvent
	if ordinary && (n.opts.WorkspaceReadProfile == sensor.WorkspaceCompact || n.opts.WorkspaceReadProfile == sensor.WorkspaceAggregate) {
		encoded, err = sensor.PackWorkspaceRow(encoded)
		if err != nil {
			n.counters["workspace_codec_errors"]++
		}
	}
	encoded = append(encoded, '\n')
	if int64(len(encoded)) > n.opts.BatchBytes || len(encoded) >= 1<<20 {
		err := n.increment(n.service.DB, "dropped_oversize", 1)
		if n.format != "native" {
			return errors.Join(err, fmt.Errorf("runtime observation exceeds spool row limit"))
		}
		return err
	}
	if n.file != nil && n.protectedBatch && ordinary {
		n.counters["dropped_ordinary_queue"]++
		return n.increment(n.service.DB, "dropped_queue_full", 1)
	}
	if n.file != nil && (n.count >= n.opts.BatchEvents || n.size+int64(len(encoded)) > n.opts.BatchBytes) {
		if err := n.seal(); err != nil {
			return err
		}
	}
	if n.file == nil {
		if n.id != "" {
			if err := n.seal(); err != nil {
				return err
			}
		}
		if err := n.reserveBatch(ordinary); err != nil {
			var pressure SpoolBackpressureError
			if errors.As(err, &pressure) {
				if ordinary {
					n.counters["dropped_ordinary_queue"]++
				} else {
					n.counters["dropped_protected_queue"]++
				}
				countErr := n.increment(n.service.DB, "dropped_queue_full", 1)
				if n.format != "native" {
					return errors.Join(err, countErr)
				}
				return countErr
			}
			return err
		}
	}
	if _, err := n.file.Write(encoded); err != nil {
		return err
	}
	if err := n.file.Sync(); err != nil {
		return err
	}
	n.count++
	n.accepted++
	n.size += int64(len(encoded))
	n.counters["captured"]++
	if n.count >= n.opts.BatchEvents {
		return n.seal()
	}
	return nil
}

func (n *NativeStream) seal() error {
	return n.sealContext(context.Background())
}

func (n *NativeStream) sealContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if n.file == nil && n.id == "" {
		return n.flushCountersContext(ctx)
	}
	if n.file != nil {
		if err := n.file.Sync(); err != nil {
			return err
		}
		if err := n.file.Close(); err != nil {
			return err
		}
		n.file = nil
	}
	if err := n.sealFileContext(ctx, n.id); err != nil {
		return err
	}
	if n.captureWindow != nil {
		n.capabilityStart = n.captureWindow.EndedAt
		n.capabilityFirst = n.capabilities
		n.captureWindow = nil
	}
	n.id, n.size, n.count = "", 0, 0
	return n.flushCountersContext(ctx)
}

func (n *NativeStream) sealFile(id string) error {
	return n.sealFileContext(context.Background(), id)
}

func (n *NativeStream) sealFileContext(ctx context.Context, id string) error {
	var path string
	if err := n.service.DB.QueryRowContext(ctx, `SELECT spool_path FROM telemetry_spool_batches WHERE id=?`, id).Scan(&path); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return i18n.Errorf("native capture file %s is missing; captured evidence cannot be recovered", id)
		}
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() > 16<<20 {
		return i18n.Errorf("native capture file exceeds 16 MiB limit")
	}
	reader := bufio.NewReaderSize(f, 64*1024)
	hash := sha256.New()
	var size int64
	count := 0
	scopes := map[string]int64{}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, readErr := reader.ReadBytes('\n')
		if len(line) > 1<<20 {
			return i18n.Errorf("native spool row exceeds 1 MiB")
		}
		if readErr != nil {
			if readErr != io.EOF {
				return readErr
			}
			if len(line) != 0 {
				if err := f.Truncate(size); err != nil {
					return err
				}
				if err := f.Sync(); err != nil {
					return err
				}
				if err := n.increment(n.service.DB, "dropped_partial_recovery", 1); err != nil {
					return err
				}
			}
			break
		}
		hash.Write(line)
		size += int64(len(line))
		count++
		if count > 4096 {
			return i18n.Errorf("native spool batch exceeds event limit")
		}
		var event IngestEvent
		if decodeNativeRow(line, &event) != nil {
			scopes[""]++
		} else {
			scopes[nativeScopeKey(event)]++
		}
	}
	var sealedWindow *NativeCaptureWindow
	err = store.WithWriteTx(ctx, n.service.DB, func(tx *sql.Tx) error {
		if id == n.id && n.captureWindow != nil {
			window := *n.captureWindow
			if window.EndedAt.IsZero() {
				window.EndedAt = time.Now().UTC()
			}
			opts := n.opts
			opts.CaptureWindow = &window
			raw, err := json.Marshal(opts)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE telemetry_spool_batches SET native_options=? WHERE id=? AND status='capturing'`, string(raw), id); err != nil {
				return err
			}
			sealedWindow = &window
		}
		result, err := tx.ExecContext(ctx, `UPDATE telemetry_spool_batches SET status='queued',size_bytes=?,file_sha256=?,event_count=?,updated_at=? WHERE id=? AND status='capturing'`, size, hex.EncodeToString(hash.Sum(nil)), count, time.Now().UTC().Format(time.RFC3339Nano), id)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed == 0 {
			return err
		}
		for group, total := range scopes {
			if n.format != "native" {
				break
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO telemetry_native_scope_counts(batch_id,cgroup_id,event_count) VALUES (?,?,?)`, id, group, total); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil && sealedWindow != nil {
		n.captureWindow = sealedWindow
	}
	return err
}

func (n *NativeStream) recover() error {
	// Page recovery metadata so even a store with years of processed batches
	// has bounded startup memory. Processed payload cleanup is deferred to
	// bounded runtime sweeps so a removal failure cannot block startup.
	cursor := ""
	for {
		rows, err := n.service.DB.Query(`SELECT id,status,spool_path FROM telemetry_spool_batches WHERE format=? AND id>? AND status IN ('initializing','capturing','processing') ORDER BY id LIMIT 256`, n.format, cursor)
		if err != nil {
			return err
		}
		type item struct{ id, status, path string }
		pending := make([]item, 0, 256)
		for rows.Next() {
			var v item
			if err := rows.Scan(&v.id, &v.status, &v.path); err != nil {
				rows.Close()
				return err
			}
			pending = append(pending, v)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if len(pending) == 0 {
			return nil
		}
		for _, v := range pending {
			cursor = v.id
			switch v.status {
			case "initializing":
				// No producer row is accepted until creation and directory sync finish.
				info, err := os.Stat(v.path)
				if err != nil && !os.IsNotExist(err) {
					return err
				}
				if err == nil {
					if info.Size() != 0 {
						return i18n.Errorf("uninitialized native file unexpectedly contains data: %s", v.id)
					}
					if err := os.Remove(v.path); err != nil {
						return err
					}
					if err := syncNativeDirectory(n.service.Paths.Spool); err != nil {
						return err
					}
				}
				if _, err := store.ExecRetry(context.Background(), n.service.DB, `DELETE FROM telemetry_spool_batches WHERE id=? AND status='initializing'`, v.id); err != nil {
					return err
				}
			case "capturing":
				if err := n.sealFile(v.id); err != nil {
					if _, writeErr := store.ExecRetry(context.Background(), n.service.DB, `UPDATE telemetry_spool_batches SET error=? WHERE id=?`, err.Error(), v.id); writeErr != nil {
						return writeErr
					}
					return err
				}
			case "processing":
				if _, err := store.ExecRetry(context.Background(), n.service.DB, `UPDATE telemetry_spool_batches SET status='queued',retry_at=0 WHERE id=?`, v.id); err != nil {
					return err
				}
			}
		}
	}
}

func (n *NativeStream) removeProcessedFile(id, path string) error {
	remove := n.removeFile
	if remove == nil {
		remove = os.Remove
	}
	if err := remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := syncNativeDirectory(n.service.Paths.Spool); err != nil {
		return err
	}
	_, err := store.ExecRetry(context.Background(), n.service.DB, `UPDATE telemetry_spool_batches SET spool_path='',error='',retry_at=0 WHERE id=? AND status='processed'`, id)
	return err
}

func (n *NativeStream) cleanupProcessed(limit int) error {
	n.processing.RLock()
	defer n.processing.RUnlock()
	if n.closed {
		return os.ErrClosed
	}
	rows, err := n.service.DB.Query(`SELECT id,spool_path FROM telemetry_spool_batches WHERE format=? AND status='processed' AND spool_path!='' AND retry_at<=? ORDER BY retry_at,updated_at LIMIT ?`, n.format, time.Now().UnixMilli(), limit)
	if err != nil {
		return err
	}
	type item struct{ id, path string }
	items := make([]item, 0, limit)
	for rows.Next() {
		var v item
		if err := rows.Scan(&v.id, &v.path); err != nil {
			rows.Close()
			return err
		}
		items = append(items, v)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	var firstErr error
	for _, v := range items {
		if err := n.removeProcessedFile(v.id, v.path); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if _, updateErr := store.ExecRetry(context.Background(), n.service.DB, `UPDATE telemetry_spool_batches SET error=?,retry_at=?,updated_at=? WHERE id=? AND status='processed' AND spool_path!=''`, err.Error(), time.Now().Add(5*time.Second).UnixMilli(), time.Now().UTC().Format(time.RFC3339Nano), v.id); updateErr != nil {
				return updateErr
			}
			if err := n.increment(n.service.DB, "cleanup_failures", 1); err != nil {
				return err
			}
		}
	}
	return firstErr
}

// Flush seals live batches. Processing is independent of capture; a slow
// database fills the bounded disk queue rather than accumulating event IDs.
func (n *NativeStream) Flush() error { n.mu.Lock(); defer n.mu.Unlock(); return n.seal() }

func (n *NativeStream) Close() error {
	n.processing.Lock()
	defer n.processing.Unlock()
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil
	}
	n.closed = true
	if len(n.partial) > 0 {
		n.counters["dropped_partial_shutdown"]++
		n.partial = nil
	}
	err := n.seal()
	if n.file != nil {
		n.file.Close()
		n.file = nil
	}
	lockErr := n.lock.Close()
	if err != nil {
		return err
	}
	return lockErr
}

// Run retries all eligible batches fairly: pending batches wait one second,
// while new batches remain immediately eligible. A failed batch stays queued
// and its error/counter are durable; shutdown leaves pending rows for restart.
func (n *NativeStream) Run(ctx context.Context, report func(error)) error {
	workerCtx, cancel := context.WithCancel(ctx)
	workerErrors := make(chan error)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		for workerCtx.Err() == nil {
			// Re-read queue priorities after each batch so new evidence does not
			// wait behind a snapshot of many unresolved batches.
			processed, err := n.processContext(workerCtx, 1)
			if workerCtx.Err() != nil {
				return
			}
			if err != nil {
				select {
				case workerErrors <- err:
				case <-workerCtx.Done():
					return
				}
			}
			if processed == 0 || err != nil {
				timer := time.NewTimer(n.opts.FlushInterval)
				select {
				case <-timer.C:
				case <-workerCtx.Done():
					timer.Stop()
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-workerDone }()
	tick := time.NewTicker(n.opts.FlushInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-workerErrors:
			if report != nil {
				report(err)
			}
		case <-tick.C:
			// Sealing must keep its own cadence even while replay is busy. The
			// mutex serializes it with capture, and short replay transactions let
			// the metadata update acquire the database writer promptly.
			if err := n.Flush(); err != nil {
				if !store.IsBusy(err) {
					return err
				}
				if report != nil {
					report(err)
				}
			}
		}
	}
}

func (n *NativeStream) Process(limit int) error {
	_, err := n.processContext(context.Background(), limit)
	return err
}

func (n *NativeStream) processContext(ctx context.Context, limit int) (int, error) {
	if limit < 1 {
		limit = 32
	}
	firstErr := n.cleanupProcessed(limit)
	now := time.Now().UnixMilli()
	// Expired batches must not be starved by a continuous supply of fresh
	// batches; release their capacity before prioritizing new work.
	rows, err := n.service.DB.Query(`SELECT id FROM telemetry_spool_batches WHERE format=? AND status='queued' AND retry_at<=? ORDER BY CASE WHEN expires_at<=? THEN 0 ELSE 1 END,retry_at,created_at LIMIT ?`, n.format, now, now, limit)
	if err != nil {
		return 0, err
	}
	var batchIDs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		batchIDs = append(batchIDs, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, err
	}
	for _, id := range batchIDs {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if err := n.processBatchContext(ctx, id); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			if err := n.increment(n.service.DB, "retry_failures", 1); err != nil {
				return 0, err
			}
		}
	}
	return len(batchIDs), firstErr
}

// Drain retries sealed batches immediately after capture stops, including
// batches waiting for a late binding. Unrelated rows retain their original
// TTL; neither a full-node empty queue nor TTL expiry is required to seal a run.
func (n *NativeStream) Drain(ctx context.Context) error {
	for pass := 0; pass < 8; pass++ {
		before, err := readStreamStatus(ctx, n.service.DB, n.format)
		if err != nil {
			return err
		}
		cursor := ""
		for {
			rows, err := n.service.DB.QueryContext(ctx, `SELECT id FROM telemetry_spool_batches WHERE format=? AND status='queued' AND id>? ORDER BY id LIMIT 32`, n.format, cursor)
			if err != nil {
				return err
			}
			var ids []string
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					rows.Close()
					return err
				}
				ids = append(ids, id)
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return err
			}
			if len(ids) == 0 {
				break
			}
			for _, id := range ids {
				if err := ctx.Err(); err != nil {
					return err
				}
				if err := n.processBatchContext(ctx, id); err != nil {
					return err
				}
			}
			cursor = ids[len(ids)-1]
		}
		after, err := readStreamStatus(ctx, n.service.DB, n.format)
		if err != nil {
			return err
		}
		if after.PendingEvents == 0 || after.Counters["ingested"] == before.Counters["ingested"] {
			return nil
		}
	}
	return fmt.Errorf("native drain pass limit reached; unresolved batches retained")
}

func (n *NativeStream) processBatch(id string) error {
	return n.processBatchContext(context.Background(), id)
}

func (n *NativeStream) processBatchContext(ctx context.Context, id string) (processErr error) {
	n.processing.RLock()
	defer n.processing.RUnlock()
	if n.closed {
		return os.ErrClosed
	}
	// The exclusive collector lock excludes other processes. Keep an in-process
	// owner across the SQL claim and its result: cancellation may be reported
	// after an autocommit already changed the durable batch state.
	n.claimMu.Lock()
	if n.active[id] {
		n.claimMu.Unlock()
		return nil
	}
	if n.active == nil {
		n.active = make(map[string]bool)
	}
	n.active[id] = true
	n.claimMu.Unlock()
	defer func() {
		n.claimMu.Lock()
		delete(n.active, id)
		n.claimMu.Unlock()
	}()
	db := n.service.DB
	// Reset before releasing ownership, including an unacknowledged SQL claim.
	defer func() {
		if processErr == nil {
			return
		}
		processErr = errors.Join(processErr, ctx.Err())
		retryError, retryAt := processErr.Error(), time.Now().Add(5*time.Second).UnixMilli()
		if ctx.Err() != nil {
			retryError, retryAt = "", 0
		}
		resetCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, err := store.ExecRetry(resetCtx, db, `UPDATE telemetry_spool_batches SET
			status=CASE WHEN status='processing' THEN 'queued' ELSE status END,
			error=?,retry_at=?,updated_at=? WHERE id=? AND
			(status='processing' OR (status='processed' AND spool_path!=''))`,
			retryError, retryAt, time.Now().UTC().Format(time.RFC3339Nano), id)
		processErr = errors.Join(processErr, err)
	}()
	// An ownerless processing row can remain after a failed reset. The local
	// owner above also makes that row retryable without stealing another worker.
	claim, err := store.ExecRetry(ctx, db, `UPDATE telemetry_spool_batches SET status='processing',attempts=attempts+1 WHERE id=? AND status IN ('queued','processing')`, id)
	if err != nil {
		return err
	}
	affected, err := claim.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return nil
	}
	var path, expectedHash, optionsJSON string
	var expires int64
	var eventCount int
	if err := db.QueryRow(`SELECT spool_path,file_sha256,native_options,expires_at,event_count FROM telemetry_spool_batches WHERE id=?`, id).Scan(&path, &expectedHash, &optionsJSON, &expires, &eventCount); err != nil {
		return err
	}
	var opts NativeStreamOptions
	if err := json.Unmarshal([]byte(optionsJSON), &opts); err != nil {
		return err
	}
	if eventCount > 4096 {
		return i18n.Errorf("native spool batch exceeds event limit")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() > 16<<20 {
		return i18n.Errorf("native capture file exceeds 16 MiB limit")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(f, (16<<20)+1)); err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != expectedHash {
		return i18n.Errorf("native spool content hash mismatch: %s", id)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	// Validate and bound the entire file before committing any of its rows.
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	var lines [][]byte
	for scanner.Scan() {
		if len(lines) >= 4096 {
			return i18n.Errorf("native spool batch exceeds event limit")
		}
		lines = append(lines, append([]byte(nil), scanner.Bytes()...))
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if len(lines) != eventCount {
		return i18n.Errorf("native spool row count mismatch")
	}
	for offset := 0; offset < len(lines); {
		var count int
		var groups map[string]*JSONLIngestResult
		err := store.RetryBusy(ctx, func() error {
			var err error
			count, groups, err = n.processNativeChunk(ctx, id, path, expectedHash, lines, offset, expires, opts)
			return err
		})
		if err != nil {
			return err
		}
		offset += count
		if opts.PolicyEnabled {
			for _, result := range groups {
				evaluateSpoolPolicy(db, result)
				if err := n.increment(db, "policy_failures", int64(result.Failed)); err != nil {
					return err
				}
				if err := n.increment(db, "policy_decisions", int64(result.PolicyDecisions)); err != nil {
					return err
				}
			}
		}
		// Let the capture writer, controller and investigation commands acquire
		// the lock between chunks, including on slow or emulated nodes.
		if offset < len(lines) {
			timer := time.NewTimer(time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	var complete bool
	err = store.RetryBusy(ctx, func() error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.Exec(`UPDATE telemetry_spool_batches SET updated_at=? WHERE id=?`, time.Now().UTC().Format(time.RFC3339Nano), id); err != nil {
			return err
		}
		var receipts int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM telemetry_native_rows WHERE batch_id=?`, id).Scan(&receipts); err != nil {
			return err
		}
		complete = receipts == eventCount
		status, processed := "queued", ""
		retry := time.Now().Add(time.Second).UnixMilli()
		if complete {
			status, retry, processed = "processed", 0, time.Now().UTC().Format(time.RFC3339Nano)
		}
		if _, err := tx.Exec(`UPDATE telemetry_spool_batches SET status=?,retry_at=?,processed_at=?,error='' WHERE id=?`, status, retry, processed, id); err != nil {
			return err
		}
		if complete {
			if _, err := tx.Exec(`DELETE FROM telemetry_native_rows WHERE batch_id=?`, id); err != nil {
				return err
			}
		}
		return tx.Commit()
	})
	if err != nil {
		return err
	}
	if complete {
		return n.removeProcessedFile(id, path)
	}
	return nil
}

const maxNativeTransactionRows = 16
const nativeTransactionBudget = 50 * time.Millisecond

// Each chunk commits evidence, row receipts, manifests, windows and counters
// together. A later chunk failure leaves the earlier receipts available for
// crash recovery and retries, without replaying their evidence or counters.
func (n *NativeStream) processNativeChunk(ctx context.Context, id, path, expectedHash string, lines [][]byte, offset int, expires int64, opts NativeStreamOptions) (int, map[string]*JSONLIngestResult, error) {
	tx, err := n.service.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE telemetry_spool_batches SET updated_at=? WHERE id=?`, time.Now().UTC().Format(time.RFC3339Nano), id); err != nil {
		return 0, nil, err
	}
	var scoped bool
	if err := tx.QueryRow(`SELECT native_collector_id!='' FROM telemetry_spool_batches WHERE id=?`, id).Scan(&scoped); err != nil {
		return 0, nil, err
	}
	started := time.Now()
	count := 0
	ingested, dropped, failed, duplicates := 0, 0, 0, 0
	groups := map[string]*JSONLIngestResult{}
	for line := offset + 1; line <= len(lines); line++ {
		if count > 0 && (count >= maxNativeTransactionRows || time.Since(started) >= nativeTransactionBudget) {
			break
		}
		if err := ctx.Err(); err != nil {
			return 0, nil, err
		}
		count++
		var existing string
		err := tx.QueryRow(`SELECT outcome FROM telemetry_native_rows WHERE batch_id=? AND line=?`, id, line).Scan(&existing)
		if err == nil {
			continue
		}
		if err != sql.ErrNoRows {
			return 0, nil, err
		}
		var event IngestEvent
		outcome, eventID := "", ""
		if err := decodeNativeRow(lines[line-1], &event); err != nil {
			event = IngestEvent{}
			outcome = "invalid"
			failed++
		} else {
			identity := eventIdentity(event)
			if err := correlation.ObserveProcessInstance(tx, identity); err != nil {
				return 0, nil, err
			}
			samplingScope, err := nativeSamplingScope(tx, event)
			if err != nil {
				return 0, nil, err
			}
			scoped := event.WorkspaceCaptureRun != "" && event.WorkspaceCaptureRun == event.RunID
			if n.format == "native" && opts.Ingest.DropUncorrelated && event.EventType != "resource_pressure" && samplingScope == nil {
				_, ok, err := correlation.Resolve(tx, identity)
				if err != nil {
					return 0, nil, err
				}
				if !ok && (event.RunID == "" || event.SessionID == "" || event.ToolCallID == "") {
					if time.Now().UnixMilli() < expires && !(scoped && event.EventType == workspaceCoverageEvent) {
						continue
					}
					if !scoped {
						outcome = "expired_uncorrelated"
						dropped++
					}
				}
			}
			if outcome == "" {
				var err error
				duplicate := false
				if n.format == "gvisor_seccheck" {
					eventID, duplicate, err = ingestSecCheckEvent(tx, event)
				} else {
					eventID, err = ingestFilteredWithScope(tx, event, ids.New("evt"), samplingScope)
				}
				if err != nil {
					return 0, nil, err
				}
				record, err := eventRecordByID(tx, eventID)
				if err != nil {
					return 0, nil, err
				}
				if n.format == "native" {
					if err := recordNativeCoverage(tx, event); err != nil {
						return 0, nil, err
					}
				}
				if !duplicate {
					if err := updateNativeWindows(tx, record); err != nil {
						return 0, nil, err
					}
				}
				result := groups[record.RunID]
				if result == nil {
					result = &JSONLIngestResult{Format: n.format, Path: path, FileSHA256: expectedHash}
					groups[record.RunID] = result
				}
				result.Read++
				if duplicate {
					result.Skipped++
					duplicates++
				} else {
					result.Ingested++
					result.EventIDs = append(result.EventIDs, eventID)
				}
				outcome = "ingested"
				ingested++
			}
		}
		if _, err := tx.Exec(`INSERT INTO telemetry_native_rows(batch_id,line,outcome,event_id) VALUES (?,?,?,?)`, id, line, outcome, eventID); err != nil {
			return 0, nil, err
		}
		if scoped {
			if err := recordNativeScopeOutcome(tx, id, nativeScopeKey(event), outcome, outcome == "ingested" && nativeSamplingGap(event)); err != nil {
				return 0, nil, err
			}
		}
	}
	for runID, result := range groups {
		if opts.CaptureWindow != nil && runID != "" {
			if n.opts.OnCapture == nil {
				return 0, nil, fmt.Errorf("native capture evidence writer is required")
			}
			if opts.CaptureWindow.BatchID != id {
				return 0, nil, fmt.Errorf("native capture batch identity mismatch")
			}
			if err := n.opts.OnCapture(ctx, tx, runID, *opts.CaptureWindow); err != nil {
				return 0, nil, err
			}
		}
		result.EventIDsSHA256 = hashStrings(result.EventIDs)
		if err := persistJSONLBatch(tx, JSONLIngestOptions{RunID: runID, nativeSpoolID: id}, result); err != nil {
			return 0, nil, err
		}
	}
	for name, count := range map[string]int{"ingested": ingested - duplicates, "duplicates": duplicates, "expired_uncorrelated": dropped, "invalid": failed} {
		if err := n.increment(tx, name, int64(count)); err != nil {
			return 0, nil, err
		}
	}
	if _, err := tx.Exec(`UPDATE telemetry_spool_batches SET ingested_count=ingested_count+?,dropped_count=dropped_count+?,failed_count=failed_count+? WHERE id=?`, ingested, dropped, failed, id); err != nil {
		return 0, nil, err
	}
	if err := tx.Commit(); err != nil {
		return 0, nil, err
	}
	return count, groups, nil
}

func updateNativeWindows(db sqlStore, record EventRecord) error {
	if record.RunID == "" {
		return nil
	}
	timestamp, err := time.Parse(time.RFC3339Nano, record.CreatedAt)
	if err != nil {
		return err
	}
	resolved, unresolved, high := 1, 0, 0
	if isUncorrelatedRecord(record) {
		resolved, unresolved = 0, 1
	}
	if highRiskWindowEvent(record.EventType) {
		high = 1
	}
	for _, seconds := range []int{10, 60} {
		_, err := db.Exec(`INSERT INTO telemetry_event_windows(run_id,session_id,tool_call_id,source,event_type,window_seconds,window_start,event_count,resolved_count,unresolved_count,high_risk_count,updated_at) VALUES (?,?,?,?,?,?,?,1,?,?,?,?) ON CONFLICT(run_id,session_id,tool_call_id,source,event_type,window_seconds,window_start) DO UPDATE SET event_count=event_count+1,resolved_count=resolved_count+excluded.resolved_count,unresolved_count=unresolved_count+excluded.unresolved_count,high_risk_count=high_risk_count+excluded.high_risk_count,updated_at=excluded.updated_at`, record.RunID, record.SessionID, record.ToolCallID, record.Source, record.EventType, seconds, timestamp.Truncate(time.Duration(seconds)*time.Second).UTC().Format(time.RFC3339Nano), resolved, unresolved, high, record.CreatedAt)
		if err != nil {
			return err
		}
	}
	return nil
}

func recordNativeCoverage(db sqlStore, event IngestEvent) error {
	var body struct {
		Resource          string `json:"resource"`
		Signal            string `json:"signal"`
		DroppedDelta      int64  `json:"dropped_delta"`
		DroppedBytesDelta int64  `json:"dropped_bytes_delta"`
		Truncated         bool   `json:"truncated"`
	}
	if event.EventType != "resource_pressure" && event.EventType != "tls_read" && event.EventType != "tls_write" {
		return nil
	}
	if err := json.Unmarshal([]byte(event.Payload), &body); err != nil {
		return err
	}
	if body.Truncated {
		if err := incrementNative(db, "tls_truncated_messages", 1); err != nil {
			return err
		}
	}
	if body.Resource == "sensor_ringbuf" && body.Signal == "event_drop" && body.DroppedDelta > 0 {
		return incrementNative(db, "kernel_dropped_events", body.DroppedDelta)
	}
	if body.Resource == "sensor_tls_reassembly" {
		if body.DroppedDelta > 0 {
			if err := incrementNative(db, "tls_reassembly_dropped_streams", body.DroppedDelta); err != nil {
				return err
			}
		}
		if body.DroppedBytesDelta > 0 {
			if err := incrementNative(db, "tls_reassembly_dropped_bytes", body.DroppedBytesDelta); err != nil {
				return err
			}
		}
	}
	return nil
}
