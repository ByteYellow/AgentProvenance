package hooksbridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/byteyellow/agentprovenance/internal/codexexec"
	"github.com/byteyellow/agentprovenance/internal/provenance"
	"github.com/byteyellow/agentprovenance/internal/store"
)

const executorObject = "codex_executor_registration"
const executorObjectSchema = "agentprov.codex_executor_registration/v1"

type executorPackage struct {
	Schema       string                    `json:"schema"`
	Registration CodexExecutorRegistration `json:"registration"`
	Hash         string                    `json:"receipt_file_sha256"`
	Receipts     string                    `json:"sealed_receipts"`
	Supported    []string                  `json:"origin_launch_commitments"`
}

var pidNamespace = regexp.MustCompile(`^pid:\[[1-9][0-9]{0,19}\]$`)
var executorRef = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

func executorSource(reg CodexExecutorRegistration) string {
	return fmt.Sprintf("codex_observer/%x", sha256.Sum256([]byte(reg.Host+"\x00"+reg.Observer)))
}

// The exact, sealed bytes travel with the registration. Accept only the
// observer's typed metadata here; arbitrary RPC fields must never be archived.
func portableReceipts(data []byte) error {
	if len(data) == 0 || len(data) > 1<<20 || data[len(data)-1] != '\n' {
		return errors.New("invalid portable executor receipt size or framing")
	}
	for _, line := range bytes.Split(data[:len(data)-1], []byte{'\n'}) {
		var r codexexec.Receipt
		if err := json.Unmarshal(line, &r); err != nil {
			return errors.New("invalid executor metadata")
		}
		expected, err := json.Marshal(r)
		if err != nil || !bytes.Equal(line, expected) || !pidNamespace.MatchString(r.PIDNamespace) {
			return errors.New("noncanonical or unexpected executor metadata")
		}
		switch r.State {
		case "connection_closed":
			if r.Handle != "" || r.Terminal != "" || r.Marker != "" || r.PID != 0 || r.Ticks != 0 || r.Shell != nil {
				return errors.New("unexpected executor footer metadata")
			}
		case "start_accepted", "start_unconfirmed", "handle_reused", "execution_modified":
			if r.Records != 0 || r.RecordsHash != "" {
				return errors.New("unexpected executor start metadata")
			}
		default:
			return errors.New("unsupported executor receipt state")
		}
	}
	return nil
}

func readExecutorObject(tx *sql.Tx, run, ref string) (executorPackage, error) {
	var p executorPackage
	if !executorRef.MatchString(ref) {
		return p, errors.New("expected a complete executor registration SHA-256 reference")
	}
	var source string
	if err := tx.QueryRow(`SELECT source_id FROM provenance_objects WHERE run_id=? AND hash=? AND object_type=?`, run, ref, executorObject).Scan(&source); err != nil {
		return p, err
	}
	if err := provenance.ReadObjectPayload(tx, run, ref, &p); err != nil {
		return p, err
	}
	if p.Schema != executorObjectSchema || p.Registration.Run != run || source != executorSource(p.Registration) || p.Hash != fmt.Sprintf("%x", sha256.Sum256([]byte(p.Receipts))) {
		return p, errors.New("executor registration scope or digest mismatch")
	}
	if p.Supported == nil || len(p.Supported) > 128 {
		return p, errors.New("invalid executor launch commitments")
	}
	for i, v := range p.Supported {
		if !executorRef.MatchString(v) || i > 0 && p.Supported[i-1] >= v {
			return p, errors.New("invalid executor launch commitment")
		}
	}
	return p, portableReceipts([]byte(p.Receipts))
}

// Commit to the sender's supported roots and the evidence that identified
// them. Later effects on a still-proven root are allowed. Removing a competing
// event in a projection must never upgrade a previously unsupported root.
func executorCommitment(l CodexExecutorLaunch) string {
	l.Effects = nil
	raw, _ := json.Marshal(l)
	return fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
}

func sourceCommitments(r CodexExecutorReport) []string {
	refs := make([]string, 0, len(r.Launches))
	for _, l := range r.Launches {
		refs = append(refs, executorCommitment(l))
	}
	slices.Sort(refs)
	return refs
}

func limitExecutorToSource(r CodexExecutorReport, supported []string) CodexExecutorReport {
	left := make(map[string]bool, len(supported))
	for _, s := range supported {
		left[s] = true
	}
	kept := make([]CodexExecutorLaunch, 0, len(r.Launches))
	for _, l := range r.Launches {
		k := executorCommitment(l)
		if left[k] {
			kept = append(kept, l)
			delete(left, k)
		}
	}
	if len(kept) != len(r.Launches) {
		r.Issues = append(r.Issues, "launch_not_supported_by_registered_snapshot")
	}
	if len(left) > 0 {
		r.Issues = append(r.Issues, "registered_launch_support_missing")
	}
	r.Launches = kept
	if len(kept) == 0 {
		r.Status = "unresolved"
	} else if len(r.Issues) > 0 {
		r.Status = "partial"
	}
	slices.Sort(r.Issues)
	return r
}

func pinExecutor(ctx context.Context, tx *sql.Tx, reg CodexExecutorRegistration, ref, renewReceipt string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO local_codex_executor_pins(host_id,observer_instance,run_id,object_ref) VALUES (?,?,?,?)
		ON CONFLICT(host_id,observer_instance) DO NOTHING`, reg.Host, reg.Observer, reg.Run, ref)
	if err != nil {
		return err
	}
	var pinned, run string
	if err = tx.QueryRowContext(ctx, `SELECT object_ref,run_id FROM local_codex_executor_pins WHERE host_id=? AND observer_instance=?`, reg.Host, reg.Observer).Scan(&pinned, &run); err != nil {
		return err
	}
	if pinned != ref || run != reg.Run {
		if renewReceipt != "" && run == reg.Run {
			old, e := readExecutorObject(tx, run, pinned)
			if e != nil {
				return e
			}
			if old.Registration == reg && old.Hash == renewReceipt {
				_, e = tx.ExecContext(ctx, `UPDATE local_codex_executor_pins SET object_ref=? WHERE object_ref=? AND run_id=?`, ref, pinned, run)
				return e
			}
		}
		return errors.New("this observer generation already has a different local registration")
	}
	return nil
}

func requireSealedExecutor(r CodexExecutorReport) error {
	if slices.Contains(r.Issues, "executor_connection_not_sealed") || slices.Contains(r.Issues, "no_executor_receipts") {
		return errors.New("a complete nonempty executor receipt sequence is required")
	}
	return nil
}

// StoreCodexExecutor is an explicit operator action, not an event ingestion
// side effect. Evidence and the local approval commit in the same transaction.
func StoreCodexExecutor(ctx context.Context, db *sql.DB, paths store.Paths, reg CodexExecutorRegistration, in io.Reader) (result CodexExecutorReport, err error) {
	if reg.Event != "" || reg.KernelArgumentsOnly {
		return result, errors.New("store the complete registration without query filters")
	}
	data, err := io.ReadAll(io.LimitReader(in, (1<<20)+1))
	if err != nil {
		return result, err
	}
	if err = portableReceipts(data); err != nil {
		return result, err
	}
	err = store.WithWriteTx(ctx, db, func(tx *sql.Tx) error {
		r, e := ReadCodexExecutor(tx, reg, bytes.NewReader(data))
		if e != nil {
			return e
		}
		if e = requireSealedExecutor(r); e != nil {
			return e
		}
		o, e := (provenance.ObjectStore{DB: db, Tx: tx, Paths: paths}).PutExternalObject(provenance.ExternalObjectInput{
			Type: executorObject, SourceID: executorSource(reg), RunID: reg.Run, Payload: map[string]any{"schema": executorObjectSchema, "registration": reg, "receipt_file_sha256": r.ReceiptHash, "sealed_receipts": string(data), "origin_launch_commitments": sourceCommitments(r)},
		})
		if e != nil {
			return e
		}
		p, e := readExecutorObject(tx, reg.Run, o.Hash)
		if e != nil {
			return e
		}
		if p.Registration != reg || p.Hash != r.ReceiptHash {
			return errors.New("executor registration changed during storage")
		}
		if e = pinExecutor(ctx, tx, reg, o.Hash, r.ReceiptHash); e != nil {
			return e
		}
		r.RegistrationRef = o.Hash
		result = r
		return nil
	})
	return result, err
}

// AcceptCodexExecutor requires the expected content hash from the receiving
// operator. Bundle import alone never approves an observer or changes a pin.
func AcceptCodexExecutor(ctx context.Context, db *sql.DB, run, ref string) (result CodexExecutorReport, err error) {
	err = store.WithWriteTx(ctx, db, func(tx *sql.Tx) error {
		p, e := readExecutorObject(tx, run, ref)
		if e != nil {
			return e
		}
		r, e := ReadCodexExecutor(tx, p.Registration, strings.NewReader(p.Receipts))
		if e != nil {
			return e
		}
		if e = requireSealedExecutor(r); e != nil {
			return e
		}
		if e = pinExecutor(ctx, tx, p.Registration, ref, ""); e != nil {
			return e
		}
		r = limitExecutorToSource(r, p.Supported)
		r.RegistrationRef = ref
		result = r
		return nil
	})
	return result, err
}
