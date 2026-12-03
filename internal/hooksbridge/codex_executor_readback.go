package hooksbridge

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"sort"
	"strings"

	"github.com/byteyellow/agentprovenance/internal/telemetry"
)

// The local CLI and daemon use this same composition. Direct event provenance
// remains unchanged; registered executor ownership is a separate inferred fact.
func BuildEventCorrelationReport(ctx context.Context, db *sql.DB, opts telemetry.CorrelationReportOptions) (telemetry.CorrelationReport, error) {
	opts.RegisteredExecutors = func(events []telemetry.EventRecord, current map[string]*telemetry.NativeLaunchEvidence) ([]telemetry.ExecutorRegistrationStatus, error) {
		return registeredExecutorEvidence(ctx, db, opts.RunID, events, current)
	}
	return telemetry.BuildCorrelationReport(db, opts)
}

type executorCatalogRow struct{ ref, host, observer string }

func executorCatalog(ctx context.Context, tx *sql.Tx, run string) ([]executorCatalogRow, error) {
	rows, err := tx.QueryContext(ctx, `SELECT o.hash,COALESCE(p.host_id,''),COALESCE(p.observer_instance,'')
		FROM provenance_objects o LEFT JOIN local_codex_executor_pins p ON p.object_ref=o.hash AND p.run_id=o.run_id
		WHERE o.run_id=? AND o.object_type='`+executorObject+`'
		UNION ALL SELECT p.object_ref,p.host_id,p.observer_instance FROM local_codex_executor_pins p WHERE p.run_id=?
		AND NOT EXISTS (SELECT 1 FROM provenance_objects o WHERE o.hash=p.object_ref AND o.run_id=p.run_id AND o.object_type='`+executorObject+`') ORDER BY 1`, run, run)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []executorCatalogRow
	for rows.Next() {
		var r executorCatalogRow
		if err := rows.Scan(&r.ref, &r.host, &r.observer); err != nil {
			return nil, err
		}
		list = append(list, r)
	}
	return list, rows.Err()
}

func registeredExecutorEvidence(ctx context.Context, db *sql.DB, requestedRun string, events []telemetry.EventRecord, current map[string]*telemetry.NativeLaunchEvidence) ([]telemetry.ExecutorRegistrationStatus, error) {
	wanted := make(map[string]telemetry.EventRecord, len(events))
	runs := map[string]bool{}
	if requestedRun != "" {
		runs[requestedRun] = true
	}
	for _, e := range events {
		if e.RunID != "" && e.Source == "agentprov_ebpf" {
			runs[e.RunID] = true
			wanted[e.ID] = e
		}
	}
	order := make([]string, 0, len(runs))
	for r := range runs {
		order = append(order, r)
	}
	sort.Strings(order)
	if len(order) == 0 {
		return nil, nil
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var notes []telemetry.ExecutorRegistrationStatus
	for _, run := range order {
		list, err := executorCatalog(ctx, tx, run)
		if err != nil {
			return nil, err
		}
		view := codexRunRead{}
		for _, row := range list {
			note := telemetry.ExecutorRegistrationStatus{Run: run, Ref: row.ref, Status: "receiver_pin_required"}
			if row.host == "" {
				notes = append(notes, note)
				continue
			}
			p, err := readExecutorObject(tx, run, row.ref)
			if err != nil {
				return nil, err
			}
			if p.Registration.Host != row.host || p.Registration.Observer != row.observer {
				return nil, errors.New("local executor pin scope mismatch")
			}
			report, err := view.read(tx, p.Registration, strings.NewReader(p.Receipts))
			if err != nil {
				return nil, err
			}
			report = limitExecutorToSource(report, p.Supported)
			note.Status = report.Status
			note.Issues = report.Issues
			notes = append(notes, note)
			for _, launch := range report.Launches {
				for _, effect := range launch.Effects {
					e, ok := wanted[effect.ID]
					if !ok || e.RunID != run || e.EventType != effect.Type {
						continue
					}
					mergeExecutorLaunch(current, e, report, p.Registration, launch, row.ref)
				}
			}
		}
	}
	return notes, tx.Commit()
}

func mergeExecutorLaunch(current map[string]*telemetry.NativeLaunchEvidence, e telemetry.EventRecord, r CodexExecutorReport, reg CodexExecutorRegistration, l CodexExecutorLaunch, ref string) {
	v := current[e.ID]
	competingLaunch := v != nil && v.Executor != nil && (v.Executor.Registration != ref || v.Executor.Handle != l.Handle || v.Executor.Worker != l.Worker)
	if (e.ToolCallID != "" && e.ToolCallID != l.Call) || (e.SessionID != "" && e.SessionID != reg.Session) ||
		v != nil && (v.Status == "ambiguous" || v.Status == "inferred" && (v.Call != l.Call || v.Instance != l.Root || v.Session != reg.Session || competingLaunch)) {
		if v != nil && v.Status == "ambiguous" && len(v.ConflictRefs) > 0 {
			return
		}
		refs := []string{e.ID, ref, l.NativeRefs[0], l.KernelRefs[4]}
		if v != nil {
			for _, old := range []string{v.Declaration, v.Root} {
				if old != "" {
					refs = append(refs, old)
				}
			}
			if v.Executor != nil {
				refs = append(refs, v.Executor.Registration)
			}
		}
		slices.Sort(refs)
		current[e.ID] = &telemetry.NativeLaunchEvidence{Status: "ambiguous", Rule: r.Rule, ConflictRefs: slices.Compact(refs)}
		return
	}
	if v == nil || v.Status != "inferred" {
		v = &telemetry.NativeLaunchEvidence{Status: "inferred", Rule: r.Rule, Harness: "codex", Session: r.Session, Call: l.Call, Host: reg.Host,
			Boot: strings.SplitN(l.Root, ":", 2)[0], Cgroup: reg.Cgroup, PID: e.PID, Instance: l.Root, Client: l.KernelRefs[0], Root: l.KernelRefs[4], Declaration: l.NativeRefs[0]}
		current[e.ID] = v
	}
	v.Executor = &telemetry.ExecutorSupport{Rule: r.Rule, Registration: ref, ReceiptHash: r.ReceiptHash, Observer: reg.Observer, Worker: l.Worker,
		Handle: l.Handle, Terminal: l.Terminal, Turn: l.Turn, ShellBasis: l.ShellBasis, DispatchRefs: slices.Clone(l.NativeRefs), KernelRefs: slices.Clone(l.KernelRefs)}
}
