package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/daemon"
	"github.com/byteyellow/agentprovenance/internal/hooksbridge"
	"github.com/spf13/cobra"
)

const (
	maxRuntimeHandoffLineBytes = 64 << 10
	maxRuntimeHandoffLines     = 100000
)

func telemetryImportRuntimeHandoffCmd(dataDir *string) *cobra.Command {
	var runID, path string
	var localPin, correlate, jsonOut bool
	cmd := &cobra.Command{
		Use:   "import-runtime-handoff",
		Short: "import Python/Go in-process runtime T2 handoff receipts (JSONL)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var input io.Reader
			if path == "-" {
				input = cmd.InOrStdin()
			} else {
				f, err := os.Open(path)
				if err != nil {
					return err
				}
				defer f.Close()
				input = f
			}

			scanner := bufio.NewScanner(input)
			scanner.Buffer(make([]byte, 0, 4096), maxRuntimeHandoffLineBytes)
			var receipts []correlation.RuntimeHandoffReceipt
			runIDs := map[string]bool{}
			lineNo := 0
			for scanner.Scan() {
				lineNo++
				if lineNo > maxRuntimeHandoffLines {
					return fmt.Errorf("runtime_t2_handoff input exceeds %d lines", maxRuntimeHandoffLines)
				}
				line := strings.TrimSpace(scanner.Text())
				if line == "" {
					continue
				}
				var r correlation.RuntimeHandoffReceipt
				if err := json.Unmarshal([]byte(line), &r); err != nil {
					return fmt.Errorf("line %d: invalid runtime_t2_handoff JSON: %w", lineNo, err)
				}
				if r.RunID == "" {
					r.RunID = runID
				} else if runID != "" && r.RunID != runID {
					return fmt.Errorf("line %d: receipt run_id %q does not match --run %q", lineNo, r.RunID, runID)
				}
				if r.RunID == "" {
					return fmt.Errorf("line %d: receipt missing run_id (pass --run or set run_id in JSON)", lineNo)
				}
				runIDs[r.RunID] = true
				receipts = append(receipts, r)
			}
			if err := scanner.Err(); err != nil {
				return err
			}

			db, done, err := openLocalDB(*dataDir)
			if err != nil {
				return err
			}
			defer done()
			daemon.WarnIfDaemonActive(*dataDir, cmd.ErrOrStderr(), commandLanguage(cmd))

			tx, err := db.Begin()
			if err != nil {
				return err
			}
			defer tx.Rollback()
			ids, err := hooksbridge.IngestRuntimeHandoffReceiptsWithPin(tx, receipts, localPin)
			if err != nil {
				return err
			}
			if err := tx.Commit(); err != nil {
				return err
			}

			var corrReport *hooksbridge.CorrelationReport
			if correlate {
				targetRun := runID
				if targetRun == "" && len(runIDs) == 1 {
					for k := range runIDs {
						targetRun = k
					}
				}
				if targetRun != "" {
					rep, err := hooksbridge.CorrelateSyscallsWithReport(db, targetRun)
					if err != nil {
						return err
					}
					corrReport = &rep
				}
			}

			if jsonOut {
				return printJSON(cmd.OutOrStdout(), map[string]any{
					"schema_version":     "agentprovenance.runtime_t2_handoff_import/v1",
					"run_id":             runID,
					"local_pin":          localPin,
					"read":               len(receipts),
					"ingested":           len(ids),
					"event_ids":          ids,
					"correlation_report": corrReport,
				})
			}
			edges := 0
			if corrReport != nil {
				edges = corrReport.RuntimeT2Edges
			}
			fmt.Fprintf(cmd.OutOrStdout(), commandText(cmd, "ingested=%d local_pin=%v runtime_t2_edges=%d\n"), len(ids), localPin, edges)
			if !localPin && len(ids) > 0 {
				fmt.Fprintln(cmd.ErrOrStderr(), "note: unpinned import caps attribution at Inferred; pass --local-pin for trusted local receipts")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&runID, "run", "", "run id (fills omitted receipt run_id and validates non-empty receipt run_id)")
	cmd.Flags().StringVar(&path, "file", "", "runtime_t2_handoff JSONL file path, or - for stdin")
	cmd.Flags().BoolVar(&localPin, "local-pin", false, "record local SHA-256 admission pins for trusted local receipts (unpinned imports cap at Inferred)")
	cmd.Flags().BoolVar(&correlate, "correlate", true, "run syscall attribution correlation after import")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "emit structured JSON result")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}
