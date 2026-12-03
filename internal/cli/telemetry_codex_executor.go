package cli

import (
	"database/sql"
	"encoding/json"
	"os"

	"github.com/byteyellow/agentprovenance/internal/hooksbridge"
	"github.com/byteyellow/agentprovenance/internal/store"
	"github.com/spf13/cobra"
)

func telemetryCodexExecutorCmd(dataDir *string) *cobra.Command {
	var reg hooksbridge.CodexExecutorRegistration
	var receipts string
	cmd := &cobra.Command{Use: "codex-execution", Short: "query physical Codex launches from registered local executor evidence (JSON)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		f, err := os.Open(receipts)
		if err != nil {
			return err
		}
		defer f.Close()
		paths, err := store.Init(*dataDir)
		if err != nil {
			return err
		}
		db, err := store.Open(paths)
		if err != nil {
			return err
		}
		defer db.Close()
		tx, err := db.BeginTx(cmd.Context(), &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return err
		}
		defer tx.Rollback()
		result, err := hooksbridge.ReadCodexExecutor(tx, reg, f)
		if err != nil {
			return err
		}
		if err = tx.Commit(); err != nil {
			return err
		}
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(result)
	}}
	f := cmd.Flags()
	f.StringVar(&reg.Run, "run", "", "registered run ID")
	f.StringVar(&reg.Session, "session", "", "registered native Codex thread ID")
	f.StringVar(&reg.Host, "host", "", "registered kernel host ID")
	f.StringVar(&reg.Cgroup, "cgroup", "", "target cgroup ID")
	f.StringVar(&reg.Observer, "observer-instance", "", "registered observer boot:host-PID:birth identity")
	f.StringVar(&reg.Path, "exec-path", "", "absolute native executable path as observed in the target")
	f.StringVar(&reg.SHA256, "exec-sha256", "", "operator-verified native Codex executable SHA-256")
	f.StringVar(&receipts, "receipts", "", "one trusted local executor receipt file")
	f.StringVar(&reg.Event, "event", "", "return only evidence for this runtime event")
	f.BoolVar(&reg.KernelArgumentsOnly, "kernel-arguments-only", false, "require observed kernel arguments for the shell launch; ignore the direct-start substitute")
	for _, k := range []string{"run", "session", "host", "cgroup", "observer-instance", "exec-path", "exec-sha256", "receipts"} {
		_ = cmd.MarkFlagRequired(k)
	}
	return cmd
}
