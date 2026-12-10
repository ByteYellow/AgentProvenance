package cli

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/byteyellow/agentprovenance/internal/codexexec"
	"github.com/byteyellow/agentprovenance/internal/hooksbridge"
	"github.com/byteyellow/agentprovenance/internal/store"
	"github.com/spf13/cobra"
)

func telemetryCodexExecutorCmd(dataDir *string) *cobra.Command {
	var flags hooksbridge.CodexExecutorRegistration
	var receiptFile, hostDir, hostHash string
	var save bool
	cmd := &cobra.Command{Use: "codex-execution", Short: "query physical Codex launches from registered local executor evidence (JSON)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		reg, receipts := flags, receiptFile
		if hostDir != "" {
			if reg.Observer != "" || receipts != "" || hostHash == "" {
				return errors.New("host receipt requires its independent metadata hash and no manual observer or receipt file")
			}
			meta, e := readHostReceipt(filepath.Join(hostDir, "host.json"), hostHash)
			if e != nil {
				return e
			}
			reg.HostReceipt = meta
			receipts = filepath.Join(hostDir, "receipts.jsonl")
		} else if hostHash != "" || reg.Observer == "" || receipts == "" {
			return errors.New("provide a host receipt directory and digest, or both manual observer and receipts")
		}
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
		if save {
			result, err := hooksbridge.StoreCodexExecutor(cmd.Context(), db, paths, reg, f)
			if err != nil {
				return err
			}
			return printJSON(cmd.OutOrStdout(), result)
		}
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
		return printJSON(cmd.OutOrStdout(), result)
	}}
	f := cmd.Flags()
	f.StringVar(&flags.Run, "run", "", "registered run ID")
	f.StringVar(&flags.Session, "session", "", "registered native Codex thread ID")
	f.StringVar(&flags.Host, "host", "", "registered kernel host ID")
	f.StringVar(&flags.Cgroup, "cgroup", "", "target cgroup ID")
	f.StringVar(&flags.Observer, "observer-instance", "", "registered observer boot:host-PID:birth identity")
	f.StringVar(&flags.Path, "exec-path", "", "absolute native executable path as observed in the target")
	f.StringVar(&flags.SHA256, "exec-sha256", "", "operator-verified native Codex executable SHA-256")
	f.StringVar(&receiptFile, "receipts", "", "one trusted local executor receipt file")
	f.StringVar(&hostDir, "host-receipt-dir", "", "receipt directory saved by the Linux host receiver")
	f.StringVar(&hostHash, "host-receipt-sha256", "", "independently pinned SHA-256 of the receiver's host.json")
	f.BoolVar(&save, "store-evidence", false, "retain the sealed executor evidence and approve this observer locally")
	f.StringVar(&flags.Event, "event", "", "return only evidence for this runtime event")
	f.BoolVar(&flags.KernelArgumentsOnly, "kernel-arguments-only", false, "require observed kernel arguments for the shell launch; ignore the direct-start substitute")
	for _, k := range []string{"run", "session", "host", "cgroup", "exec-path", "exec-sha256"} {
		_ = cmd.MarkFlagRequired(k)
	}
	var run, ref string
	accept := &cobra.Command{Use: "accept", Short: "approve received executor evidence by its independently verified registration hash", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		paths, err := store.Init(*dataDir)
		if err != nil {
			return err
		}
		db, err := store.Open(paths)
		if err != nil {
			return err
		}
		defer db.Close()
		result, err := hooksbridge.AcceptCodexExecutor(cmd.Context(), db, run, ref)
		if err != nil {
			return err
		}
		return printJSON(cmd.OutOrStdout(), result)
	}}
	accept.Flags().StringVar(&run, "run", "", "registered run ID")
	accept.Flags().StringVar(&ref, "registration-ref", "", "expected executor registration object SHA-256")
	_ = accept.MarkFlagRequired("run")
	_ = accept.MarkFlagRequired("registration-ref")
	cmd.AddCommand(accept)
	return cmd
}

func readHostReceipt(name, digest string) (codexexec.HostReceipt, error) {
	var h codexexec.HostReceipt
	f, err := os.Open(name)
	if err != nil {
		return h, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(b) > 8192 || fmt.Sprintf("%x", sha256.Sum256(b)) != digest {
		return h, errors.New("host registration digest mismatch")
	}
	if err = json.Unmarshal(b, &h); err != nil {
		return h, err
	}
	canonical, err := json.Marshal(h)
	if err != nil || !bytes.Equal(b, append(canonical, '\n')) || h.Schema != codexexec.HostSchema {
		return h, errors.New("invalid host registration metadata")
	}
	return h, nil
}
