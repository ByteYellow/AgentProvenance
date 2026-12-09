package cli

import (
	"io"
	"os"

	"github.com/byteyellow/agentprovenance/internal/hooksbridge"
	"github.com/spf13/cobra"
)

func residentIPCCmd(dataDir *string) *cobra.Command {
	var run, path, digest string
	cmd := &cobra.Command{Use: "resident-ipc", Short: "bind a receiver-observed local IPC reply using an independently supplied observation digest", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, 4097))
		if err != nil {
			return err
		}
		db, done, err := openLocalDB(*dataDir)
		if err != nil {
			return err
		}
		defer done()
		id, err := hooksbridge.ApproveResidentIPC(cmd.Context(), db, run, digest, raw)
		if err != nil {
			return err
		}
		return printJSON(cmd.OutOrStdout(), map[string]string{"event_id": id})
	}}
	cmd.Flags().StringVar(&run, "run", "", "selected local run")
	cmd.Flags().StringVar(&path, "observation", "", "transport receiver observation file")
	cmd.Flags().StringVar(&digest, "observer-sha256", "", "SHA-256 supplied by the operator's independent transport observer")
	for _, f := range []string{"run", "observation", "observer-sha256"} {
		_ = cmd.MarkFlagRequired(f)
	}
	return cmd
}
