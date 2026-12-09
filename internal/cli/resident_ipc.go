package cli

import (
	"io"
	"os"

	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/hooksbridge"
	"github.com/spf13/cobra"
)

func residentIPCCmd(dataDir *string) *cobra.Command {
	var run, path, digest, witness string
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
		var trace []byte
		if witness != "" {
			w, err := os.Open(witness)
			if err != nil {
				return err
			}
			defer w.Close()
			trace, err = io.ReadAll(io.LimitReader(w, correlation.ResidentTraceLimit+1))
			if err != nil {
				return err
			}
		}
		id, err := hooksbridge.ApproveResidentIPCWithTrace(cmd.Context(), db, run, digest, raw, trace)
		if err != nil {
			return err
		}
		result := map[string]string{"event_id": id}
		if trace != nil {
			x, _ := correlation.DecodeResidentExchange(raw)
			result["effect_id"] = correlation.ResidentEffectID(x.Protocol, x.LinuxTraceSHA)
		}
		return printJSON(cmd.OutOrStdout(), result)
	}}
	cmd.Flags().StringVar(&run, "run", "", "selected local run")
	cmd.Flags().StringVar(&path, "observation", "", "transport receiver observation file")
	cmd.Flags().StringVar(&witness, "linux-trace", "", "receiver-sealed Linux file witness from a packet pipe, Jupyter kernel, or Chromium download")
	cmd.Flags().StringVar(&digest, "observer-sha256", "", "SHA-256 supplied by the operator's independent transport observer")
	for _, f := range []string{"run", "observation", "observer-sha256"} {
		_ = cmd.MarkFlagRequired(f)
	}
	return cmd
}
