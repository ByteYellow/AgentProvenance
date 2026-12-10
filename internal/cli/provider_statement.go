package cli

import (
	"encoding/json"
	"fmt"

	"github.com/byteyellow/agentprovenance/internal/attest"
	"github.com/byteyellow/agentprovenance/internal/handoff"
	"github.com/byteyellow/agentprovenance/internal/store"
	"github.com/spf13/cobra"
)

func forensicsProviderStatementCmd(dataDir, daemonURL *string) *cobra.Command {
	var run, ref, verifier string
	cmd := &cobra.Command{Use: "record-provider-statement <statement.dsse.json>", Args: cobra.ExactArgs(1),
		Short: "verify a provider request status against a local receiver admission",
		RunE: func(cmd *cobra.Command, args []string) error {
			if *daemonURL != "" {
				return fmt.Errorf("provider statement import requires the local receiver store")
			}
			raw, err := readExecutionEnvelope(args[0])
			if err != nil {
				return err
			}
			pub, err := attest.LoadPublicKeyHex(verifier)
			if err != nil {
				return err
			}
			paths, err := store.Init(*dataDir)
			if err != nil {
				return err
			}
			db, err := store.Open(paths)
			if err != nil {
				return err
			}
			defer db.Close()
			result, err := handoff.RecordProviderStatement(cmd.Context(), db, paths, run, ref, pub, raw)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		}}
	cmd.Flags().StringVar(&run, "run", "", "source run of the independently recorded receiver admission")
	cmd.Flags().StringVar(&ref, "admission-ref", "", "content hash of the receiver admission")
	cmd.Flags().StringVar(&verifier, "pub-key", "", "path to hex-encoded ed25519 provider public key file pinned by that admission")
	for _, flag := range []string{"run", "admission-ref", "pub-key"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}
