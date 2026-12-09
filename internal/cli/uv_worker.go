package cli

import (
	"github.com/byteyellow/agentprovenance/internal/uvexec"
	"github.com/spf13/cobra"
)

func uvWorkerCmd(dataDir *string) *cobra.Command {
	var o uvexec.Options
	cmd := &cobra.Command{Use: "node-worker", Short: "dispatch local cooperative Node requests and observe enrolled workspace opens", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		db, done, err := openLocalDB(*dataDir)
		if err != nil {
			return err
		}
		defer done()
		res, err := uvexec.Execute(cmd.Context(), db, o)
		if err != nil {
			return err
		}
		return printJSON(cmd.OutOrStdout(), res)
	}}
	f := cmd.Flags()
	f.StringVar(&o.Run, "run", "", "local run ID")
	f.StringVar(&o.Session, "session", "", "local dispatch session")
	f.StringVar(&o.Node, "node", "", "absolute path to the unprivileged Node executable")
	f.StringVar(&o.Marker, "marker", "", "absolute path to the qualified cooperative marker")
	f.StringVar(&o.Workspace, "workspace", "", "enrolled ext4 directory")
	f.StringVar(&o.File, "file", "", "one existing direct file")
	f.StringVar(&o.Module, "module", "", "optional absolute CommonJS handler (defaults to read-only open and close)")
	f.BoolVar(&o.Preload, "preload", false, "wrap Node fs async operations automatically via AsyncLocalStorage without handler source edits")
	f.StringArrayVar(&o.Requests, "request", nil, "request ID to dispatch in this group (repeatable)")
	for _, k := range []string{"run", "session", "node", "marker", "workspace", "file", "request"} {
		_ = cmd.MarkFlagRequired(k)
	}
	return cmd
}
