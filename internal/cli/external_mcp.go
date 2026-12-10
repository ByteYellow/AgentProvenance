package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
	"github.com/byteyellow/agentprovenance/internal/mcpclient"
	"github.com/byteyellow/agentprovenance/internal/store"
	"github.com/spf13/cobra"
)

func externalMCPCallCmd(dir *string) *cobra.Command {
	var o mcpclient.Options
	var input string
	var timeout time.Duration
	cmd := &cobra.Command{Use: "mcp-call [-- executable args...]", Short: "call an external MCP tool and retain its transport receipt", SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if timeout <= 0 || timeout > 10*time.Minute {
				return fmt.Errorf("MCP timeout must be positive and at most ten minutes")
			}
			o.Command = args
			o.Arguments = json.RawMessage(input)
			paths, err := store.Init(*dir)
			if err != nil {
				return err
			}
			db, err := store.Open(paths)
			if err != nil {
				return err
			}
			defer db.Close()
			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			result, err := mcpclient.Call(ctx, agentcontext.Service{DB: db, Paths: paths}, o)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		}}
	f := cmd.Flags()
	f.StringVar(&o.Run, "run", "", "record scoped MCP transport receipts under this local run")
	f.StringVar(&o.Session, "session", "", "operator-assigned session for MCP transport receipts")
	f.StringVar(&o.CallID, "call-id", "", "local harness tool call identifier")
	f.StringVar(&o.Tool, "tool", "", "external MCP tool name")
	f.StringVar(&o.Transport, "transport", "stdio", "external MCP transport: stdio, sse or streamable-http")
	f.StringVar(&o.Endpoint, "endpoint", "", "loopback MCP endpoint for HTTP transports")
	f.StringVar(&input, "input", "{}", "tool input as a JSON object")
	f.DurationVar(&timeout, "timeout", 30*time.Second, "deadline for the external MCP exchange")
	for _, key := range []string{"run", "session", "call-id", "tool"} {
		_ = cmd.MarkFlagRequired(key)
	}
	return cmd
}
