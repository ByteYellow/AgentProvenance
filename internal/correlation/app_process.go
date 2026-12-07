package correlation

import "strings"

// AppProcessMethod identifies derived app-to-runtime links, not kernel-proven
// agent identity. Keep its version in the stored edge ID for portable readers.
const (
	AppProcessMethod           = "agentprov.command_time_process/v3"
	AppProcessConfidence       = 0.8 // Attribution tier, not a calibrated probability.
	AppProcessEdgePrefix       = "agent-correlation-v3-"
	NativeGenerationMethod     = "agentprov.native_process_generation/v1"
	NativeGenerationEdgePrefix = "agent-generation-v1-"
	ClaudeShellMethod          = "agentprov.claude_shell_launch/v1"
	ClaudeShellEdgePrefix      = "agent-claude-shell-v1-"
	ClaudeCommittedMethod      = "agentprov.claude_shell_launch/v2"
	ClaudeCommittedEdgePrefix  = "agent-claude-shell-v2-"
	ClaudeParallelMethod       = "agentprov.claude_shell_launch/v3"
	ClaudeParallelEdgePrefix   = "agent-claude-shell-v3-"
	ClaudeSearchMethod         = "agentprov.claude_shell_launch/v4"
	ClaudeSearchEdgePrefix     = "agent-claude-shell-v4-"
	WorkspaceMissingMethod     = "agentprov.workspace_missing/v1"
	WorkspaceMissingEdgePrefix = "agent-workspace-missing-v1-"
	NativeShellProofType       = "native_shell_launch_proof"
	TerminalMethod             = "agentprov.codex_terminal_continuation/v1"
	TerminalEdgePrefix         = "agent-terminal-v1-"
	TerminalProofType          = "native_terminal_receipt"
)

// Stored IDs distinguish generations without relabeling imported historical edges.
func AppProcessRule(id string) string {
	switch {
	case strings.HasPrefix(id, AppProcessEdgePrefix):
		return AppProcessMethod
	case strings.HasPrefix(id, NativeGenerationEdgePrefix):
		return NativeGenerationMethod
	case strings.HasPrefix(id, ClaudeShellEdgePrefix):
		return ClaudeShellMethod
	case strings.HasPrefix(id, ClaudeCommittedEdgePrefix):
		return ClaudeCommittedMethod
	case strings.HasPrefix(id, ClaudeParallelEdgePrefix):
		return ClaudeParallelMethod
	case strings.HasPrefix(id, ClaudeSearchEdgePrefix):
		return ClaudeSearchMethod
	case strings.HasPrefix(id, WorkspaceMissingEdgePrefix):
		return WorkspaceMissingMethod
	case strings.HasPrefix(id, TerminalEdgePrefix):
		return TerminalMethod
	case strings.HasPrefix(id, "agent-correlation-v2-"):
		return "agentprov.command_time_process/v2"
	}
	return ""
}
