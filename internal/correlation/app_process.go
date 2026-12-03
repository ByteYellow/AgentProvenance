package correlation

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
	NativeShellProofType       = "native_shell_launch_proof"
)
