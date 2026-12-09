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
	ClaudeScriptMethod         = "agentprov.claude_shell_launch/v5"
	ClaudeScriptEdgePrefix     = "agent-claude-shell-v5-"
	ClaudeInstalledMethod      = "agentprov.claude_shell_launch/v6"
	ClaudeInstalledEdgePrefix  = "agent-claude-shell-v6-"
	ClaudeSequenceMethod       = "agentprov.claude_shell_launch/v7"
	ClaudeSequenceEdgePrefix   = "agent-claude-shell-v7-"
	WorkspaceMissingMethod     = "agentprov.workspace_missing/v1"
	WorkspaceMissingEdgePrefix = "agent-workspace-missing-v1-"
	NativeShellProofType       = "native_shell_launch_proof"
	TerminalMethod             = "agentprov.codex_terminal_continuation/v1"
	TerminalEdgePrefix         = "agent-terminal-v1-"
	TerminalProofType          = "native_terminal_receipt"
	ClaudeInProcessMethod      = "agentprov.claude_inprocess_file/v1"
	ClaudeInProcessEdgePrefix  = "agent-claude-inprocess-v1-"
	ResidentExecutorMethod     = "agentprov.resident_executor/v1"
	ResidentExecutorEdgePrefix = "agent-resident-exec-v1-"
)

// Keep the proof, graph and historical-import paths on the same set of
// known versions. A future prefix must not inherit a current rule.
func ClaudeShellRules() []struct{ Prefix, Method string } {
	return []struct{ Prefix, Method string }{
		{ClaudeShellEdgePrefix, ClaudeShellMethod},
		{ClaudeCommittedEdgePrefix, ClaudeCommittedMethod},
		{ClaudeParallelEdgePrefix, ClaudeParallelMethod},
		{ClaudeSearchEdgePrefix, ClaudeSearchMethod},
		{ClaudeScriptEdgePrefix, ClaudeScriptMethod},
		{ClaudeInstalledEdgePrefix, ClaudeInstalledMethod},
		{ClaudeSequenceEdgePrefix, ClaudeSequenceMethod},
	}
}

func IsClaudeShellProof(id string) bool {
	for _, rule := range ClaudeShellRules() {
		if strings.HasPrefix(id, rule.Prefix+"proof-") {
			return true
		}
	}
	return false
}

func IsClaudeShellMethod(method string) bool {
	for _, rule := range ClaudeShellRules() {
		if method == rule.Method {
			return true
		}
	}
	return false
}

// Stored IDs distinguish generations without relabeling imported historical edges.
func AppProcessRule(id string) string {
	switch {
	case strings.HasPrefix(id, AppProcessEdgePrefix):
		return AppProcessMethod
	case strings.HasPrefix(id, NativeGenerationEdgePrefix):
		return NativeGenerationMethod
	case strings.HasPrefix(id, WorkspaceMissingEdgePrefix):
		return WorkspaceMissingMethod
	case strings.HasPrefix(id, TerminalEdgePrefix):
		return TerminalMethod
	case strings.HasPrefix(id, ClaudeInProcessEdgePrefix):
		return ClaudeInProcessMethod
	case strings.HasPrefix(id, ResidentExecutorEdgePrefix):
		return ResidentExecutorMethod
	case strings.HasPrefix(id, RuntimeHandoffEdgePrefix):
		return RuntimeHandoffMethod
	case strings.HasPrefix(id, "agent-correlation-v2-"):
		return "agentprov.command_time_process/v2"
	}
	for _, rule := range ClaudeShellRules() {
		if strings.HasPrefix(id, rule.Prefix) {
			return rule.Method
		}
	}
	return ""
}
