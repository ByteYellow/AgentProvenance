package correlation

// A native launch is an observed kernel process generation. Its association
// with an application call is inferred and is separate from an execution scope.
const (
	NativeLaunchRule   = "agentprov.native_shell_generation/v1"
	NativeLaunchPrefix = "agent-native-launch-v1-"
	LaunchEffect       = "native_launch_effect"
	LaunchDeclaration  = "native_launch_declaration"
	LaunchInput        = "native_launch_input"
	LaunchParent       = "native_launch_parent"
)
