package correlation

// A native launch is an observed kernel process generation. Its association
// with an application call is inferred and is separate from an execution scope.
const (
	// NativeImageDisplayFallback marks arguments synthesized for display from
	// an installed image path when the native input has no argument evidence.
	NativeImageDisplayFallback = "image_display_fallback"
	NativeLaunchRule           = "agentprov.native_shell_generation/v1"
	NativeLaunchPrefix         = "agent-native-launch-v1-"
	LaunchEffect               = "native_launch_effect"
	LaunchDeclaration          = "native_launch_declaration"
	LaunchInput                = "native_launch_input"
	LaunchParent               = "native_launch_parent"
	NativeChildLaunchRule      = "agentprov.native_shell_child_image/v1"
	NativeChildLaunchPrefix    = "agent-native-child-launch-v1-"
	LaunchChildEffect          = "native_launch_child_effect"
)
