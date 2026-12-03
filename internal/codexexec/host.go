package codexexec

// HostProcess is measured through a live pidfd in the operator's namespaces.
type HostProcess struct {
	PID       int    `json:"host_pid"`
	Parent    int    `json:"host_parent_pid"`
	Ticks     uint64 `json:"start_ticks"`
	Cgroup    uint64 `json:"cgroup_id"`
	Namespace string `json:"pid_namespace"`
	SHA256    string `json:"executable_sha256"`
}

type HostReceipt struct {
	Schema     string      `json:"schema"`
	Host       string      `json:"host_id"`
	Boot       string      `json:"boot_id"`
	ClockHz    uint64      `json:"clock_ticks_per_second"`
	Connection string      `json:"connection"`
	Client     HostProcess `json:"client"`
	Observer   HostProcess `json:"observer"`
	Digest     string      `json:"receipt_file_sha256"`
}

const HostSchema = "agentprov.linux_executor_peer/v1"
