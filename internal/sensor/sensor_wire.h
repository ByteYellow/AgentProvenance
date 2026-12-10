#ifndef AGENTPROV_SENSOR_WIRE_H
#define AGENTPROV_SENSOR_WIRE_H

struct sensor_event {
	__u32 kind;
	__u32 pid;
	__u32 tid;
	__u32 ppid;
	__u64 cgroup_id;
	__u64 ktime_ns;  // capture time, independent of userspace/ingest backlog
	__u64 process_start_ns;
	__u64 parent_start_ns;
	__u64 thread_start_ns;
	__u64 syscall_start_ns;
	__s64 syscall_nr;
	__s64 syscall_result;
	__u32 syscall_kind;
	__u32 raw_exit_status;
	__u64 conn;      // tls: the SSL* pointer identifying the connection (reassembly key)
	__u64 conn_epoch; // OpenSSL capture generation; zero for untracked TLS stacks
	__u64 tls_stream; // sequence-map generation, independent of TLS object lifetime
	__u64 tls_call;   // incremented before emitting ANY chunk, including failed captures
	__u32 tls_offset;
	__u32 daddr;     // connect: dst IPv4 (net order); tls: valid bytes in this chunk
	__u16 dport;     // connect: dst port (net order); tls: 1 if the message was truncated at the chunk cap
	__s32 exit_code; // exit: process exit code; tls: total plaintext length of the call
	__u8 comm[16];
	__u8 path[256];      // exec filename / open path
	__u8 args[512]; // exec: MAX_ARGS fixed slots of argv
	__u64 op_flags;
	__u64 open_resolve;
	__s32 dirfd;
	__u32 scope_id;
	__u8 addr6[16];
	__u16 family;
};

struct syscall_ctx {
	__u64 task_start_ns;
	__u64 start_ns;
	__s64 nr;
	__u64 path_ptr;
	__u64 flags;
	__u64 resolve;
	__u32 kind;
	__s32 dirfd;
	__u32 daddr;
	__u32 scope_id;
	__u8 addr6[16];
	__u16 family;
	__u16 dport;
	__u8 path_retry;
	__u8 reserved;
	char path[256];
};

#endif
