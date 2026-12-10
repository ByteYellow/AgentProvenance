// Metadata only. Work addresses never leave these private, short-lived maps.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";
const volatile __u32 pid, mount_id, image_dev;
const volatile __u64 start_ticks, image_ino, root_ino, file_ino, work_offset;
struct stats {
    __u64 birth, mm, phase, bad, submits, queued, takes, returns, count, reused;
};
struct owner { __u64 gen, address; __u32 token, claimed; };
struct call { __u64 start; __s64 installed; __u32 flags; __u32 pad; };
struct row { __u64 start, gen, thread_birth; __u32 tid, token; __s32 fd; __u32 in_worker; __u32 flags; __u32 pad; };
#define MAP(n,t,k,v,limit) struct { __uint(type,t); __uint(max_entries,limit); \
    __type(key,k); __type(value,v); } n SEC(".maps")
MAP(state,BPF_MAP_TYPE_ARRAY,__u32,struct stats,1);
MAP(marks,BPF_MAP_TYPE_HASH,__u32,__u32,64);
MAP(pending,BPF_MAP_TYPE_HASH,__u64,struct owner,1024);
MAP(seen,BPF_MAP_TYPE_HASH,__u64,__u32,1024);
MAP(workers,BPF_MAP_TYPE_HASH,__u32,struct owner,1024);
MAP(tokens,BPF_MAP_TYPE_HASH,__u32,__u32,1024);
MAP(opens,BPF_MAP_TYPE_HASH,__u32,struct call,1024);
MAP(rows,BPF_MAP_TYPE_ARRAY,__u32,struct row,1024);

static __always_inline struct stats *member(void) {
    if (bpf_get_current_pid_tgid() >> 32 != pid) return 0;
    __u32 z=0;
    struct stats *s=bpf_map_lookup_elem(&state,&z);
    if (!s || s->phase!=1 || s->bad) return 0;
    struct task_struct *t=(void *)bpf_get_current_task();
    if ((__u64)BPF_CORE_READ(t,mm)!=s->mm ||
        BPF_CORE_READ(t,group_leader,start_boottime)!=s->birth) return 0;
    return s;
}

// A PID-specific uprobe on the first-party marker opens and seals the epoch.
SEC("uprobe.multi") int mark(struct pt_regs *r) {
    __u64 id=bpf_get_current_pid_tgid();
    if (id>>32!=pid || (__u32)id!=pid) return 0;
    __u32 zero=0, token=PT_REGS_PARM1(r), tid=id;
    struct stats *s=bpf_map_lookup_elem(&state,&zero);
    if (!s) return 0;
    if (!s->phase) {
        struct task_struct *t=(void *)bpf_get_current_task();
        struct inode *ino=BPF_CORE_READ(t,mm,exe_file,f_inode);
        __u64 birth=BPF_CORE_READ(t,start_boottime);
        if (token || birth/10000000!=start_ticks || BPF_CORE_READ(ino,i_ino)!=image_ino ||
            BPF_CORE_READ(ino,i_sb,s_dev)!=image_dev) { s->bad=1; return 0; }
        s->birth=birth; s->mm=(__u64)BPF_CORE_READ(t,mm); s->phase=1;
        return 0;
    }
    if (!member()) return 0;
    if (token==0xffffffff) { s->phase=2; return 0; }
    if (!token) { bpf_map_delete_elem(&marks,&tid); return 0; }
    __u32 *owner_tid=bpf_map_lookup_elem(&tokens,&token);
    if (!owner_tid) {
        if (bpf_map_update_elem(&tokens,&token,&tid,BPF_NOEXIST)) { s->bad=1; return 0; }
    } else if (*owner_tid!=tid) {
        s->bad=1; return 0;
    }
    if (bpf_map_update_elem(&marks,&tid,&token,BPF_NOEXIST)) s->bad=1;
    return 0;
}

static __always_inline int submit(__u64 key, int queue) {
    struct stats *s=member();
    if (!s) return 0;
    __u32 tid=bpf_get_current_pid_tgid();
    if (!key || bpf_map_lookup_elem(&pending,&key)) { s->bad=1; return 0; }
    __u32 *token=bpf_map_lookup_elem(&marks,&tid);
    if (!token) return 0;
    struct owner o={.token=*token,.address=key,.gen=__sync_fetch_and_add(&s->submits,1)+1};
    if (bpf_map_lookup_elem(&seen,&key)) __sync_fetch_and_add(&s->reused,1);
    else if (bpf_map_update_elem(&seen,&key,&tid,BPF_NOEXIST)) s->bad=1;
    if (queue) __sync_fetch_and_add(&s->queued,1);
    if (bpf_map_update_elem(&pending,&key,&o,BPF_NOEXIST)) s->bad=1;
    return 0;
}
SEC("uprobe.multi") int put(struct pt_regs *r) { return submit(PT_REGS_PARM2(r),0); }
SEC("tp/sched/sched_process_exec") int replaced(void *ctx) {
    if (bpf_get_current_pid_tgid()>>32!=pid) return 0;
    __u32 z=0;
    struct stats *s=bpf_map_lookup_elem(&state,&z);
    if (s && s->phase!=2) s->bad=1;
    return 0;
}
SEC("uprobe.multi") int queued(struct pt_regs *r) { return submit(PT_REGS_PARM2(r)+work_offset,1); }
SEC("uprobe.multi") int take(struct pt_regs *r) {
    struct stats *s=member();
    if (!s) return 0;
    __u64 key=PT_REGS_PARM1(r);
    __u32 tid=bpf_get_current_pid_tgid();
    if (bpf_map_lookup_elem(&workers,&tid)) { s->bad=1; return 0; }
    struct owner *o=bpf_map_lookup_elem(&pending,&key);
    if (!o) {
        struct owner unmarked={};
        if (bpf_map_update_elem(&workers,&tid,&unmarked,BPF_NOEXIST)) s->bad=1;
        return 0;
    }
    if (__sync_val_compare_and_swap(&o->claimed,0,1) ||
        bpf_map_update_elem(&workers,&tid,o,BPF_NOEXIST)) s->bad=1;
    __sync_fetch_and_add(&s->takes,1);
    return 0;
}
SEC("uprobe.multi") int done(struct pt_regs *r) {
    struct stats *s=member();
    if (!s) return 0;
    __u32 tid=bpf_get_current_pid_tgid();
    struct owner *o=bpf_map_lookup_elem(&workers,&tid);
    if (o) {
        __u64 key=o->address;
        if (o->gen) {
            if (bpf_map_delete_elem(&pending,&key)) s->bad=1;
            __sync_fetch_and_add(&s->returns,1);
        }
        if (bpf_map_delete_elem(&workers,&tid)) s->bad=1;
    }
    return 0;
}

SEC("tp/syscalls/sys_enter_openat") int opening(struct trace_event_raw_sys_enter *x) {
    struct stats *s=member();
    if (!s || (x->args[2] & 010000000)) return 0;
    __u32 tid=bpf_get_current_pid_tgid();
    struct call call={.start=bpf_ktime_get_ns(),.installed=-1,.flags=(__u32)x->args[2]};
    if (bpf_map_update_elem(&opens,&tid,&call,BPF_NOEXIST)) s->bad=1;
    return 0;
}
SEC("fentry/fd_install") int install(__u64 *ctx) {
    struct stats *s=member();
    if (!s) return 0;
    __u32 tid=bpf_get_current_pid_tgid();
    struct call *call=bpf_map_lookup_elem(&opens,&tid);
    if (!call) return 0;
    struct file *f=(void *)ctx[1];
    struct dentry *d=BPF_CORE_READ(f,f_path.dentry);
    struct vfsmount *v=BPF_CORE_READ(f,f_path.mnt);
    struct mount *m=(void *)v-bpf_core_field_offset(struct mount,mnt);
    __u32 seq=BPF_CORE_READ(d,d_seq.seqcount.sequence);
    if (seq&1 || BPF_CORE_READ(m,mnt_id)!=mount_id ||
        BPF_CORE_READ(d,d_inode,i_ino)!=file_ino || BPF_CORE_READ(d,d_parent,d_inode,i_ino)!=root_ino ||
        BPF_CORE_READ(d,d_seq.seqcount.sequence)!=seq) return 0;
    call->installed=(__s32)ctx[0];
    return 0;
}
SEC("tp/syscalls/sys_exit_openat") int result(struct trace_event_raw_sys_exit *x) {
    struct stats *s=member();
    if (!s) return 0;
    __u32 tid=bpf_get_current_pid_tgid();
    struct call *call=bpf_map_lookup_elem(&opens,&tid);
    if (!call) return 0;
    if (x->ret>=0 && call->installed==x->ret) {
        struct task_struct *task=(void *)bpf_get_current_task();
        struct row row={.start=call->start,.tid=tid,.fd=x->ret,.thread_birth=BPF_CORE_READ(task,start_boottime),.flags=call->flags};
        struct owner *o=bpf_map_lookup_elem(&workers,&tid);
        if (o) { row.in_worker=1; row.token=o->token; row.gen=o->gen; }
        __u32 i=__sync_fetch_and_add(&s->count,1);
        if (i>=1024 || bpf_map_update_elem(&rows,&i,&row,BPF_EXIST)) s->bad=1;
    }
    bpf_map_delete_elem(&opens,&tid);
    return 0;
}
