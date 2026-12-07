// Optional metadata-only openat/openat2 capture. Tracing arguments and the
// ring ABI are the same on little-endian Linux arm64 and amd64; no pt_regs.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "../sensor_wire.h"

char LICENSE[] SEC("license") = "GPL";
const volatile __u64 ws_cgroup, ws_inode, ws_limit, ws_missing_limit;
const volatile __u64 ws_repeat_ns;
const volatile __u32 ws_mount;
const volatile __u64 ws_pidns_dev, ws_pidns_ino;
const volatile __u32 ws_setup_tid, ws_root_fd;
#define DEPTH 32
#define NAMEBUF 512
enum { STARTED, OUTSIDE, UNVERIFIED, FAILED_UNRESOLVED, CONTEXT_LOSS,
       CANDIDATES, KERNEL_BUDGET, RING_LOSS, AMBIGUOUS, SENT, TASK_EXIT, MOVED_SCOPE,
       MISS_CANDIDATES, MISS_BUDGET, MISS_RING_LOSS, MISS_SENT,
       DIR_THROTTLE, LOOKUP_THROTTLE, READ_THROTTLE, STAT_COUNT };
enum { UNSEEN, VERIFIED, EXCLUDED, UNKNOWN };
struct enter_ctx { __u64 header; __s32 nr; __u32 pad; __u64 args[6]; };
// One map per pinned cgroup and mount. This is an admission key, never an
// ownership assertion. It is not exported, including for excluded files.
struct read_key {
    char raw[256];
    __u64 task, birth, object, flags, resolve;
    __s32 nr, dirfd, result;
    __u32 mode;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 4096);
    __type(key, struct read_key); __type(value, __u64);
} ws_recent SEC(".maps");
struct rate_state { __u64 birth, deadline; };
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 4096);
    __type(key, __u64); __type(value, struct rate_state);
} ws_activity SEC(".maps");
struct call {
    __u64 birth, start, flags, resolve, object, user_name;
    __s32 nr, dirfd, installed_fd;
    __u32 visits, status, used, depth, mode;
    __u64 lookup_nd, lookup_dir, lookup_mnt;
    __u32 lookup_seq, missing;
    // The verifier bounds the helper's offset and length independently.
    // Only the first NAMEBUF bytes are valid or ever exported.
    struct read_key key;
    char names[NAMEBUF+255];
};
static const struct call empty_call = {};
struct walk { __u64 address[DEPTH+1]; __u32 seq[DEPTH+1]; };
struct root_ref { __u64 mount, dentry; };
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
    __type(key, __u32); __type(value, struct root_ref);
} ws_root SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 24);
} events SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096);
    __type(key, __u64); __type(value, struct syscall_ctx);
} syscall_calls SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 2048);
    __type(key, __u64); __type(value, struct call);
} ws_pending SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 1);
    __type(key, __u32); __type(value, struct walk);
} ws_walk SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, STAT_COUNT);
    __type(key, __u32); __type(value, __u64);
} ws_stats SEC(".maps");

static __always_inline __u64 inc(__u32 k) {
    __u64 *v = bpf_map_lookup_elem(&ws_stats, &k);
    return v ? __sync_fetch_and_add(v, 1) : ~0ULL;
}
// One F_GETFD on the sensor's own pinned handle enrolls the actual root.
// Inode numbers alone can be reused across subvolumes on a single mount.
SEC("tp/syscalls/sys_enter_fcntl") int ws_pin(struct enter_ctx *ctx) {
    if (ctx->args[0]!=ws_root_fd || ctx->args[1]!=1) return 0;
    struct bpf_pidns_info ns={};
    if (bpf_get_ns_current_pid_tgid(ws_pidns_dev,ws_pidns_ino,&ns,sizeof(ns)) || ns.pid!=ws_setup_tid) return 0;
    struct task_struct *t=(void *)bpf_get_current_task();
    struct fdtable *ft=BPF_CORE_READ(t,files,fdt); struct file *file=0;
    if (!ft || ws_root_fd>=BPF_CORE_READ(ft,max_fds)) return 0;
    struct file **fds=BPF_CORE_READ(ft,fd);
    if (!fds || bpf_probe_read_kernel(&file,sizeof(file),fds+ws_root_fd) || !file) return 0;
    struct vfsmount *v=BPF_CORE_READ(file,f_path.mnt);
    struct dentry *d=BPF_CORE_READ(file,f_path.dentry);
    if (!v || !d || BPF_CORE_READ(d,d_inode,i_ino)!=ws_inode) return 0;
    struct mount *mnt=(void *)v-bpf_core_field_offset(struct mount,mnt);
    if (BPF_CORE_READ(mnt,mnt_id)!=ws_mount) return 0;
    struct root_ref root={.mount=(__u64)v,.dentry=(__u64)d}; __u32 zero=0;
    bpf_map_update_elem(&ws_root,&zero,&root,BPF_ANY);
    return 0;
}
static __always_inline int left_scope(__u64 id) {
    if (bpf_map_lookup_elem(&ws_pending,&id) && bpf_map_delete_elem(&ws_pending,&id)==0) inc(MOVED_SCOPE);
    return 0;
}
static __always_inline int begin(struct enter_ctx *ctx, int two) {
    __u64 id = bpf_get_current_pid_tgid();
    if (bpf_get_current_cgroup_id() != ws_cgroup) return left_scope(id);
    if (bpf_map_lookup_elem(&ws_pending, &id)) {
        inc(CONTEXT_LOSS); bpf_map_delete_elem(&ws_pending,&id);
    }
    __u64 flags=ctx->args[2], resolve=0;
    if (two) {
        struct { __u64 flags, mode, resolve; } how = {};
        if (ctx->args[3]<sizeof(how) || bpf_probe_read_user(&how,sizeof(how),(void *)ctx->args[2])) {
            inc(UNVERIFIED); return 0;
        }
        flags=how.flags; resolve=how.resolve;
    }
    if (flags & (3 | 00000100 | 00001000)) return 0; // write/create/truncate
    if ((flags & 010000000) && !ws_repeat_ns) return 0; // O_PATH: balanced metadata only
    inc(STARTED);
    __u32 k=CANDIDATES;
    __u64 *spent=bpf_map_lookup_elem(&ws_stats,&k);
    if (!spent || *spent>=ws_limit) {
        if (!ws_missing_limit) { inc(KERNEL_BUDGET); return 0; }
        __u32 mk=MISS_CANDIDATES;
        __u64 *miss=bpf_map_lookup_elem(&ws_stats,&mk);
        if (!miss || *miss>=ws_missing_limit) { inc(KERNEL_BUDGET); return 0; }
    }
    if (bpf_map_update_elem(&ws_pending,&id,&empty_call,BPF_NOEXIST)) { inc(CONTEXT_LOSS); return 0; }
    struct call *c=bpf_map_lookup_elem(&ws_pending,&id);
    if (!c) return 0;
    struct task_struct *t=(void *)bpf_get_current_task();
    c->birth=BPF_CORE_READ(t,start_time); c->start=bpf_ktime_get_ns();
    c->flags=flags; c->resolve=resolve; c->nr=ctx->nr; c->dirfd=ctx->args[0];
    c->user_name=ctx->args[1];
    long n=bpf_probe_read_user_str(c->key.raw,sizeof(c->key.raw),(void *)c->user_name);
    if (n<=0 || n>=sizeof(c->key.raw)) c->key.raw[0]=0;
    return 0;
}
SEC("tp/syscalls/sys_enter_openat") int ws_open(struct enter_ctx *ctx) { return begin(ctx,0); }
SEC("tp/syscalls/sys_enter_openat2") int ws_open2(struct enter_ctx *ctx) { return begin(ctx,1); }

// Confirm the actual mount and the pinned workspace inode. Snapshot every
// dentry's rename sequence and verify the chain again after reading its names.
static __noinline int capture_path(struct call *c,struct vfsmount *v,struct dentry *d) {
    __u32 zero=0, pos=0, depth=0;
    struct root_ref *root=bpf_map_lookup_elem(&ws_root,&zero);
    if (!root || !root->dentry || !root->mount) return UNKNOWN;
    if (!v) return UNKNOWN;
    if ((__u64)v!=root->mount) return EXCLUDED;
    struct dentry *limit=BPF_CORE_READ(v,mnt_root);
    struct walk *w=bpf_map_lookup_elem(&ws_walk,&zero);
    if (!w || !limit || !d) return UNKNOWN;
    int found=0;
    for (__u32 i=0; i<=DEPTH; i++) {
        __u32 seq;
        if (!d || bpf_core_read(&seq,sizeof(seq),&d->d_seq.seqcount.sequence) || (seq&1)) return UNKNOWN;
        w->address[i]=(__u64)d; w->seq[i]=seq;
        struct inode *ino=BPF_CORE_READ(d,d_inode);
        __u64 number=BPF_CORE_READ(ino,i_ino);
        if (!ino || !number || !BPF_CORE_READ(ino,i_nlink)) return UNKNOWN;
        if (!i) { c->object=number; c->mode=BPF_CORE_READ(ino,i_mode)&0170000; }
        if ((__u64)d==root->dentry) {
            if (number!=ws_inode) return UNKNOWN;
            depth=i; found=1; break;
        }
        if (d==limit) return EXCLUDED;
        if (i==DEPTH) return UNKNOWN;
        struct qstr q={};
        if (bpf_core_read(&q,sizeof(q),&d->d_name)) return UNKNOWN;
        __u32 n=q.len;
        if (!q.name || !n || n>255 || pos>=NAMEBUF || n>=NAMEBUF-pos) return UNKNOWN;
        if (bpf_probe_read_kernel(&c->names[pos & (NAMEBUF-1)],n,(void *)q.name)) return UNKNOWN;
        pos+=n; c->names[pos & (NAMEBUF-1)]=0; pos++;
        struct dentry *p=BPF_CORE_READ(d,d_parent);
        if (p==d) return EXCLUDED;
        d=p;
    }
    if (!found || (c->mode!=0100000 && c->mode!=0040000)) return UNKNOWN;
    for (__u32 i=0; i<=DEPTH; i++) {
        if (i>depth) break;
        __u32 seq;
        struct dentry *saved=(void *)w->address[i];
        if (bpf_core_read(&seq,sizeof(seq),&saved->d_seq.seqcount.sequence) || seq!=w->seq[i]) return UNKNOWN;
    }
    c->used=pos; c->depth=depth;
    return VERIFIED;
}
SEC("fentry/fd_install") int ws_install(__u64 *ctx) {
    __u64 id=bpf_get_current_pid_tgid();
    if (bpf_get_current_cgroup_id()!=ws_cgroup) return left_scope(id);
    struct call *c=bpf_map_lookup_elem(&ws_pending,&id);
    if (!c) return 0;
    struct task_struct *t=(void *)bpf_get_current_task();
    if (!c->birth || c->birth!=BPF_CORE_READ(t,start_time)) return 0;
    if (++c->visits!=1) { c->status=UNKNOWN; return 0; }
    c->installed_fd=(__s32)ctx[0];
    struct file *f=(struct file *)ctx[1];
    if ((BPF_CORE_READ(f,f_flags) ^ c->flags) & 010000000) {
        c->status=UNKNOWN;
        return 0;
    }
    c->status=capture_path(c,BPF_CORE_READ(f,f_path.mnt),BPF_CORE_READ(f,f_path.dentry));
    if (c->status!=VERIFIED) return 0;
    // Both programs observed this very syscall on the same live task. Keep
    // the ordinary sensor's operation ID when that path was instrumented.
    struct syscall_ctx *base=bpf_map_lookup_elem(&syscall_calls,&id);
    if (base && base->task_start_ns==c->birth && base->nr==c->nr && base->kind==3 && base->start_ns)
        c->start=base->start_ns;
    if (!c->key.raw[0]) {
        long n=bpf_probe_read_user_str(c->key.raw,sizeof(c->key.raw),(void *)c->user_name);
        if (n<=0 || n>=sizeof(c->key.raw)) c->status=UNKNOWN;
    }
    return 0;
}

// Pin the identity of the final lookup, not the user's lexical path. The
// kernel may restart a lookup or follow a symlink; a later lookup supersedes
// an earlier sample. Nested/internal filenames cannot identify this syscall.
static __always_inline int lookup_start(__u64 *ctx, int path_only) {
    __u64 id=bpf_get_current_pid_tgid();
    if (bpf_get_current_cgroup_id()!=ws_cgroup) return left_scope(id);
    struct call *c=bpf_map_lookup_elem(&ws_pending,&id);
    if (!c || !!(c->flags & 010000000)!=path_only) return 0;
    c->missing=0; c->lookup_nd=0;
    struct nameidata *nd=(void *)ctx[0];
    if (!nd || BPF_CORE_READ(nd,last_type)!=0 || BPF_CORE_READ(nd,dfd)!=c->dirfd ||
        (__u64)BPF_CORE_READ(nd,name,uptr)!=c->user_name) return 0;
    struct dentry *d=BPF_CORE_READ(nd,path.dentry);
    __u32 seq;
    if (!d || bpf_core_read(&seq,sizeof(seq),&d->d_seq.seqcount.sequence) || (seq&1)) return 0;
    c->lookup_dir=(__u64)d; c->lookup_mnt=(__u64)BPF_CORE_READ(nd,path.mnt);
    c->lookup_seq=seq; c->lookup_nd=(__u64)nd;
    return 0;
}
static __always_inline int lookup_end(__u64 *ctx, int path_only) {
    __u64 id=bpf_get_current_pid_tgid();
    if (bpf_get_current_cgroup_id()!=ws_cgroup) return left_scope(id);
    struct call *c=bpf_map_lookup_elem(&ws_pending,&id);
    struct nameidata *nd=(void *)ctx[0];
    if (!c || !!(c->flags & 010000000)!=path_only || !nd || c->lookup_nd!=(__u64)nd || c->visits) return 0;
    struct dentry *d=BPF_CORE_READ(nd,path.dentry);
    struct vfsmount *m=BPF_CORE_READ(nd,path.mnt);
    __u32 seq;
    if (!d || (__u64)d!=c->lookup_dir || (__u64)m!=c->lookup_mnt ||
        bpf_core_read(&seq,sizeof(seq),&d->d_seq.seqcount.sequence) || seq!=c->lookup_seq) return 0;
    struct qstr leaf={};
    if (bpf_core_read(&leaf,sizeof(leaf),&nd->last) || !leaf.name || !leaf.len || leaf.len>255) return 0;
    const char *original=BPF_CORE_READ(nd,name,name);
    long n=bpf_probe_read_kernel_str(c->key.raw,sizeof(c->key.raw),original);
    // Only the original final component: a symlink expansion's buffer is not
    // the syscall's filename. Require an exact, untruncated kernel string.
    if (n<=1 || n>=sizeof(c->key.raw) || leaf.len>=n ||
        (__u64)leaf.name!=(__u64)original+n-1-leaf.len) return 0;
    if (capture_path(c,m,d)!=VERIFIED || c->mode!=0040000) return 0;
    if (bpf_core_read(&seq,sizeof(seq),&d->d_seq.seqcount.sequence) || seq!=c->lookup_seq) return 0;
    c->missing=1;
    return 0;
}
SEC("fentry/open_last_lookups") int ws_lookup_in(__u64 *ctx) { return lookup_start(ctx,0); }
SEC("fexit/open_last_lookups") int ws_lookup_out(__u64 *ctx) {
    return (__s64)ctx[3]==-2 ? lookup_end(ctx,0) : 0;
}
// O_PATH bypasses open_last_lookups. Only the original final component
// qualifies, even when walk_component also traverses a symlink or a parent.
SEC("fentry/walk_component") int ws_path_in(__u64 *ctx) {
    if (bpf_get_current_cgroup_id()!=ws_cgroup) return 0;
    return lookup_start(ctx,1);
}
SEC("fexit/walk_component") int ws_path_out(__u64 *ctx) {
    return (__s64)ctx[2]==-2 ? lookup_end(ctx,1) : 0;
}
// Charge verified opens to this thread only. A short, sparse retry is often a
// separate operation. Limit repeats only after a burst or under ring pressure.
static __always_inline int busy(struct call *c, __u64 id) {
    const __u64 unit=1000000, burst=16*unit;
    struct rate_state *r=bpf_map_lookup_elem(&ws_activity,&id);
    if (!r) {
        struct rate_state first={c->birth,c->start+unit};
        bpf_map_update_elem(&ws_activity,&id,&first,BPF_ANY);
        return 0;
    }
    __u64 debt=r->birth==c->birth && r->deadline>c->start ? r->deadline-c->start : 0;
    r->birth=c->birth;
    r->deadline=c->start+(debt+unit>burst ? burst : debt+unit);
    return debt+unit>burst;
}
static __always_inline int throttled(struct call *c, __u64 id, __s32 result) {
    struct read_key *key = &c->key;
    key->task=id; key->birth=c->birth; key->object=c->object; key->flags=c->flags;
    key->resolve=c->resolve; key->nr=c->nr; key->dirfd=c->dirfd;
    key->mode=c->mode; key->result=result;
    int hot=busy(c,id);
    __u64 *last=bpf_map_lookup_elem(&ws_recent,key);
    int repeat=last && c->start>=*last && c->start-*last<ws_repeat_ns;
    int limited=repeat && hot;
    // Under backpressure reserve the last quarter of the ordinary ring for
    // first-time file reads. The high-priority ring is completely independent.
    if (!limited && (repeat || c->mode==0040000))
        limited=bpf_ringbuf_query(&events,BPF_RB_AVAIL_DATA) >=
                bpf_ringbuf_query(&events,BPF_RB_RING_SIZE)*3/4;
    if (limited)
        inc(result<0 ? LOOKUP_THROTTLE : c->mode==0040000 ? DIR_THROTTLE : READ_THROTTLE);
    return limited;
}

static __always_inline int finish(struct trace_event_raw_sys_exit *ctx) {
    __u64 id=bpf_get_current_pid_tgid();
    if (bpf_get_current_cgroup_id()!=ws_cgroup) return left_scope(id);
    struct call *c=bpf_map_lookup_elem(&ws_pending,&id);
    if (!c) return 0;
    struct task_struct *t=(void *)bpf_get_current_task();
    if (!c->birth || c->birth!=BPF_CORE_READ(t,start_time) || c->nr!=(__s32)ctx->id) inc(CONTEXT_LOSS);
    else {
        int missing=ctx->ret<0;
        if (missing) {
            if (!ws_missing_limit || ctx->ret!=-2 || !c->missing || c->visits) { inc(FAILED_UNRESOLVED); goto done; }
        } else {
            if (c->visits!=1 || c->installed_fd!=ctx->ret) { inc(AMBIGUOUS); goto done; }
            if (c->status==EXCLUDED) { inc(OUTSIDE); goto done; }
            if (c->status!=VERIFIED) { inc(UNVERIFIED); goto done; }
        }
        if (ws_repeat_ns && throttled(c,id,ctx->ret)) goto done;
        if (missing) {
            if (inc(MISS_CANDIDATES)>=ws_missing_limit) { inc(MISS_BUDGET); goto done; }
        } else if (inc(CANDIDATES)>=ws_limit) {
            inc(KERNEL_BUDGET); goto done;
        }
        struct sensor_event *e=bpf_ringbuf_reserve(&events,sizeof(*e),0);
        if (!e) inc(missing?MISS_RING_LOSS:RING_LOSS);
        else {
            __builtin_memset(e,0,sizeof(*e));
            e->kind=19; e->pid=id>>32; e->tid=(__u32)id; e->ppid=BPF_CORE_READ(t,real_parent,tgid);
            e->thread_start_ns=c->birth; e->process_start_ns=BPF_CORE_READ(t,group_leader,start_time);
            e->parent_start_ns=BPF_CORE_READ(t,real_parent,group_leader,start_time);
            e->cgroup_id=ws_cgroup; e->ktime_ns=bpf_ktime_get_ns(); bpf_get_current_comm(e->comm,sizeof(e->comm));
            e->syscall_kind=3; e->syscall_nr=c->nr; e->syscall_start_ns=c->start; e->syscall_result=ctx->ret;
            e->dirfd=c->dirfd; e->op_flags=c->flags; e->open_resolve=c->resolve;
            e->scope_id=ws_mount; e->conn=c->object; e->raw_exit_status=c->mode;
            e->daddr=c->used; e->dport=c->depth;
            __builtin_memcpy(e->args,c->names,NAMEBUF); __builtin_memcpy(e->path,c->key.raw,sizeof(e->path));
            bpf_ringbuf_submit(e,0); inc(missing?MISS_SENT:SENT);
            // Never suppress a retry if the first reservation failed.
            if (ws_repeat_ns)
                bpf_map_update_elem(&ws_recent,&c->key,&c->start,BPF_ANY);
        }
    }
done:
    bpf_map_delete_elem(&ws_pending,&id);
    return 0;
}
SEC("tp/syscalls/sys_exit_openat") int ws_return(struct trace_event_raw_sys_exit *ctx) { return finish(ctx); }
SEC("tp/syscalls/sys_exit_openat2") int ws_return2(struct trace_event_raw_sys_exit *ctx) { return finish(ctx); }
SEC("tp/sched/sched_process_exit") int ws_exit(void *ctx) {
    __u64 id=bpf_get_current_pid_tgid();
    if (bpf_map_delete_elem(&ws_pending,&id)==0) inc(TASK_EXIT);
    return 0;
}
