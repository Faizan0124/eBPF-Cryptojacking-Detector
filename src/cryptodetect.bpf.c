#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

// 1. DYNAMIC THREAT INTELLIGENCE: A Kernel Hash Map for blocked IPs
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, unsigned int); // IPv4 Address
    __type(value, int);        // Threat flag (1 = blocked)
    __uint(max_entries, 10000);
} blocked_ips SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

enum event_type { EVENT_PROCESS = 1, EVENT_NETWORK = 2, EVENT_FILELESS = 3 };

struct security_event {
    enum event_type type;
    int pid;
    char comm[16];
    unsigned int daddr;
    unsigned short dport;
    unsigned long long cgroup_id; // 2. CONTAINER AWARENESS
    int is_threat;
};

// Process Tracking
SEC("tracepoint/sched/sched_process_exec")
int trace_sched_exec(struct trace_event_raw_sched_process_exec *ctx) {
    struct security_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) return 0;

    event->type = EVENT_PROCESS;
    event->pid = bpf_get_current_pid_tgid() >> 32;
    event->cgroup_id = bpf_get_current_cgroup_id(); // Map to Docker/K8s pod
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    event->is_threat = 0;

    bpf_ringbuf_submit(event, 0);
    return 0;
}

// Network Hook (Now equipped with Threat Intel Lookup)
SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(trace_tcp_v4_connect, struct sock *sk) {
    struct security_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) return 0;

    event->type = EVENT_NETWORK;
    event->pid = bpf_get_current_pid_tgid() >> 32;
    event->cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    
    event->daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    event->dport = BPF_CORE_READ(sk, __sk_common.skc_dport);

    // Look up the destination IP in our dynamic threat intelligence map
    int *blocked = bpf_map_lookup_elem(&blocked_ips, &event->daddr);
    event->is_threat = (blocked != NULL); // Flagged instantly in kernel space

    bpf_ringbuf_submit(event, 0);
    return 0;
}

// 4. DEEP TELEMETRY: Catching memory-injected fileless malware
SEC("tracepoint/syscalls/sys_enter_memfd_create")
int trace_memfd_create(struct trace_event_raw_sys_enter *ctx) {
    struct security_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) return 0;

    event->type = EVENT_FILELESS;
    event->pid = bpf_get_current_pid_tgid() >> 32;
    event->cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    event->is_threat = 1; // High suspicion for anonymous memory execution

    bpf_ringbuf_submit(event, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
