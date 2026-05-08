//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP 0x0800
#define TASK_COMM_LEN 16
#define MAX_FILENAME_LEN 256

enum packet_counter {
	COUNTER_PASS = 0,
	COUNTER_DROP = 1,
	COUNTER_MAX = 2,
};

char LICENSE[] SEC("license") = "Dual MIT/GPL";

struct ipv4_lpm_key {
	__u32 prefixlen;
	__u32 addr;
};

struct exec_event {
	__u32 pid;
	__u32 tid;
	__u32 uid;
	__u32 reserved;
	__u64 timestamp_ns;
	char comm[TASK_COMM_LEN];
	char filename[MAX_FILENAME_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u8);
} ip_blacklist SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 1024);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct ipv4_lpm_key);
	__type(value, __u8);
} ip_blacklist_cidrs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, COUNTER_MAX);
	__type(key, __u32);
	__type(value, __u64);
} packet_counters SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} exec_events SEC(".maps");

struct trace_event_raw_sys_enter {
	__u64 unused;
	long id;
	unsigned long args[6];
};

static __always_inline void count_packet(enum packet_counter counter)
{
	__u32 key = counter;
	__u64 *value = bpf_map_lookup_elem(&packet_counters, &key);

	if (value)
		*value += 1;
}

SEC("xdp")
int xdp_blacklist(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct ipv4_lpm_key cidr_key;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end) {
		count_packet(COUNTER_PASS);
		return XDP_PASS;
	}

	if (eth->h_proto != bpf_htons(ETH_P_IP)) {
		count_packet(COUNTER_PASS);
		return XDP_PASS;
	}

	struct iphdr *iph = (void *)(eth + 1);
	if ((void *)(iph + 1) > data_end) {
		count_packet(COUNTER_PASS);
		return XDP_PASS;
	}

	if (iph->version != 4) {
		count_packet(COUNTER_PASS);
		return XDP_PASS;
	}

	__u32 ihl_len = iph->ihl * 4;
	if (ihl_len < sizeof(*iph)) {
		count_packet(COUNTER_PASS);
		return XDP_PASS;
	}

	if ((void *)iph + ihl_len > data_end) {
		count_packet(COUNTER_PASS);
		return XDP_PASS;
	}

	__u32 src_ip = iph->saddr;
	__u8 *blocked = bpf_map_lookup_elem(&ip_blacklist, &src_ip);
	if (blocked) {
		count_packet(COUNTER_DROP);
		return XDP_DROP;
	}

	cidr_key.prefixlen = 32;
	cidr_key.addr = src_ip;
	blocked = bpf_map_lookup_elem(&ip_blacklist_cidrs, &cidr_key);
	if (blocked) {
		count_packet(COUNTER_DROP);
		return XDP_DROP;
	}

	count_packet(COUNTER_PASS);
	return XDP_PASS;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int trace_execve(struct trace_event_raw_sys_enter *ctx)
{
	const char *filename = (const char *)ctx->args[0];
	struct exec_event *event;
	__u64 pid_tgid;
	__u64 uid_gid;

	event = bpf_ringbuf_reserve(&exec_events, sizeof(*event), 0);
	if (!event)
		return 0;
	__builtin_memset(event, 0, sizeof(*event));

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid = bpf_get_current_uid_gid();

	event->pid = pid_tgid >> 32;
	event->tid = (__u32)pid_tgid;
	event->uid = (__u32)uid_gid;
	event->timestamp_ns = bpf_ktime_get_ns();

	bpf_get_current_comm(&event->comm, sizeof(event->comm));
	bpf_probe_read_user_str(&event->filename, sizeof(event->filename), filename);

	bpf_ringbuf_submit(event, 0);
	return 0;
}
