// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/in.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define TASK_COMM_LEN 16
#define DEFAULT_PORT 4040

struct config {
	char comm[TASK_COMM_LEN]; // process name to restrict; empty = nobody
	__u16 port;               // the one TCP port it may use; 0 = DEFAULT_PORT
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct config);
} config_map SEC(".maps");

// Returns the config if the current task is the restricted process, else NULL.
static __always_inline struct config *target_config(void)
{
	__u32 key = 0;
	struct config *cfg = bpf_map_lookup_elem(&config_map, &key);
	if (!cfg || !cfg->comm[0])
		return NULL;

	char comm[TASK_COMM_LEN];
	bpf_get_current_comm(comm, sizeof(comm));
	for (int i = 0; i < TASK_COMM_LEN; i++) {
		if (comm[i] != cfg->comm[i])
			return NULL;
		if (!comm[i])
			break;
	}
	return cfg;
}

static __always_inline __u16 allowed_port(struct config *cfg)
{
	return cfg->port ? cfg->port : DEFAULT_PORT;
}

// Outgoing connections: the restricted process may only connect over TCP to
// the allowed port. Returning 0 makes connect() fail with EPERM.
SEC("cgroup/connect4")
int connect4(struct bpf_sock_addr *ctx)
{
	struct config *cfg = target_config();
	if (!cfg)
		return 1;
	return ctx->protocol == IPPROTO_TCP &&
	       ctx->user_port == bpf_htons(allowed_port(cfg));
}

// Incoming connections: the restricted process may only bind (listen) on the
// allowed TCP port, so nothing can reach it on any other port. Port 0 (an
// ephemeral port the kernel picks) is refused too. bind() fails with EPERM.
SEC("cgroup/bind4")
int bind4(struct bpf_sock_addr *ctx)
{
	struct config *cfg = target_config();
	if (!cfg)
		return 1;
	return ctx->protocol == IPPROTO_TCP &&
	       ctx->user_port == bpf_htons(allowed_port(cfg));
}

char LICENSE[] SEC("license") = "GPL";
