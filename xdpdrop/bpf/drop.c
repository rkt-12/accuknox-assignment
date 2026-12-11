// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define BLOCKED_PORT 4040

// Returns the TCP header of an IPv4/IPv6 packet, or NULL if it is not TCP.
// shortcut: IPv6 extension headers are not walked; add a loop if needed.
static __always_inline struct tcphdr *tcp_header(void *data, void *end)
{
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > end)
		return NULL;

	if (eth->h_proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = (void *)(eth + 1);
		if ((void *)(ip + 1) > end || ip->protocol != IPPROTO_TCP || ip->ihl < 5)
			return NULL;
		struct tcphdr *tcp = (void *)ip + ip->ihl * 4;
		return (void *)(tcp + 1) > end ? NULL : tcp;
	}

	if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = (void *)(eth + 1);
		if ((void *)(ip6 + 1) > end || ip6->nexthdr != IPPROTO_TCP)
			return NULL;
		struct tcphdr *tcp = (void *)(ip6 + 1);
		return (void *)(tcp + 1) > end ? NULL : tcp;
	}

	return NULL;
}

SEC("xdp")
int xdp_drop_tcp(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;

	struct tcphdr *tcp = tcp_header(data, end);
	if (tcp && tcp->dest == bpf_htons(BLOCKED_PORT))
		return XDP_DROP;
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
