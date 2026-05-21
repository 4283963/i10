/* SPDX-License-Identifier: GPL-2.0 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define MAX_ENTRIES 10240

struct conn_key_t {
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u32 netns;
};

struct conn_stats_t {
    __u64 packets;
    __u64 bytes;
    __u64 retransmits;
    __u64 total_latency_us;
    __u64 min_latency_us;
    __u64 max_latency_us;
    __u64 last_ts;
    __u64 first_ts;
    __u32 state;
};

struct packet_event_t {
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u32 netns;
    __u64 latency_us;
    __u64 bytes;
    __u8 is_retransmit;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, struct conn_key_t);
    __type(value, struct conn_stats_t);
} conn_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} packet_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, const struct sock *);
    __type(value, __u64);
} tcp_send_ts SEC(".maps");

static inline __u32 get_netns(const struct sock *sk) {
    struct net *net = NULL;
    __u32 netns_inum = 0;

    if (!sk)
        return 0;

    net = BPF_CORE_READ(sk, __sk_common.skc_net);
    if (net) {
        netns_inum = BPF_CORE_READ(net, ns.inum);
    }

    return netns_inum;
}

static inline __u16 bpf_ntohs(__u16 val) {
    return (__u16)((val & 0xff) << 8 | (val >> 8));
}

static inline __u32 bpf_ntohl(__u32 val) {
    return (__u32)((val & 0xff) << 24 | ((val >> 8) & 0xff) << 16 |
                   ((val >> 16) & 0xff) << 8 | (val >> 24));
}

SEC("kprobe/tcp_probe")
int BPF_KPROBE(trace_tcp_probe, struct sock *sk, struct sk_buff *skb) {
    if (!sk || !skb)
        return 0;

    struct tcphdr *th;
    struct iphdr *iph;
    __u16 sport, dport;
    __u32 saddr, daddr, netns;
    __u64 *last_send_ts, now, latency_us = 0;
    struct conn_key_t key = {};
    struct conn_stats_t *stats, new_stats = {};
    struct packet_event_t *event;

    __u32 transport_offset = BPF_CORE_READ(skb, transport_header);
    __u32 network_offset = BPF_CORE_READ(skb, network_header);
    __u8 *data = BPF_CORE_READ(skb, data);

    th = (struct tcphdr *)(data + transport_offset);
    iph = (struct iphdr *)(data + network_offset);

    if (!th || !iph)
        return 0;

    sport = bpf_ntohs(BPF_CORE_READ(th, source));
    dport = bpf_ntohs(BPF_CORE_READ(th, dest));
    saddr = bpf_ntohl(BPF_CORE_READ(iph, saddr));
    daddr = bpf_ntohl(BPF_CORE_READ(iph, daddr));
    netns = get_netns(sk);

    last_send_ts = bpf_map_lookup_elem(&tcp_send_ts, &sk);
    now = bpf_ktime_get_ns();

    if (last_send_ts) {
        latency_us = (now - *last_send_ts) / 1000;
    }
    bpf_map_update_elem(&tcp_send_ts, &sk, &now, BPF_ANY);

    key.saddr = saddr;
    key.daddr = daddr;
    key.sport = sport;
    key.dport = dport;
    key.netns = netns;

    stats = bpf_map_lookup_elem(&conn_stats, &key);
    if (stats) {
        __builtin_memcpy(&new_stats, stats, sizeof(new_stats));
    }

    new_stats.packets++;
    new_stats.bytes += BPF_CORE_READ(skb, len);
    new_stats.last_ts = now / 1000;
    if (new_stats.first_ts == 0) {
        new_stats.first_ts = now / 1000;
    }

    if (latency_us > 0) {
        new_stats.total_latency_us += latency_us;
        if (new_stats.min_latency_us == 0 || latency_us < new_stats.min_latency_us) {
            new_stats.min_latency_us = latency_us;
        }
        if (latency_us > new_stats.max_latency_us) {
            new_stats.max_latency_us = latency_us;
        }
    }

    __u8 is_retransmit = 0;
    __u32 sacked = BPF_CORE_READ(skb, cb[0]);
    if (sacked & 0x1) {
        new_stats.retransmits++;
        is_retransmit = 1;
    }

    bpf_map_update_elem(&conn_stats, &key, &new_stats, BPF_ANY);

    event = bpf_ringbuf_reserve(&packet_events, sizeof(*event), 0);
    if (event) {
        event->saddr = saddr;
        event->daddr = daddr;
        event->sport = sport;
        event->dport = dport;
        event->netns = netns;
        event->latency_us = latency_us;
        event->bytes = BPF_CORE_READ(skb, len);
        event->is_retransmit = is_retransmit;
        bpf_ringbuf_submit(event, 0);
    }

    return 0;
}

SEC("kprobe/tcp_set_state")
int BPF_KPROBE(trace_tcp_set_state, struct sock *sk, int state) {
    if (!sk)
        return 0;

    __u16 sport, dport;
    __u32 saddr, daddr, netns;
    struct conn_key_t key = {};
    struct conn_stats_t *stats, new_stats = {};

    sport = BPF_CORE_READ(sk, __sk_common.skc_num);
    dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    saddr = bpf_ntohl(BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr));
    daddr = bpf_ntohl(BPF_CORE_READ(sk, __sk_common.skc_daddr));
    netns = get_netns(sk);

    key.saddr = saddr;
    key.daddr = daddr;
    key.sport = sport;
    key.dport = dport;
    key.netns = netns;

    stats = bpf_map_lookup_elem(&conn_stats, &key);
    if (stats) {
        __builtin_memcpy(&new_stats, stats, sizeof(new_stats));
    } else {
        new_stats.first_ts = bpf_ktime_get_ns() / 1000;
        new_stats.last_ts = new_stats.first_ts;
    }
    new_stats.state = state;

    bpf_map_update_elem(&conn_stats, &key, &new_stats, BPF_ANY);

    return 0;
}

SEC("kprobe/tcp_retransmit_skb")
int BPF_KPROBE(trace_tcp_retransmit_skb, struct sock *sk, struct sk_buff *skb) {
    if (!sk)
        return 0;

    __u16 sport, dport;
    __u32 saddr, daddr, netns;
    struct conn_key_t key = {};
    struct conn_stats_t *stats, new_stats = {};

    sport = BPF_CORE_READ(sk, __sk_common.skc_num);
    dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    saddr = bpf_ntohl(BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr));
    daddr = bpf_ntohl(BPF_CORE_READ(sk, __sk_common.skc_daddr));
    netns = get_netns(sk);

    key.saddr = saddr;
    key.daddr = daddr;
    key.sport = sport;
    key.dport = dport;
    key.netns = netns;

    stats = bpf_map_lookup_elem(&conn_stats, &key);
    if (stats) {
        __builtin_memcpy(&new_stats, stats, sizeof(new_stats));
        new_stats.retransmits++;
        bpf_map_update_elem(&conn_stats, &key, &new_stats, BPF_ANY);
    }

    return 0;
}

char _license[] SEC("license") = "GPL";
