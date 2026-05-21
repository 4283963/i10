#include <uapi/linux/ptrace.h>
#include <net/sock.h>
#include <bcc/proto.h>
#include <linux/tcp.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/version.h>

#define MAX_ENTRIES 10240

struct conn_key_t {
    u32 saddr;
    u32 daddr;
    u16 sport;
    u16 dport;
    u32 netns;
};

struct conn_stats_t {
    u64 packets;
    u64 bytes;
    u64 retransmits;
    u64 total_latency_us;
    u64 min_latency_us;
    u64 max_latency_us;
    u64 last_ts;
    u64 first_ts;
    u32 state;
};

struct packet_event_t {
    u32 saddr;
    u32 daddr;
    u16 sport;
    u16 dport;
    u32 netns;
    u64 latency_us;
    u64 bytes;
    u8 is_retransmit;
};

BPF_HASH(conn_stats, struct conn_key_t, struct conn_stats_t, MAX_ENTRIES);
BPF_PERF_OUTPUT(packet_events);
BPF_HASH(tcp_send_ts, struct sock *, u64, MAX_ENTRIES);

static inline u32 get_netns(struct sock *sk) {
    struct net *net = NULL;
    u32 netns_inum = 0;
    bpf_probe_read_kernel(&net, sizeof(net), &sk->__sk_common.skc_net);
    if (net) {
        bpf_probe_read_kernel(&netns_inum, sizeof(netns_inum), &net->ns.inum);
    }
    return netns_inum;
}

int trace_tcp_probe(struct pt_regs *ctx, struct sock *sk, struct sk_buff *skb) {
    if (!sk || !skb) return 0;

    struct tcphdr *th = (struct tcphdr *)(skb->data + skb_transport_offset(skb));
    struct iphdr *iph = (struct iphdr *)(skb->data + skb_network_offset(skb));

    if (!th || !iph) return 0;

    u16 sport = ntohs(th->source);
    u16 dport = ntohs(th->dest);
    u32 saddr = ntohl(iph->saddr);
    u32 daddr = ntohl(iph->daddr);
    u32 netns = get_netns(sk);

    u64 *last_send_ts = tcp_send_ts.lookup(&sk);
    u64 now = bpf_ktime_get_ns();
    u64 latency_us = 0;

    if (last_send_ts) {
        latency_us = (now - *last_send_ts) / 1000;
    }
    tcp_send_ts.update(&sk, &now);

    struct conn_key_t key = {};
    key.saddr = saddr;
    key.daddr = daddr;
    key.sport = sport;
    key.dport = dport;
    key.netns = netns;

    struct conn_stats_t *stats = conn_stats.lookup(&key);
    struct conn_stats_t zero = {};
    if (!stats) {
        stats = &zero;
    }

    struct conn_stats_t new_stats = *stats;
    new_stats.packets++;
    new_stats.bytes += skb->len;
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

    u8 is_retransmit = 0;
    if (TCP_SKB_CB(skb)->sacked & TCPCB_RETRANS) {
        new_stats.retransmits++;
        is_retransmit = 1;
    }

    conn_stats.update(&key, &new_stats);

    struct packet_event_t event = {};
    event.saddr = saddr;
    event.daddr = daddr;
    event.sport = sport;
    event.dport = dport;
    event.netns = netns;
    event.latency_us = latency_us;
    event.bytes = skb->len;
    event.is_retransmit = is_retransmit;

    packet_events.perf_submit(ctx, &event, sizeof(event));

    return 0;
}

int trace_tcp_set_state(struct pt_regs *ctx, struct sock *sk, int state) {
    if (!sk) return 0;

    u16 sport = 0, dport = 0;
    u32 saddr = 0, daddr = 0;

    bpf_probe_read_kernel(&sport, sizeof(sport), &sk->__sk_common.skc_num);
    bpf_probe_read_kernel(&dport, sizeof(dport), &sk->__sk_common.skc_dport);
    bpf_probe_read_kernel(&saddr, sizeof(saddr), &sk->__sk_common.skc_rcv_saddr);
    bpf_probe_read_kernel(&daddr, sizeof(daddr), &sk->__sk_common.skc_daddr);

    u32 netns = get_netns(sk);

    struct conn_key_t key = {};
    key.saddr = ntohl(saddr);
    key.daddr = ntohl(daddr);
    key.sport = sport;
    key.dport = ntohs(dport);
    key.netns = netns;

    struct conn_stats_t *stats = conn_stats.lookup(&key);
    if (stats) {
        struct conn_stats_t new_stats = *stats;
        new_stats.state = state;
        conn_stats.update(&key, &new_stats);
    } else {
        struct conn_stats_t new_stats = {};
        new_stats.state = state;
        new_stats.first_ts = bpf_ktime_get_ns() / 1000;
        new_stats.last_ts = new_stats.first_ts;
        conn_stats.update(&key, &new_stats);
    }

    return 0;
}

int trace_tcp_retransmit_skb(struct pt_regs *ctx, struct sock *sk, struct sk_buff *skb) {
    if (!sk) return 0;

    u16 sport = 0, dport = 0;
    u32 saddr = 0, daddr = 0;

    bpf_probe_read_kernel(&sport, sizeof(sport), &sk->__sk_common.skc_num);
    bpf_probe_read_kernel(&dport, sizeof(dport), &sk->__sk_common.skc_dport);
    bpf_probe_read_kernel(&saddr, sizeof(saddr), &sk->__sk_common.skc_rcv_saddr);
    bpf_probe_read_kernel(&daddr, sizeof(daddr), &sk->__sk_common.skc_daddr);

    u32 netns = get_netns(sk);

    struct conn_key_t key = {};
    key.saddr = ntohl(saddr);
    key.daddr = ntohl(daddr);
    key.sport = sport;
    key.dport = ntohs(dport);
    key.netns = netns;

    struct conn_stats_t *stats = conn_stats.lookup(&key);
    if (stats) {
        struct conn_stats_t new_stats = *stats;
        new_stats.retransmits++;
        conn_stats.update(&key, &new_stats);
    }

    return 0;
}
