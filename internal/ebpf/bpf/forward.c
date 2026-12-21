// Hyperion IMS: in-kernel media forwarding.
//
// TC (tcx ingress) programs: hx_fwd_eth for Ethernet interfaces and
// hx_fwd_ip for interfaces that carry bare IP packets (tun devices such as
// a packet core's ogstun, and other layer-3 tunnels). For a UDP packet
// whose (destination, source) addresses and ports are in hx_fwd, the
// packet gets the entry's addresses and ports (the relay's other side, the
// other party), in IPv4 or IPv6 as the entry says, its checksums are
// fixed, it is counted and sent out of the entry's interface: with
// bpf_redirect_neigh to an Ethernet interface (an Ethernet header is
// added first when it came from a layer-3 one), with bpf_redirect to a
// layer-3 interface. Everything else goes on to the network stack
// untouched, as do packets the kernel path does not take (IP options,
// IPv6 extension headers, fragments, an IPv4 packet without a UDP
// checksum that would become IPv6, a packet that would outgrow the
// interface's MTU).
//
// Addresses are kept as IPv6 addresses, IPv4 ones mapped (::ffff:a.b.c.d).
//
// Build (needs clang and the kernel UAPI headers):
//   clang -O2 -g0 -target bpf -I/usr/include/x86_64-linux-gnu -c forward.c -o forward.o

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/pkt_cls.h>
#include <stddef.h>

#define SEC(n) __attribute__((section(n), used))
#define INLINE static __attribute__((always_inline)) inline

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)BPF_FUNC_map_lookup_elem;
static long (*bpf_skb_store_bytes)(struct __sk_buff *skb, __u32 off, const void *from, __u32 len, __u64 flags) = (void *)BPF_FUNC_skb_store_bytes;
static long (*bpf_l4_csum_replace)(struct __sk_buff *skb, __u32 off, __u64 from, __u64 to, __u64 flags) = (void *)BPF_FUNC_l4_csum_replace;
static __s64 (*bpf_csum_diff)(__be32 *from, __u32 from_size, __be32 *to, __u32 to_size, __wsum seed) = (void *)BPF_FUNC_csum_diff;
static long (*bpf_skb_change_proto)(struct __sk_buff *skb, __be16 proto, __u64 flags) = (void *)BPF_FUNC_skb_change_proto;
static long (*bpf_skb_change_head)(struct __sk_buff *skb, __u32 len, __u64 flags) = (void *)BPF_FUNC_skb_change_head;
static long (*bpf_redirect_neigh)(__u32 ifindex, void *params, int plen, __u64 flags) = (void *)BPF_FUNC_redirect_neigh;
static long (*bpf_redirect)(__u32 ifindex, __u64 flags) = (void *)BPF_FUNC_redirect;
static long (*bpf_check_mtu)(void *ctx, __u32 ifindex, __u32 *mtu_len, __s32 len_diff, __u64 flags) = (void *)BPF_FUNC_check_mtu;

struct map_def {
	unsigned int type, key_size, value_size, max_entries, map_flags;
};

// Keys and addresses in network byte order, as on the wire.
struct fkey {
	__u8 daddr[16], saddr[16];
	__u16 dport, sport;
};

struct fval {
	__u8 saddr[16], daddr[16];
	__u16 sport, dport;
	__u32 ifindex;
	__u32 flags;
	__u32 pad;
	__u64 packets, bytes;
};

#define OUT_V6 1 // send as IPv6
#define OUT_L3 2 // the interface takes bare IP packets

struct map_def SEC("maps") hx_fwd = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct fkey),
	.value_size = sizeof(struct fval),
	.max_entries = 65536,
};

#define BE16(x) __builtin_bswap16(x)
#define BE32(x) __builtin_bswap32(x)

INLINE __u16 fold(__s64 sum)
{
	__u32 c = (__u32)sum;
	c = (c & 0xffff) + (c >> 16);
	c = (c & 0xffff) + (c >> 16);
	return (__u16)~c;
}

INLINE int forward(struct __sk_buff *skb, const __u32 l3)
{
	void *data = (void *)(long)skb->data;
	void *end = (void *)(long)skb->data_end;
	struct fkey k = {};
	__be32 oaddr[8] = {}, w0 = 0;
	__u32 v4 = 0, osz;
	__u16 udplen, ucheck, id = 0, frag = 0;
	__u8 tos, ttl;
	__be32 oports;

	__be16 proto = (__be16)skb->protocol;
	if (l3) {
		__u8 *eth = data;
		if ((void *)(eth + ETH_HLEN) > end)
			return TC_ACT_OK;
		proto = *(__be16 *)(eth + 12);
	}
	if (proto == BE16(ETH_P_IP)) {
		__u8 *ip = data + l3;
		if ((void *)(ip + 28) > end || ip[0] != 0x45 || ip[9] != IPPROTO_UDP || (*(__u16 *)(ip + 6) & BE16(0x3FFF)))
			return TC_ACT_OK;
		v4 = 1;
		tos = ip[1];
		ttl = ip[8];
		id = *(__u16 *)(ip + 4);
		frag = *(__u16 *)(ip + 6);
		oaddr[0] = *(__be32 *)(ip + 12);
		oaddr[1] = *(__be32 *)(ip + 16);
		k.saddr[10] = k.saddr[11] = k.daddr[10] = k.daddr[11] = 0xff;
		__builtin_memcpy(&k.saddr[12], ip + 12, 4);
		__builtin_memcpy(&k.daddr[12], ip + 16, 4);
		oports = *(__be32 *)(ip + 20);
		udplen = *(__u16 *)(ip + 24);
		ucheck = *(__u16 *)(ip + 26);
		osz = 8;
	} else if (proto == BE16(ETH_P_IPV6)) {
		__u8 *ip = data + l3;
		if ((void *)(ip + 48) > end || (ip[0] >> 4) != 6 || ip[6] != IPPROTO_UDP)
			return TC_ACT_OK;
		w0 = *(__be32 *)ip;
		tos = (__u8)(BE32(w0) >> 20);
		ttl = ip[7];
		__builtin_memcpy(oaddr, ip + 8, 32);
		__builtin_memcpy(k.saddr, ip + 8, 16);
		__builtin_memcpy(k.daddr, ip + 24, 16);
		oports = *(__be32 *)(ip + 40);
		udplen = *(__u16 *)(ip + 44);
		ucheck = *(__u16 *)(ip + 46);
		osz = 32;
	} else {
		return TC_ACT_OK;
	}
	k.sport = (__u16)oports;
	k.dport = (__u16)(oports >> 16);

	struct fval *v = bpf_map_lookup_elem(&hx_fwd, &k);
	if (!v)
		return TC_ACT_OK;
	struct fval r = *v;
	__u32 out6 = r.flags & OUT_V6;
	if (v4 && out6) {
		if (!ucheck) // IPv6 needs a UDP checksum: the relay makes one
			return TC_ACT_OK;
		__u32 mtu = 0;
		if (bpf_check_mtu(skb, r.ifindex, &mtu, 20, 0))
			return TC_ACT_OK;
	}

	// The checksum changes: addresses (in the pseudo header) and ports.
	__be32 naddr[8] = {};
	__u32 nsz;
	if (out6) {
		__builtin_memcpy(naddr, r.saddr, 16);
		__builtin_memcpy(&naddr[4], r.daddr, 16);
		nsz = 32;
	} else {
		__builtin_memcpy(naddr, &r.saddr[12], 4);
		__builtin_memcpy(&naddr[1], &r.daddr[12], 4);
		nsz = 8;
	}
	__s64 adiff = bpf_csum_diff(oaddr, osz, naddr, nsz, 0);
	__be32 nports = (__be32)r.sport | (__be32)r.dport << 16;
	__s64 pdiff = bpf_csum_diff(&oports, 4, &nports, 4, 0);

	// Change the IP version, then give a bare IP packet bound for an
	// Ethernet interface its Ethernet header.
	if (v4 && out6) {
		if (bpf_skb_change_proto(skb, BE16(ETH_P_IPV6), 0))
			return TC_ACT_OK;
	} else if (!v4 && !out6) {
		if (bpf_skb_change_proto(skb, BE16(ETH_P_IP), 0))
			return TC_ACT_OK;
	}
	__u32 nl3 = l3;
	if (!l3 && !(r.flags & OUT_L3)) {
		if (bpf_skb_change_head(skb, ETH_HLEN, 0))
			return TC_ACT_SHOT;
		nl3 = ETH_HLEN;
	}

	__u32 uoff;
	if (out6) {
		__be32 h[10];
		if (v4)
			h[0] = BE32(6u << 28 | (__u32)tos << 20);
		else
			h[0] = w0;
		h[1] = BE32((__u32)BE16(udplen) << 16 | IPPROTO_UDP << 8 | ttl);
		__builtin_memcpy(&h[2], naddr, 32);
		if (bpf_skb_store_bytes(skb, nl3, h, 40, 0))
			return TC_ACT_SHOT;
		uoff = nl3 + 40;
	} else {
		__be32 h[5];
		__u8 *b = (__u8 *)h;
		b[0] = 0x45;
		b[1] = tos;
		*(__u16 *)(b + 2) = BE16(BE16(udplen) + 20);
		*(__u16 *)(b + 4) = v4 ? id : 0;
		*(__u16 *)(b + 6) = v4 ? frag : BE16(0x4000);
		b[8] = ttl;
		b[9] = IPPROTO_UDP;
		*(__u16 *)(b + 10) = 0;
		h[3] = naddr[0];
		h[4] = naddr[1];
		*(__u16 *)(b + 10) = fold(bpf_csum_diff(0, 0, h, 20, 0));
		if (bpf_skb_store_bytes(skb, nl3, h, 20, 0))
			return TC_ACT_SHOT;
		uoff = nl3 + 20;
	}
	if (bpf_skb_store_bytes(skb, uoff, &nports, 4, 0))
		return TC_ACT_SHOT;
	if (ucheck) {
		bpf_l4_csum_replace(skb, uoff + 6, 0, adiff, BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0);
		bpf_l4_csum_replace(skb, uoff + 6, 0, pdiff, BPF_F_MARK_MANGLED_0);
	}
	if (nl3) {
		__be16 ep = out6 ? BE16(ETH_P_IPV6) : BE16(ETH_P_IP);
		bpf_skb_store_bytes(skb, 12, &ep, 2, 0);
	}
	__sync_fetch_and_add(&v->packets, 1);
	__sync_fetch_and_add(&v->bytes, skb->len);
	if (r.flags & OUT_L3)
		return bpf_redirect(r.ifindex, 0);
	return bpf_redirect_neigh(r.ifindex, 0, 0, 0);
}

SEC("tc/eth")
int hx_fwd_eth(struct __sk_buff *skb) { return forward(skb, ETH_HLEN); }

SEC("tc/ip")
int hx_fwd_ip(struct __sk_buff *skb) { return forward(skb, 0); }

char _license[] SEC("license") = "Dual BSD/GPL";
