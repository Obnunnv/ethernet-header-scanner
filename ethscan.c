/*
 * ethscan - Ethernet header scanner
 *
 * Scans Ethernet frames from a live Linux interface (AF_PACKET) or from a
 * classic pcap file, printing source/destination MAC addresses, EtherType,
 * VLAN tags, and optional IPv4/IPv6/ARP details.
 *
 * SPDX-License-Identifier: MIT
 */
#define _GNU_SOURCE

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define ETH_HEADER_LEN 14
#define MAC_STR_LEN 18
#define MAX_VLAN_TAGS 4
#define PCAP_MAX_CAPLEN (16U * 1024U * 1024U)

#define ETHERTYPE_IPV4 0x0800
#define ETHERTYPE_ARP 0x0806
#define ETHERTYPE_RARP 0x8035
#define ETHERTYPE_VLAN 0x8100
#define ETHERTYPE_IPV6 0x86DD
#define ETHERTYPE_QINQ 0x88A8
#define ETHERTYPE_QINQ_LEGACY 0x9100

typedef struct {
    uint16_t tci;
    uint16_t next_type;
} vlan_tag_t;

typedef struct {
    uint8_t dst[6];
    uint8_t src[6];
    uint16_t outer_type;
    int num_vlans;
    vlan_tag_t vlans[MAX_VLAN_TAGS];
    bool vlan_truncated;
    bool vlan_overflow;
    uint16_t ethertype;
    size_t l3_offset;
    size_t l3_len;
} eth_info_t;

typedef struct {
    bool has_filter;
    bool filter_vlan;
    uint16_t filter_type;
    uint64_t count;
    bool verbose;
    bool hexdump;
    bool promisc;
} options_t;

typedef struct {
    uint64_t processed;
    uint64_t matched;
    uint64_t filtered;
    uint64_t malformed;
    uint64_t bytes;
} stats_t;

static stats_t g_stats;
static volatile sig_atomic_t g_stop;

static bool is_vlan_tpid(uint16_t type)
{
    return type == ETHERTYPE_VLAN || type == ETHERTYPE_QINQ ||
           type == ETHERTYPE_QINQ_LEGACY;
}

static uint16_t read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void format_mac(const uint8_t mac[6], char out[MAC_STR_LEN])
{
    snprintf(out, MAC_STR_LEN, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static const char *ethertype_name(uint16_t type)
{
    switch (type) {
    case ETHERTYPE_IPV4: return "IPv4";
    case ETHERTYPE_ARP: return "ARP";
    case ETHERTYPE_RARP: return "RARP";
    case ETHERTYPE_VLAN: return "802.1Q VLAN";
    case ETHERTYPE_IPV6: return "IPv6";
    case ETHERTYPE_QINQ: return "802.1ad QinQ";
    case ETHERTYPE_QINQ_LEGACY: return "QinQ (legacy)";
    case 0x8847: return "MPLS unicast";
    case 0x8848: return "MPLS multicast";
    case 0x8863: return "PPPoE Discovery";
    case 0x8864: return "PPPoE Session";
    case 0x888E: return "EAPOL (802.1X)";
    case 0x8809: return "Slow Protocols (LACP)";
    case 0x88CC: return "LLDP";
    case 0x88F7: return "PTP (1588)";
    case 0x88E5: return "MACsec";
    case 0x8906: return "FCoE";
    case 0x9000: return "Loopback";
    case 0x22F0: return "AVTP";
    default: return "unknown";
    }
}

static const char *ip_proto_name(uint8_t proto)
{
    switch (proto) {
    case 1: return "ICMP";
    case 2: return "IGMP";
    case 6: return "TCP";
    case 17: return "UDP";
    case 47: return "GRE";
    case 50: return "ESP";
    case 51: return "AH";
    case 58: return "ICMPv6";
    case 89: return "OSPF";
    case 132: return "SCTP";
    default: return NULL;
    }
}

static void format_time(const struct timespec *ts, char *out, size_t outsz)
{
    struct tm tm;
    time_t sec = ts->tv_sec;

    if (gmtime_r(&sec, &tm) != NULL) {
        char date[32];
        if (strftime(date, sizeof date, "%Y-%m-%dT%H:%M:%S", &tm) > 0) {
            snprintf(out, outsz, "%s.%06ldZ", date, ts->tv_nsec / 1000);
            return;
        }
    }
    snprintf(out, outsz, "epoch:%lld.%06ldZ", (long long)ts->tv_sec,
             ts->tv_nsec / 1000);
}

static void parse_ethernet(const uint8_t *data, size_t caplen,
                           eth_info_t *info)
{
    uint16_t type;
    size_t off = ETH_HEADER_LEN;

    memset(info, 0, sizeof *info);
    memcpy(info->dst, data, 6);
    memcpy(info->src, data + 6, 6);

    type = read_be16(data + 12);
    info->outer_type = type;

    while (is_vlan_tpid(type)) {
        if (info->num_vlans >= MAX_VLAN_TAGS) {
            info->vlan_overflow = true;
            break;
        }
        if (off + 4 > caplen) {
            info->vlan_truncated = true;
            break;
        }
        info->vlans[info->num_vlans].tci = read_be16(data + off);
        info->vlans[info->num_vlans].next_type = read_be16(data + off + 2);
        info->num_vlans++;
        type = info->vlans[info->num_vlans - 1].next_type;
        off += 4;
    }

    info->ethertype = type;
    info->l3_offset = off;
    info->l3_len = caplen - off;
}

static bool frame_matches(const eth_info_t *info, const options_t *opts)
{
    if (!opts->has_filter) {
        return true;
    }
    if (opts->filter_vlan) {
        return info->num_vlans > 0 || is_vlan_tpid(info->outer_type);
    }
    return info->ethertype == opts->filter_type;
}

static void hexdump(const uint8_t *p, size_t len)
{
    for (size_t off = 0; off < len; off += 16) {
        printf("      %04zx  ", off);
        for (size_t i = 0; i < 16; i++) {
            if (off + i < len) {
                printf("%02x ", p[off + i]);
            } else {
                printf("   ");
            }
            if (i == 7) {
                putchar(' ');
            }
        }
        printf(" |");
        for (size_t i = 0; i < 16 && off + i < len; i++) {
            unsigned char c = p[off + i];
            putchar(isprint(c) ? c : '.');
        }
        printf("|\n");
    }
}

static void decode_ipv4(const uint8_t *p, size_t len)
{
    unsigned version;
    size_t ihl;
    uint8_t proto;
    const char *proto_name;
    char src[INET_ADDRSTRLEN];
    char dst[INET_ADDRSTRLEN];

    if (len < 20) {
        printf("    IPv4: truncated header (need 20 bytes, have %zu)\n", len);
        return;
    }

    version = p[0] >> 4;
    ihl = (size_t)(p[0] & 0x0f) * 4;
    if (version != 4 || ihl < 20) {
        printf("    IPv4: malformed header (version=%u, ihl=%zu)\n",
               version, ihl);
        return;
    }
    if (len < ihl) {
        printf("    IPv4: truncated options (need %zu bytes, have %zu)\n",
               ihl, len);
        return;
    }
    if (inet_ntop(AF_INET, p + 12, src, sizeof src) == NULL ||
        inet_ntop(AF_INET, p + 16, dst, sizeof dst) == NULL) {
        printf("    IPv4: cannot format addresses\n");
        return;
    }

    proto = p[9];
    proto_name = ip_proto_name(proto);
    printf("    IPv4: %s -> %s proto=", src, dst);
    if (proto_name != NULL) {
        printf("%s(%u)", proto_name, proto);
    } else {
        printf("%u", proto);
    }
    printf(" ttl=%u total_len=%u\n", p[8],
           (unsigned)read_be16(p + 2));
}

static void decode_ipv6(const uint8_t *p, size_t len)
{
    uint8_t next;
    const char *next_name;
    char src[INET6_ADDRSTRLEN];
    char dst[INET6_ADDRSTRLEN];

    if (len < 40) {
        printf("    IPv6: truncated header (need 40 bytes, have %zu)\n", len);
        return;
    }
    if ((p[0] >> 4) != 6) {
        printf("    IPv6: malformed header (version=%u)\n", p[0] >> 4);
        return;
    }
    if (inet_ntop(AF_INET6, p + 8, src, sizeof src) == NULL ||
        inet_ntop(AF_INET6, p + 24, dst, sizeof dst) == NULL) {
        printf("    IPv6: cannot format addresses\n");
        return;
    }

    next = p[6];
    next_name = ip_proto_name(next);
    printf("    IPv6: %s -> %s next=", src, dst);
    if (next_name != NULL) {
        printf("%s(%u)", next_name, next);
    } else {
        printf("%u", next);
    }
    printf(" hop_limit=%u payload_len=%u\n", p[7],
           (unsigned)read_be16(p + 4));
}

static void decode_arp(const uint8_t *p, size_t len)
{
    uint16_t htype;
    uint16_t ptype;
    uint16_t oper;
    uint8_t hlen;
    uint8_t plen;
    size_t need;
    const uint8_t *sha;
    const uint8_t *spa;
    const uint8_t *tha;
    const uint8_t *tpa;
    char smac[MAC_STR_LEN];
    char sip[INET_ADDRSTRLEN];
    char tip[INET_ADDRSTRLEN];

    if (len < 8) {
        printf("    ARP: truncated header (need 8 bytes, have %zu)\n", len);
        return;
    }

    htype = read_be16(p);
    ptype = read_be16(p + 2);
    hlen = p[4];
    plen = p[5];
    oper = read_be16(p + 6);
    need = 8 + 2 * (size_t)hlen + 2 * (size_t)plen;
    if (len < need) {
        printf("    ARP: truncated packet (need %zu bytes, have %zu)\n",
               need, len);
        return;
    }

    if (htype != 1 || ptype != ETHERTYPE_IPV4 || hlen != 6 || plen != 4) {
        printf("    ARP: op=%u htype=%u ptype=0x%04x hlen=%u plen=%u "
               "(unsupported address format)\n",
               oper, htype, ptype, hlen, plen);
        return;
    }

    sha = p + 8;
    spa = sha + hlen;
    tha = spa + plen;
    tpa = tha + hlen;

    format_mac(sha, smac);
    if (inet_ntop(AF_INET, spa, sip, sizeof sip) == NULL ||
        inet_ntop(AF_INET, tpa, tip, sizeof tip) == NULL) {
        printf("    ARP: cannot format addresses\n");
        return;
    }

    if (oper == 1) {
        printf("    ARP: request who-has %s tell %s\n", tip, sip);
    } else if (oper == 2) {
        printf("    ARP: reply %s is-at %s\n", sip, smac);
    } else {
        printf("    ARP: op=%u sender=%s (%s) target=%s\n",
               oper, sip, smac, tip);
    }
}

static void decode_l3(uint16_t ethertype, const uint8_t *p, size_t len)
{
    switch (ethertype) {
    case ETHERTYPE_IPV4:
        decode_ipv4(p, len);
        break;
    case ETHERTYPE_IPV6:
        decode_ipv6(p, len);
        break;
    case ETHERTYPE_ARP:
        decode_arp(p, len);
        break;
    default:
        break;
    }
}

static void print_verbose(const eth_info_t *info, const uint8_t *data)
{
    for (int i = 0; i < info->num_vlans; i++) {
        uint16_t tci = info->vlans[i].tci;
        uint16_t next = info->vlans[i].next_type;
        printf("    VLAN: id=%u pcp=%u dei=%u next=0x%04x (%s)\n",
               (unsigned)(tci & 0x0fff),
               (unsigned)((tci >> 13) & 0x7),
               (unsigned)((tci >> 12) & 0x1),
               (unsigned)next, ethertype_name(next));
    }
    if (info->vlan_truncated || info->vlan_overflow) {
        return;
    }
    decode_l3(info->ethertype, data + info->l3_offset, info->l3_len);
}

static void print_frame_header(uint64_t no, const struct timespec *ts,
                               const eth_info_t *info, uint32_t caplen,
                               uint32_t orig_len)
{
    char timebuf[64];
    char src[MAC_STR_LEN];
    char dst[MAC_STR_LEN];

    format_time(ts, timebuf, sizeof timebuf);
    format_mac(info->src, src);
    format_mac(info->dst, dst);

    printf("#%" PRIu64 " %s len=%" PRIu32, no, timebuf, orig_len);
    if (caplen != orig_len) {
        printf(" cap=%" PRIu32, caplen);
    }
    printf(" dst=%s src=%s type=0x%04x (%s)",
           dst, src, (unsigned)info->outer_type,
           ethertype_name(info->outer_type));

    if (info->num_vlans > 0) {
        printf(" vlan=");
        for (int i = 0; i < info->num_vlans; i++) {
            printf("%s%u", i == 0 ? "" : ",",
                   (unsigned)(info->vlans[i].tci & 0x0fff));
        }
    }
    if (info->num_vlans > 0 || info->ethertype != info->outer_type) {
        printf(" inner=0x%04x (%s)", (unsigned)info->ethertype,
               ethertype_name(info->ethertype));
    }
    if (info->vlan_truncated) {
        printf(" [truncated VLAN tag]");
    }
    if (info->vlan_overflow) {
        printf(" [too many VLAN tags]");
    }
    putchar('\n');
}

static void print_short_frame(uint64_t no, const struct timespec *ts,
                              uint32_t caplen, uint32_t orig_len)
{
    char timebuf[64];

    format_time(ts, timebuf, sizeof timebuf);
    printf("#%" PRIu64 " %s len=%" PRIu32, no, timebuf, orig_len);
    if (caplen != orig_len) {
        printf(" cap=%" PRIu32, caplen);
    }
    printf(" [short frame: truncated Ethernet header]\n");
}

static void process_frame(const uint8_t *data, uint32_t caplen,
                          uint32_t orig_len, const struct timespec *ts,
                          const options_t *opts)
{
    eth_info_t info;
    uint64_t no;

    g_stats.processed++;
    g_stats.bytes += orig_len;
    no = g_stats.processed;

    if (caplen < ETH_HEADER_LEN) {
        g_stats.malformed++;
        if (opts->has_filter) {
            g_stats.filtered++;
            return;
        }
        g_stats.matched++;
        print_short_frame(no, ts, caplen, orig_len);
        return;
    }

    parse_ethernet(data, caplen, &info);
    if (info.vlan_truncated || info.vlan_overflow) {
        g_stats.malformed++;
    }
    if (!frame_matches(&info, opts)) {
        g_stats.filtered++;
        return;
    }

    g_stats.matched++;
    print_frame_header(no, ts, &info, caplen, orig_len);
    if (opts->verbose) {
        print_verbose(&info, data);
    }
    if (opts->hexdump) {
        printf("    L3 payload (%zu bytes):\n", info.l3_len);
        if (info.l3_len > 0) {
            hexdump(data + info.l3_offset, info.l3_len);
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Classic pcap reader                                                        */
/* ------------------------------------------------------------------------- */

static uint16_t rd_u16(const uint8_t *p, bool le)
{
    if (le) {
        return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
    }
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t rd_u32(const uint8_t *p, bool le)
{
    if (le) {
        return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
               ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    }
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int scan_pcap(const char *path, const options_t *opts)
{
    FILE *f;
    uint8_t gh[24];
    uint8_t ph[16];
    size_t n;
    uint32_t magic_le;
    bool le;
    bool nsec;
    uint16_t ver_major;
    uint16_t ver_minor;
    uint32_t network;
    uint32_t linktype;
    uint8_t *buf = NULL;
    size_t buf_cap = 0;
    int rc = 0;

    f = fopen(path, "rb");
    if (f == NULL) {
        fprintf(stderr, "ethscan: cannot open '%s': %s\n", path,
                strerror(errno));
        return 1;
    }

    n = fread(gh, 1, sizeof gh, f);
    magic_le = 0;
    if (n >= 4) {
        magic_le = (uint32_t)gh[0] | ((uint32_t)gh[1] << 8) |
                   ((uint32_t)gh[2] << 16) | ((uint32_t)gh[3] << 24);
    }
    if (n >= 4 && magic_le == 0x0a0d0d0aU) {
        fprintf(stderr,
                "ethscan: %s: pcapng is not supported; convert to classic "
                "pcap first\n", path);
        fclose(f);
        return 1;
    }
    if (n != sizeof gh) {
        fprintf(stderr, "ethscan: %s: file too short for a pcap header\n",
                path);
        fclose(f);
        return 1;
    }

    switch (magic_le) {
    case 0xa1b2c3d4U:
        le = true;
        nsec = false;
        break;
    case 0xd4c3b2a1U:
        le = false;
        nsec = false;
        break;
    case 0xa1b23c4dU:
        le = true;
        nsec = true;
        break;
    case 0x4d3cb2a1U:
        le = false;
        nsec = true;
        break;
    default:
        fprintf(stderr, "ethscan: %s: not a classic pcap file (magic "
                "0x%08" PRIx32 ")\n", path, magic_le);
        fclose(f);
        return 1;
    }

    ver_major = rd_u16(gh + 4, le);
    ver_minor = rd_u16(gh + 6, le);
    network = rd_u32(gh + 20, le);
    linktype = network & 0x0fffffffU;

    if (ver_major != 2) {
        fprintf(stderr, "ethscan: %s: unsupported pcap version %u.%u\n",
                path, (unsigned)ver_major, (unsigned)ver_minor);
        fclose(f);
        return 1;
    }
    if (linktype != 1) {
        fprintf(stderr, "ethscan: %s: unsupported pcap link type %" PRIu32
                " (only Ethernet/1 is supported)\n", path, linktype);
        fclose(f);
        return 1;
    }

    for (;;) {
        size_t got = fread(ph, 1, sizeof ph, f);
        uint32_t ts_sec;
        uint32_t ts_frac;
        uint32_t incl_len;
        uint32_t orig_len;
        int64_t frac_unit;
        int64_t sec;
        int64_t nsec_val;
        struct timespec ts;

        if (got == 0) {
            if (ferror(f)) {
                fprintf(stderr, "ethscan: %s: read error: %s\n", path,
                        strerror(errno));
                rc = 1;
            }
            break;
        }
        if (got != sizeof ph) {
            fprintf(stderr, "ethscan: %s: truncated record header at end "
                    "of file\n", path);
            rc = 1;
            break;
        }

        ts_sec = rd_u32(ph, le);
        ts_frac = rd_u32(ph + 4, le);
        incl_len = rd_u32(ph + 8, le);
        orig_len = rd_u32(ph + 12, le);

        if (incl_len > PCAP_MAX_CAPLEN) {
            fprintf(stderr, "ethscan: %s: record too large (%" PRIu32
                    " captured bytes)\n", path, incl_len);
            rc = 1;
            break;
        }
        if (incl_len > buf_cap) {
            size_t new_cap = incl_len < 65536U ? 65536U : (size_t)incl_len;
            uint8_t *nb = realloc(buf, new_cap);
            if (nb == NULL) {
                fprintf(stderr, "ethscan: out of memory allocating %zu "
                        "bytes\n", new_cap);
                rc = 1;
                break;
            }
            buf = nb;
            buf_cap = new_cap;
        }
        if (incl_len > 0 && fread(buf, 1, incl_len, f) != incl_len) {
            fprintf(stderr, "ethscan: %s: truncated record data at end "
                    "of file\n", path);
            rc = 1;
            break;
        }

        frac_unit = nsec ? 1000000000LL : 1000000LL;
        sec = (int64_t)ts_sec + (int64_t)ts_frac / frac_unit;
        nsec_val = ((int64_t)ts_frac % frac_unit) * (nsec ? 1LL : 1000LL);
        ts.tv_sec = (time_t)sec;
        ts.tv_nsec = (long)nsec_val;

        process_frame(buf, incl_len, orig_len, &ts, opts);
        if (opts->count > 0 && g_stats.matched >= opts->count) {
            break;
        }
    }

    free(buf);
    fclose(f);
    return rc;
}

/* ------------------------------------------------------------------------- */
/* Live Linux capture                                                         */
/* ------------------------------------------------------------------------- */

static void handle_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static int scan_live(const char *iface, const options_t *opts)
{
    unsigned int ifindex;
    int fd;
    struct sockaddr_ll sll;
    struct timeval tv;
    struct sigaction sa;
    uint8_t buf[65536];
    int rc = 0;

    ifindex = if_nametoindex(iface);
    if (ifindex == 0) {
        fprintf(stderr, "ethscan: unknown interface '%s': %s\n", iface,
                strerror(errno));
        return 1;
    }

    fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        fprintf(stderr, "ethscan: cannot open raw socket: %s\n",
                strerror(errno));
        if (errno == EPERM || errno == EACCES) {
            fprintf(stderr, "ethscan: live capture needs root or "
                    "CAP_NET_RAW\n");
        }
        return 1;
    }

    memset(&sll, 0, sizeof sll);
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = (int)ifindex;
    if (bind(fd, (struct sockaddr *)&sll, sizeof sll) < 0) {
        fprintf(stderr, "ethscan: cannot bind to interface '%s': %s\n",
                iface, strerror(errno));
        close(fd);
        return 1;
    }

    if (opts->promisc) {
        struct packet_mreq mreq;
        memset(&mreq, 0, sizeof mreq);
        mreq.mr_ifindex = (int)ifindex;
        mreq.mr_type = PACKET_MR_PROMISC;
        if (setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq,
                       sizeof mreq) < 0) {
            fprintf(stderr, "ethscan: warning: could not enable "
                    "promiscuous mode: %s\n", strerror(errno));
        }
    }

    tv.tv_sec = 0;
    tv.tv_usec = 250000;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) < 0) {
        fprintf(stderr, "ethscan: warning: could not set receive timeout: "
                "%s\n", strerror(errno));
    }

    memset(&sa, 0, sizeof sa);
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    g_stop = 0;

    fprintf(stderr, "ethscan: capturing on %s%s (Ctrl-C to stop)\n", iface,
            opts->promisc ? " [promisc]" : "");

    while (!g_stop) {
        ssize_t n;
        uint32_t orig_len;
        uint32_t caplen;
        struct timespec ts;

        n = recvfrom(fd, buf, sizeof buf, MSG_TRUNC, NULL, NULL);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            fprintf(stderr, "ethscan: recvfrom: %s\n", strerror(errno));
            rc = 1;
            break;
        }
        if (n == 0) {
            continue;
        }

        orig_len = (uint32_t)n;
        caplen = n > (ssize_t)sizeof buf ? (uint32_t)sizeof buf : (uint32_t)n;
        if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
            ts.tv_sec = time(NULL);
            ts.tv_nsec = 0;
        }

        process_frame(buf, caplen, orig_len, &ts, opts);
        if (opts->count > 0 && g_stats.matched >= opts->count) {
            break;
        }
    }

    close(fd);
    return rc;
}

/* ------------------------------------------------------------------------- */
/* Command line                                                               */
/* ------------------------------------------------------------------------- */

static void print_usage(FILE *out)
{
    fprintf(out,
        "Usage: ethscan (-i <interface> | -r <pcap-file>) [options]\n"
        "\n"
        "Scan and decode Ethernet frame headers from a live interface or a\n"
        "classic pcap file, printing MAC addresses, EtherType, and VLAN tags.\n"
        "\n"
        "Input (choose one):\n"
        "  -i <interface>   capture live frames (needs root or CAP_NET_RAW)\n"
        "  -r <file>        read frames from a classic pcap file (Ethernet)\n"
        "\n"
        "Options:\n"
        "  -c <count>       stop after <count> matching frames\n"
        "  -t <type>        only show frames with this EtherType (after VLAN\n"
        "                   tags); names: ipv4, ipv6, arp, rarp, lldp, eapol,\n"
        "                   vlan; or numeric, e.g. 0x0800\n"
        "  -v               decode VLAN, IPv4, IPv6, and ARP headers\n"
        "  -x               hex-dump the payload after Ethernet/VLAN headers\n"
        "  -p               enable promiscuous mode (live capture only)\n"
        "  -h, --help       show this help\n"
        "\n"
        "Frame lines go to stdout; diagnostics and the summary go to stderr.\n");
}

static bool parse_u64(const char *s, unsigned long long *out)
{
    char *end = NULL;
    unsigned long long v;

    if (s == NULL || *s == '\0' || *s == '-' || *s == '+') {
        return false;
    }
    errno = 0;
    v = strtoull(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') {
        return false;
    }
    *out = v;
    return true;
}

static bool parse_ethertype(const char *s, uint16_t *out)
{
    char *end = NULL;
    unsigned long v;

    if (s == NULL || *s == '\0' || *s == '-' || *s == '+') {
        return false;
    }
    if (strcasecmp(s, "ipv4") == 0 || strcasecmp(s, "ip") == 0) {
        *out = ETHERTYPE_IPV4;
        return true;
    }
    if (strcasecmp(s, "ipv6") == 0 || strcasecmp(s, "ip6") == 0) {
        *out = ETHERTYPE_IPV6;
        return true;
    }
    if (strcasecmp(s, "arp") == 0) {
        *out = ETHERTYPE_ARP;
        return true;
    }
    if (strcasecmp(s, "rarp") == 0) {
        *out = ETHERTYPE_RARP;
        return true;
    }
    if (strcasecmp(s, "lldp") == 0) {
        *out = 0x88CC;
        return true;
    }
    if (strcasecmp(s, "eapol") == 0) {
        *out = 0x888E;
        return true;
    }
    if (strcasecmp(s, "vlan") == 0 || strcasecmp(s, "8021q") == 0) {
        *out = ETHERTYPE_VLAN;
        return true;
    }
    if (strcasecmp(s, "qinq") == 0 || strcasecmp(s, "8021ad") == 0) {
        *out = ETHERTYPE_QINQ;
        return true;
    }

    errno = 0;
    v = strtoul(s, &end, 0);
    if (errno != 0 || end == s || *end != '\0') {
        /* Also accept unprefixed hex such as "0800" or "86dd". */
        errno = 0;
        end = NULL;
        v = strtoul(s, &end, 16);
        if (errno != 0 || end == s || *end != '\0') {
            return false;
        }
    }
    if (v > 0xffffUL) {
        return false;
    }
    *out = (uint16_t)v;
    return true;
}

int main(int argc, char **argv)
{
    static const struct option long_options[] = {
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0},
    };
    options_t opts;
    const char *iface = NULL;
    const char *file = NULL;
    int opt;
    int rc;

    memset(&opts, 0, sizeof opts);

    while ((opt = getopt_long(argc, argv, ":i:r:c:t:vxph", long_options,
                              NULL)) != -1) {
        switch (opt) {
        case 'i':
            iface = optarg;
            break;
        case 'r':
            file = optarg;
            break;
        case 'c': {
            unsigned long long n = 0;
            if (!parse_u64(optarg, &n) || n == 0) {
                fprintf(stderr, "ethscan: invalid frame count '%s' "
                        "(expected a positive integer)\n", optarg);
                return 2;
            }
            opts.count = (uint64_t)n;
            break;
        }
        case 't': {
            uint16_t type = 0;
            if (!parse_ethertype(optarg, &type)) {
                fprintf(stderr, "ethscan: invalid EtherType '%s'\n", optarg);
                return 2;
            }
            opts.has_filter = true;
            opts.filter_type = type;
            opts.filter_vlan = is_vlan_tpid(type);
            break;
        }
        case 'v':
            opts.verbose = true;
            break;
        case 'x':
            opts.hexdump = true;
            break;
        case 'p':
            opts.promisc = true;
            break;
        case 'h':
            print_usage(stdout);
            return 0;
        case ':':
            if (optopt != 0) {
                fprintf(stderr, "ethscan: option -%c requires an argument\n",
                        optopt);
            } else {
                fprintf(stderr, "ethscan: option requires an argument\n");
            }
            return 2;
        case '?':
            if (optopt != 0) {
                fprintf(stderr, "ethscan: unknown option -%c\n", optopt);
            } else {
                fprintf(stderr, "ethscan: unknown option '%s'\n",
                        argv[optind - 1]);
            }
            return 2;
        default:
            return 2;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "ethscan: unexpected argument '%s'\n",
                argv[optind]);
        return 2;
    }
    if (iface != NULL && file != NULL) {
        fprintf(stderr, "ethscan: choose either -i or -r, not both\n");
        return 2;
    }
    if (iface == NULL && file == NULL) {
        fprintf(stderr, "ethscan: one of -i <interface> or -r <pcap-file> "
                "is required\n");
        print_usage(stderr);
        return 2;
    }
    if (opts.promisc && iface == NULL) {
        fprintf(stderr, "ethscan: -p only applies to live capture (-i)\n");
        return 2;
    }

    setvbuf(stdout, NULL, _IOLBF, 0);

    rc = (file != NULL) ? scan_pcap(file, &opts) : scan_live(iface, &opts);

    fprintf(stderr, "ethscan: summary: processed=%" PRIu64 " matched=%"
            PRIu64 " filtered=%" PRIu64 " malformed=%" PRIu64 " bytes=%"
            PRIu64 "\n", g_stats.processed, g_stats.matched,
            g_stats.filtered, g_stats.malformed, g_stats.bytes);

    return rc;
}
