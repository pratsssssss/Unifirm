/*
 * netin.c - network-input shim for network daemons run under user-mode QEMU (MIPS32 LE/BE, musl, o32 ABI).
 *
 * Loaded into the guest with LD_PRELOAD (AFL_PRELOAD under afl-fuzz -Q; -E LD_PRELOAD=... under plain QEMU). It turns
 * one fuzz input (read from stdin once, when the process starts) into incoming network traffic of the daemon, with no
 * real network: the daemon's own socket is swapped, at the moment it is bound / used, for one end of an AF_UNIX
 * socketpair; the shim writes the packets into the other end. The daemon's poll/epoll/recv code then runs unchanged on
 * real kernel file descriptors. Full description: docs/MIPS_NETWORK_TARGETS.md.
 *
 * Configuration (guest environment; set by engine/netsvc/run_netsvc.sh from harness/architecture/targets.py):
 *   NETIN_CH0..NETIN_CH3  channels, space-separated key=value:
 *       proto=udp4|udp6|tcp4|tcp6   address family and socket type of the daemon socket
 *       match=bind|dest             bind: the socket the daemon binds to `port`; dest: the socket the daemon sends
 *                                   or connects to destination `port`
 *       port=N
 *       role=server|client          server: a record is queued as soon as the socket is taken over (stream: one
 *                                   connection per record); client: a record is queued after each message the
 *                                   daemon sends on the socket
 *       quota=N|*                   records this channel takes (default *)
 *       fixup=none|dns-reply|dhcpv6 correlation fields copied from the daemon's last sent message (see below)
 *       peer=ADDR peerport=N        source of delivered packets (default: where the daemon sent to; else
 *                                   127.0.0.1 / ::1, port 40000)
 *       dst=ADDR ifindex=N          IP_PKTINFO / IPV6_PKTINFO destination and interface (default loopback, 1)
 *   NETIN_FRAMING   len16 (default): input = records, each a 2-byte big-endian length + that many bytes; a short
 *                   last record is delivered as it is. none: the whole input is one record (a TCP byte stream).
 *   NETIN_TAIL      idle waits allowed after the last record was consumed before the shim ends the process with
 *                   _exit(0) (default 1). An idle wait is a poll/epoll/recv that would block with nothing ready.
 *   NETIN_MAX_IDLE  cap on idle waits in one execution (default 64)
 *   NETIN_UBUS      suffix of the ubus socket path to emulate (e.g. ubus.sock; unset = off)
 *   NETIN_UBUS_ACL  model file: "obj <name> <method>..." and "unauth <object> <method>" lines (made from the
 *                   firmware's rpcd acl.d files by engine/netsvc/openwrt_model.py)
 *   NETIN_LOG       file: one line per event (deliveries, receives, ubus calls, HTTP status line, exit reason)
 *   NETIN_MAPS      file: copy of /proc/self/maps (guest mappings) at the first delivery (module-relative crash PCs)
 *
 * Correlation fields:
 *   dns-reply  the reply gets the ID and question of the daemon's last query on that socket: delivered =
 *              record[0:12] with ID := query ID, QDCOUNT := query QDCOUNT, + the query's question + record[12:]
 *              (answer/authority/additional). Seeds of such a channel carry no question section.
 *   dhcpv6     transaction ID (bytes 1-3) := the daemon's last message's; the daemon's own CLIENTID option is
 *              appended (a DHCPv6 client keeps the last CLIENTID it sees: odhcp6c dhcpv6_response_is_valid()).
 *   DHCPv4 xid and NTP origin timestamps are not implemented: none of the selected targets needs them.
 *
 * Virtual time: a wait that would block with nothing ready does not sleep; the shim adds the wait's timeout to a
 * clock offset and returns as if it timed out. __clock_gettime64, __time64, __gettimeofday_time64 add the offset;
 * __nanosleep_time64 and sleep only advance it. Retransmission timers so expire at once and deterministically.
 *
 * Unprivileged run: bind() to a port < 1024 failing with EACCES is redone on port 0 (that socket is not a channel);
 * socket() of a raw/packet socket failing with EPERM/EACCES returns an inert placeholder (never readable);
 * setsockopt() failing with EPERM (e.g. SO_BINDTODEVICE) reports success. exec*() ends the calling process with
 * _exit(127): a guest cannot exec MIPS programs on the host (CGI/script children of the daemons). capget() reports
 * the capabilities the daemon holds on the device (it runs as root there); capset() reports success; a privilege
 * drop (setgid/setgroups/setuid/setres*id) that fails with EPERM/EINVAL is reported as done.
 *
 * Build: harness/netin/build.sh (this one source, -EL and -EB). No libc at link time: libc functions resolve to the
 * firmware's own musl when loaded; the real versions of interposed functions come from dlsym(RTLD_NEXT, ...).
 */

typedef unsigned int size_t;
typedef int ssize_t;
typedef unsigned int socklen_t;
typedef unsigned int uint32_t;
typedef int int32_t;
typedef unsigned short uint16_t;
typedef unsigned char uint8_t;
typedef long long int64_t;
typedef unsigned long long uint64_t;

#define NULL ((void *)0)
#define RTLD_NEXT ((void *)-1)

/* MIPS o32 Linux / musl constants (several differ from the generic Linux values) */
#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define AF_PACKET 17
#define SOCK_DGRAM 1
#define SOCK_STREAM 2
#define SOCK_RAW 3
#define SOCK_NONBLOCK 0x80
#define SOCK_CLOEXEC 0x80000
#define O_NONBLOCK 0x80
#define O_WRONLY 1
#define O_CREAT 0x100
#define O_TRUNC 0x200
#define O_APPEND 0x8
#define F_GETFD 1
#define F_SETFD 2
#define F_GETFL 3
#define F_SETFL 4
#define F_DUPFD_CLOEXEC 1030
#define FD_CLOEXEC 1
#define SOL_SOCKET 0xffff
#define SO_TYPE 0x1008
#define SO_ERROR 0x1007
#define SO_RCVTIMEO 0x1006       /* SO_RCVTIMEO_OLD: 32-bit timeval */
#define SO_RCVTIMEO_NEW 66        /* musl >= 1.2 (64-bit time_t) asks for this one */
#define IPPROTO_IP 0
#define IPPROTO_IPV6 41
#define IP_PKTINFO 8
#define IPV6_RECVPKTINFO 49
#define IPV6_PKTINFO 50
#define MSG_DONTWAIT 0x40
#define MSG_CTRUNC 0x8
#define EPERM 1
#define EINTR 4
#define EAGAIN 11
#define EACCES 13
#define POLLIN 1
#define SHUT_WR 1

struct iovec { void *iov_base; size_t iov_len; };
struct msghdr { void *msg_name; socklen_t msg_namelen; struct iovec *msg_iov; int msg_iovlen;
                void *msg_control; socklen_t msg_controllen; int msg_flags; };
struct cmsghdr { socklen_t cmsg_len; int cmsg_level; int cmsg_type; };
struct pollfd { int fd; short events; short revents; };
struct sockaddr { uint16_t sa_family; char sa_data[14]; };

/* libc (musl) functions used, resolved at load time */
extern void *dlsym(void *, const char *);
extern int *__errno_location(void);
extern void _exit(int) __attribute__((noreturn));
extern int socketpair(int, int, int, int *);
extern int fcntl(int, int, ...);
extern int open(const char *, int, ...);
extern int getpid(void);
extern int snprintf(char *, size_t, const char *, ...);
extern int shutdown(int, int);
extern char *getenv(const char *);
extern void *memcpy(void *, const void *, size_t);
extern void *memset(void *, int, size_t);
extern int memcmp(const void *, const void *, size_t);
extern size_t strlen(const char *);
extern int strcmp(const char *, const char *);
extern int strncmp(const char *, const char *, size_t);
extern long strtol(const char *, char **, int);
extern int inet_pton(int, const char *, void *);

#define errno (*__errno_location())

/* ------------------------------------------------------------------ real functions */
#define REAL(ret, name, ...) \
  static ret (*real_##name)(__VA_ARGS__); \
  static ret (*get_##name(void))(__VA_ARGS__) { if (!real_##name) real_##name = dlsym(RTLD_NEXT, #name); return real_##name; }
REAL(int, socket, int, int, int)
REAL(int, bind, int, const struct sockaddr *, socklen_t)
REAL(int, listen, int, int)
REAL(int, accept, int, struct sockaddr *, socklen_t *)
REAL(int, accept4, int, struct sockaddr *, socklen_t *, int)
REAL(int, connect, int, const struct sockaddr *, socklen_t)
REAL(ssize_t, sendto, int, const void *, size_t, int, const struct sockaddr *, socklen_t)
REAL(ssize_t, sendmsg, int, const struct msghdr *, int)
REAL(ssize_t, send, int, const void *, size_t, int)
REAL(ssize_t, write, int, const void *, size_t)
REAL(ssize_t, writev, int, const struct iovec *, int)
REAL(ssize_t, recvfrom, int, void *, size_t, int, struct sockaddr *, socklen_t *)
REAL(ssize_t, recvmsg, int, struct msghdr *, int)
REAL(ssize_t, recv, int, void *, size_t, int)
REAL(ssize_t, read, int, void *, size_t)
REAL(int, close, int)
REAL(int, dup2, int, int)
REAL(int, setsockopt, int, int, int, const void *, socklen_t)
REAL(int, getsockopt, int, int, int, void *, socklen_t *)
REAL(int, getsockname, int, struct sockaddr *, socklen_t *)
REAL(int, getpeername, int, struct sockaddr *, socklen_t *)
REAL(int, poll, struct pollfd *, unsigned int, int)
REAL(int, __ppoll_time64, struct pollfd *, unsigned int, const void *, const void *)
REAL(int, epoll_wait, int, void *, int, int)
REAL(int, epoll_pwait, int, void *, int, int, const void *)
REAL(int, __clock_gettime64, int, void *)
REAL(int64_t, __time64, int64_t *)
REAL(int, __gettimeofday_time64, void *, void *)

/* ------------------------------------------------------------------ helpers */
static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static void wr16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static uint32_t pad4(uint32_t n) { return (n + 3) & ~3u; }

/* 64-bit division without libgcc (__divdi3/__moddi3 come from libgcc_s, which a daemon need not load) */
static uint64_t udivmod64(uint64_t n, uint64_t d, uint64_t *rem)
{
  uint64_t q = 0, r = 0;
  for (int i = 63; i >= 0; i--) {
    r = (r << 1) | ((n >> i) & 1);
    if (r >= d) { r -= d; q |= (uint64_t)1 << i; }
  }
  if (rem) *rem = r;
  return q;
}
static int64_t sdiv64(int64_t a, int64_t b)
{
  int neg = (a < 0) != (b < 0);
  uint64_t q = udivmod64(a < 0 ? (uint64_t)-a : (uint64_t)a, b < 0 ? (uint64_t)-b : (uint64_t)b, NULL);
  return neg ? -(int64_t)q : (int64_t)q;
}
static int64_t smod64(int64_t a, int64_t b) { return a - sdiv64(a, b) * b; }

static int log_fd = -1;
static void logf_(const char *msg)
{
  if (log_fd < 0) return;
  get_write()(log_fd, msg, strlen(msg));
}
#define LOG(...) do { if (log_fd >= 0) { char _b[512]; snprintf(_b, sizeof _b, __VA_ARGS__); logf_(_b); } } while (0)

static int env_int(const char *name, int dflt)
{
  const char *v = getenv(name);
  return (v && *v) ? (int)strtol(v, NULL, 10) : dflt;
}

#include "netin_fixup.c"

/* ------------------------------------------------------------------ input records */
#define MAXIN (1 << 20)
#define MAXREC 64
static uint8_t input[MAXIN];
static int input_len;
static int rec_off[MAXREC], rec_len[MAXREC], nrec, next_rec;

static void parse_records(void)
{
  const char *fr = getenv("NETIN_FRAMING");
  if (fr && !strcmp(fr, "none")) {
    if (input_len > 0) { rec_off[0] = 0; rec_len[0] = input_len; nrec = 1; }
    return;
  }
  int o = 0;
  while (o < input_len && nrec < MAXREC) {
    if (input_len - o < 2) { rec_off[nrec] = o; rec_len[nrec++] = input_len - o; break; }
    int l = rd16(input + o);
    o += 2;
    if (l > input_len - o) l = input_len - o;
    rec_off[nrec] = o; rec_len[nrec++] = l;
    o += l;
  }
}

/* ------------------------------------------------------------------ channels */
#define MAXCH 4
#define MAXFD 1024
enum { K_NONE, K_CHAN, K_CONN, K_UBUS, K_INERT };
struct chan {
  int used, family, stream, match_bind, port, server, quota, taken, fixup;
  uint8_t peer[16]; int peer_set, peerport;
  uint8_t dst[16]; int dst_set, ifindex;
  int fd, inner, active;
  int want_pktinfo;
  int64_t rcvtimeo_ms;
  uint8_t last[2048]; int last_len;
  uint8_t last_dest[16]; int last_dest_port, last_dest_set;
  int idle_since_send;
  /* stream */
  int conn_fd, conn_inner, conn_open, resp_logged;
  const uint8_t *pend; int pend_len;
};
static struct chan ch[MAXCH];
static uint8_t fdkind[MAXFD];
static signed char fdch[MAXFD];
static int idle_total, tail_idles, tail_max, max_idle, delivered_any;
static int64_t voff_ns;

static int kind_of(int fd) { return (fd >= 0 && fd < MAXFD) ? fdkind[fd] : K_NONE; }
static void set_kind(int fd, int k, int c) { if (fd >= 0 && fd < MAXFD) { fdkind[fd] = (uint8_t)k; fdch[fd] = (signed char)c; } }

static void parse_addr(int family, const char *s, uint8_t *out, int *set)
{
  uint8_t tmp[16];
  if (inet_pton(family, s, tmp) == 1) { memcpy(out, tmp, family == AF_INET ? 4 : 16); *set = 1; }
}

static void parse_channel(struct chan *c, const char *spec)
{
  char buf[512], *p, *k, *v;
  size_t n = strlen(spec);
  if (n >= sizeof buf) n = sizeof buf - 1;
  memcpy(buf, spec, n); buf[n] = 0;
  c->used = 1; c->family = AF_INET; c->quota = -1; c->fd = c->inner = c->conn_fd = c->conn_inner = -1;
  c->rcvtimeo_ms = -1; c->ifindex = 1; c->peerport = -1; c->match_bind = 1;
  char *addr_peer = NULL, *addr_dst = NULL;
  p = buf;
  while (*p) {
    while (*p == ' ') p++;
    if (!*p) break;
    k = p;
    while (*p && *p != ' ') p++;
    if (*p) *p++ = 0;
    v = k; while (*v && *v != '=') v++;
    if (!*v) continue;
    *v++ = 0;
    if (!strcmp(k, "proto")) {
      c->family = (v[3] == '6') ? AF_INET6 : AF_INET;
      c->stream = !strncmp(v, "tcp", 3);
    } else if (!strcmp(k, "match")) c->match_bind = strcmp(v, "dest") != 0;
    else if (!strcmp(k, "port")) c->port = (int)strtol(v, NULL, 10);
    else if (!strcmp(k, "role")) c->server = !strcmp(v, "server");
    else if (!strcmp(k, "quota")) c->quota = (*v == '*') ? -1 : (int)strtol(v, NULL, 10);
    else if (!strcmp(k, "fixup")) c->fixup = !strcmp(v, "dns-reply") ? FX_DNS : !strcmp(v, "dhcpv6") ? FX_DHCPV6 : FX_NONE;
    else if (!strcmp(k, "peer")) addr_peer = v;
    else if (!strcmp(k, "peerport")) c->peerport = (int)strtol(v, NULL, 10);
    else if (!strcmp(k, "dst")) addr_dst = v;
    else if (!strcmp(k, "ifindex")) c->ifindex = (int)strtol(v, NULL, 10);
  }
  if (addr_peer) parse_addr(c->family, addr_peer, c->peer, &c->peer_set);
  if (addr_dst) parse_addr(c->family, addr_dst, c->dst, &c->dst_set);
}

static void ubus_init(void);
static const char *ubus_suffix;
static int ubus_inner;   /* defined with the ubus emulator below */

__attribute__((constructor)) static void netin_init(void)
{
  const char *lp = getenv("NETIN_LOG");
  if (lp && *lp) log_fd = open(lp, O_WRONLY | O_CREAT | O_APPEND, 0644);
  if (log_fd >= 0) { int h = fcntl(log_fd, F_DUPFD_CLOEXEC, 900); if (h >= 0) { get_close()(log_fd); log_fd = h; } }
  /* the input: stdin, read once (afl-fuzz -Q stdin mode and plain replays with "< file") */
  for (;;) {
    ssize_t r = get_read()(0, input + input_len, MAXIN - input_len);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
    input_len += r;
    if (input_len >= MAXIN) break;
  }
  parse_records();
  for (int i = 0; i < MAXCH; i++) {
    char name[16];
    snprintf(name, sizeof name, "NETIN_CH%d", i);
    const char *s = getenv(name);
    if (s && *s) parse_channel(&ch[i], s);
  }
  tail_max = env_int("NETIN_TAIL", 1);
  max_idle = env_int("NETIN_MAX_IDLE", 64);
  ubus_suffix = getenv("NETIN_UBUS");
  if (ubus_suffix && !*ubus_suffix) ubus_suffix = NULL;
  if (ubus_suffix) ubus_init();
  LOG("netin: pid %d input %d bytes, %d record(s)\n", getpid(), input_len, nrec);
}

static void finish(const char *why) __attribute__((noreturn));
static void finish(const char *why)
{
  LOG("netin: exit(0): %s (records %d/%d, idle waits %d)\n", why, next_rec, nrec, idle_total);
  _exit(0);
}

static void dump_maps(void)
{
  const char *mp = getenv("NETIN_MAPS");
  if (!mp || !*mp) return;
  int in = open("/proc/self/maps", 0), out = open(mp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (in >= 0 && out >= 0) {
    char b[4096]; ssize_t r;
    while ((r = get_read()(in, b, sizeof b)) > 0) get_write()(out, b, r);
  }
  if (in >= 0) get_close()(in);
  if (out >= 0) get_close()(out);
}

/* the daemon fd now refers to one end of a fresh AF_UNIX socketpair; the other end (inner) is the shim's */
static int swap_socket(int fd, int type)
{
  int sp[2];
  if (socketpair(AF_UNIX, type, 0, sp) < 0) return -1;
  int fl = fcntl(fd, F_GETFL), fdf = fcntl(fd, F_GETFD);
  if (get_dup2()(sp[0], fd) < 0) { get_close()(sp[0]); get_close()(sp[1]); return -1; }
  get_close()(sp[0]);
  if (fl >= 0) fcntl(fd, F_SETFL, fl & O_NONBLOCK);
  if (fdf >= 0) fcntl(fd, F_SETFD, fdf);
  int inner = fcntl(sp[1], F_DUPFD_CLOEXEC, 700);
  if (inner < 0) inner = sp[1]; else get_close()(sp[1]);
  fcntl(inner, F_SETFL, O_NONBLOCK);
  return inner;
}

static int quota_left(struct chan *c) { return c->quota < 0 || c->taken < c->quota; }

static int build_packet(struct chan *c, int r, uint8_t *out, int cap)
{
  return netin_build(c->fixup, input + rec_off[r], rec_len[r], c->last, c->last_len, out, cap);
}


/* queue the next record on channel c (datagram: one datagram; stream listener: one connection token) */
static int queue_record(struct chan *c, const char *why)
{
  if (next_rec >= nrec || !quota_left(c) || c->inner < 0) return 0;
  int r = next_rec++;
  c->taken++;
  if (!delivered_any) { delivered_any = 1; dump_maps(); }
  if (c->stream) {
    char t = (char)r;
    get_send()(c->inner, &t, 1, MSG_DONTWAIT);
    LOG("netin: queue connection: record %d (%d bytes) on fd %d (%s)\n", r, rec_len[r], c->fd, why);
    return 1;
  }
  static uint8_t pkt[65536];
  int n = build_packet(c, r, pkt, sizeof pkt);
  ssize_t s = get_send()(c->inner, pkt, n, MSG_DONTWAIT);
  LOG("netin: deliver record %d: %d bytes (from %d) on fd %d (%s) send=%d\n", r, n, rec_len[r], c->fd, why, (int)s);
  return 1;
}

static void take_over(struct chan *c, int fd, int type)
{
  /* options the daemon set before the socket became a channel */
  int v = 0; socklen_t l = sizeof v;
  if (get_getsockopt()(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &v, &l) == 0 && v) c->want_pktinfo = 1;
  v = 0; l = sizeof v;
  if (get_getsockopt()(fd, IPPROTO_IP, IP_PKTINFO, &v, &l) == 0 && v) c->want_pktinfo = 1;
  int inner = swap_socket(fd, type);
  if (inner < 0) { LOG("netin: socket swap failed on fd %d\n", fd); return; }
  c->fd = fd; c->inner = inner; c->active = 1;
  set_kind(fd, K_CHAN, (int)(c - ch));
  LOG("netin: fd %d is channel %d (%s %s port %d)\n", fd, (int)(c - ch), c->stream ? "tcp" : "udp",
      c->match_bind ? "bind" : "dest", c->port);
}

static int sa_port(const struct sockaddr *a) { return rd16((const uint8_t *)a + 2); }
static const uint8_t *sa_addr(const struct sockaddr *a) { return (const uint8_t *)a + (a->sa_family == AF_INET6 ? 8 : 4); }

static int sock_type(int fd)
{
  int t = 0; socklen_t l = sizeof t;
  if (get_getsockopt()(fd, SOL_SOCKET, SO_TYPE, &t, &l) < 0) return -1;
  return t;
}

static struct chan *chan_for(int fd) { return kind_of(fd) == K_CHAN || kind_of(fd) == K_CONN ? &ch[fdch[fd]] : NULL; }

/* source address of delivered packets */
static socklen_t fill_peer(struct chan *c, void *name, socklen_t cap)
{
  uint8_t sa[28];
  memset(sa, 0, sizeof sa);
  int v6 = c->family == AF_INET6;
  socklen_t len = v6 ? 28 : 16;
  *(uint16_t *)sa = (uint16_t)c->family;
  int port = c->peerport >= 0 ? c->peerport : (c->last_dest_set ? c->last_dest_port : 40000);
  wr16(sa + 2, (uint32_t)port);
  uint8_t *ap = sa + (v6 ? 8 : 4);
  if (c->peer_set) memcpy(ap, c->peer, v6 ? 16 : 4);
  else if (c->last_dest_set) memcpy(ap, c->last_dest, v6 ? 16 : 4);
  else if (v6) ap[15] = 1;
  else { ap[0] = 127; ap[3] = 1; }
  if (name && cap) memcpy(name, sa, cap < len ? cap : len);
  return len;
}

static socklen_t fill_local(struct chan *c, void *name, socklen_t cap)
{
  uint8_t sa[28];
  memset(sa, 0, sizeof sa);
  int v6 = c->family == AF_INET6;
  socklen_t len = v6 ? 28 : 16;
  *(uint16_t *)sa = (uint16_t)c->family;
  wr16(sa + 2, (uint32_t)(c->match_bind ? c->port : 33333));
  if (c->dst_set) memcpy(sa + (v6 ? 8 : 4), c->dst, v6 ? 16 : 4);
  else if (v6) sa[8 + 15] = 1;
  else { sa[4] = 127; sa[7] = 1; }
  if (name && cap) memcpy(name, sa, cap < len ? cap : len);
  return len;
}

static void fill_control(struct chan *c, struct msghdr *m)
{
  if (!m->msg_control || !m->msg_controllen) { m->msg_controllen = 0; return; }
  if (!c->want_pktinfo) { m->msg_controllen = 0; return; }
  uint8_t *cb = m->msg_control;
  int v6 = c->family == AF_INET6;
  int dl = v6 ? 20 : 12, clen = 12 + dl, space = (int)pad4((uint32_t)clen);
  if ((int)m->msg_controllen < space) { m->msg_controllen = 0; m->msg_flags |= MSG_CTRUNC; return; }
  memset(cb, 0, space);
  struct cmsghdr *h = (struct cmsghdr *)cb;
  h->cmsg_len = (socklen_t)clen;
  h->cmsg_level = v6 ? IPPROTO_IPV6 : IPPROTO_IP;
  h->cmsg_type = v6 ? IPV6_PKTINFO : IP_PKTINFO;
  uint8_t *d = cb + 12;
  if (v6) {
    if (c->dst_set) memcpy(d, c->dst, 16); else d[15] = 1;
    *(uint32_t *)(d + 16) = (uint32_t)c->ifindex;
  } else {
    *(int32_t *)d = c->ifindex;
    if (c->dst_set) { memcpy(d + 4, c->dst, 4); memcpy(d + 8, c->dst, 4); }
    else { d[4] = d[8] = 127; d[7] = d[11] = 1; }
  }
  m->msg_controllen = (socklen_t)space;
}

/* ------------------------------------------------------------------ idle handling, virtual time */
static void drain_conns(void);

static int pending_data(void)
{
  struct pollfd p[2 * MAXCH];
  int n = 0;
  for (int i = 0; i < MAXCH; i++) {
    if (!ch[i].used) continue;
    if (ch[i].fd >= 0 && !ch[i].stream) { p[n].fd = ch[i].fd; p[n].events = POLLIN; p[n++].revents = 0; }
    if (ch[i].conn_open && ch[i].conn_fd >= 0) { p[n].fd = ch[i].conn_fd; p[n].events = POLLIN; p[n++].revents = 0; }
    if (ch[i].stream && ch[i].fd >= 0) { p[n].fd = ch[i].fd; p[n].events = POLLIN; p[n++].revents = 0; }
  }
  return n ? get_poll()(p, (unsigned)n, 0) > 0 : 0;
}

static int conns_open(void)
{
  for (int i = 0; i < MAXCH; i++) if (ch[i].used && ch[i].conn_open) return 1;
  return 0;
}

/* a wait with nothing ready. Returns 1 if a record was queued (the caller retries), 0 = treat as timed out. */
static int idle(int64_t timeout_ms)
{
  drain_conns();
  if (++idle_total > max_idle) finish("idle cap reached");
  if (pending_data()) {           /* data waits on a channel this wait does not include: let time pass */
    voff_ns += (timeout_ms < 0 ? 1000 : timeout_ms) * 1000000LL;
    return 0;
  }
  if (next_rec < nrec) {
    for (int i = 0; i < MAXCH; i++) {
      struct chan *c = &ch[i];
      if (!c->used || !c->active || !quota_left(c) || (c->stream && c->conn_open)) continue;
      c->idle_since_send++;
      int need = c->server ? 1 : 3;          /* client channels: normally one record per sent message */
      if (c->idle_since_send >= need) { c->idle_since_send = 0; if (queue_record(c, "idle")) return 1; }
    }
  } else if (!conns_open()) {
    if (++tail_idles > tail_max) finish("all records consumed");
  }
  if (timeout_ms < 0) {
    if (next_rec >= nrec && !conns_open()) finish("blocking wait after the last record");
    timeout_ms = 1000;
  }
  voff_ns += timeout_ms * 1000000LL;
  return 0;
}

static int nonblocking(int fd) { int f = fcntl(fd, F_GETFL); return f >= 0 && (f & O_NONBLOCK); }

int poll(struct pollfd *fds, unsigned int n, int timeout)
{
  for (;;) {
    int r = get_poll()(fds, n, 0);
    if (r != 0 || timeout == 0) return r;
    if (!idle(timeout)) return 0;
  }
}

int __ppoll_time64(struct pollfd *fds, unsigned int n, const void *ts, const void *sig)
{
  int64_t zero[2] = {0, 0};
  for (;;) {
    int r = get_poll()(fds, n, 0);
    if (r != 0) return r;
    int64_t ms = -1;
    if (ts) {
      const uint8_t *t = ts;
      int64_t sec = *(const int64_t *)t;
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
      int32_t nsec = *(const int32_t *)(t + 12);
#else
      int32_t nsec = *(const int32_t *)(t + 8);
#endif
      ms = sec * 1000 + nsec / 1000000;
    }
    if (ms == 0) return get___ppoll_time64()(fds, n, zero, sig);
    if (!idle(ms)) return 0;
  }
}

int epoll_wait(int ep, void *ev, int max, int timeout)
{
  for (;;) {
    int r = get_epoll_wait()(ep, ev, max, 0);
    if (r != 0 || timeout == 0) return r;
    if (!idle(timeout)) return 0;
  }
}

int epoll_pwait(int ep, void *ev, int max, int timeout, const void *sig)
{
  for (;;) {
    int r = get_epoll_pwait()(ep, ev, max, 0, sig);
    if (r != 0 || timeout == 0) return r;
    if (!idle(timeout)) return 0;
  }
}

static void add_offset_ts(void *ts)
{
  uint8_t *t = ts;
  int64_t *sec = (int64_t *)t;
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
  int32_t *nsec = (int32_t *)(t + 12);
#else
  int32_t *nsec = (int32_t *)(t + 8);
#endif
  int64_t ns = (int64_t)*nsec + smod64(voff_ns, 1000000000LL);
  *sec += sdiv64(voff_ns, 1000000000LL) + sdiv64(ns, 1000000000LL);
  *nsec = (int32_t)smod64(ns, 1000000000LL);
}

int __clock_gettime64(int clk, void *ts)
{
  int r = get___clock_gettime64()(clk, ts);
  if (r == 0 && ts && clk != 2 && clk != 3) add_offset_ts(ts);   /* not the CPU-time clocks */
  return r;
}

int64_t __time64(int64_t *t)
{
  int64_t v = get___time64()(NULL) + sdiv64(voff_ns, 1000000000LL);
  if (t) *t = v;
  return v;
}

int __gettimeofday_time64(void *tv, void *tz)
{
  int r = get___gettimeofday_time64()(tv, tz);
  if (r == 0 && tv) {
    int64_t *p = tv;            /* struct timeval with 64-bit tv_sec and tv_usec (musl >= 1.2) */
    int64_t us = p[1] + smod64(sdiv64(voff_ns, 1000), 1000000);
    p[0] += sdiv64(voff_ns, 1000000000LL) + sdiv64(us, 1000000);
    p[1] = smod64(us, 1000000);
  }
  return r;
}

int __nanosleep_time64(const void *req, void *rem)
{
  if (req) {
    const uint8_t *t = req;
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    int32_t nsec = *(const int32_t *)(t + 12);
#else
    int32_t nsec = *(const int32_t *)(t + 8);
#endif
    voff_ns += *(const int64_t *)t * 1000000000LL + nsec;
  }
  if (rem) memset(rem, 0, 16);
  return 0;
}

unsigned int sleep(unsigned int s) { voff_ns += (int64_t)s * 1000000000LL; return 0; }

/* ------------------------------------------------------------------ capabilities */
/* The device starts these daemons as root (procd). Unprivileged here, a daemon that checks its capabilities first
 * (dnsmasq: capget, "process is missing required capability") would stop before it parses anything. capget()
 * therefore reports every capability as held and capset() as done; operations that really need a privilege still
 * go to the kernel and fail (and are handled as described at the top of this file). */
struct cap_hdr { uint32_t version; int pid; };
struct cap_data { uint32_t effective, permitted, inheritable; };
int capget(struct cap_hdr *h, struct cap_data *d)
{
  if (!h) return -1;
  if (h->version != 0x19980330u && h->version != 0x20071026u && h->version != 0x20080522u) {
    h->version = 0x20080522u;
    if (!d) return 0;
  }
  if (d) {
    int n = h->version == 0x19980330u ? 1 : 2;
    for (int i = 0; i < n; i++) { d[i].effective = d[i].permitted = 0xffffffffu; d[i].inheritable = 0; }
  }
  return 0;
}
int capset(struct cap_hdr *h, const struct cap_data *d) { (void)h; (void)d; LOG("netin: capset reported as done\n"); return 0; }

/* ------------------------------------------------------------------ privilege drop */
/* On the device a daemon started as root drops to its own user (dnsmasq: --user, setgid/setgroups/setuid). Where
 * that is not possible here (uid 0 of a user namespace without the target ids mapped: EPERM / EINVAL), the drop is
 * reported as done so that the daemon continues as on the device. These calls only give privilege away; nothing is
 * granted by pretending they worked. An unprivileged caller is unaffected (the daemons skip the drop then). */
typedef unsigned int gid_t_;
typedef unsigned int uid_t_;
REAL(int, setgroups, size_t, const gid_t_ *)
REAL(int, setgid, gid_t_)
REAL(int, setuid, uid_t_)
REAL(int, setresgid, gid_t_, gid_t_, gid_t_)
REAL(int, setresuid, uid_t_, uid_t_, uid_t_)
static int drop_ok(int r, const char *what)
{
  if (r < 0 && (errno == EPERM || errno == 22 /* EINVAL: id not mapped */)) {
    LOG("netin: %s not possible here: reported as done (privilege drop)\n", what);
    return 0;
  }
  return r;
}
int setgroups(size_t n, const gid_t_ *g) { return drop_ok(get_setgroups()(n, g), "setgroups"); }
int setgid(gid_t_ g) { return drop_ok(get_setgid()(g), "setgid"); }
int setuid(uid_t_ u) { return drop_ok(get_setuid()(u), "setuid"); }
int setresgid(gid_t_ a, gid_t_ b, gid_t_ c) { return drop_ok(get_setresgid()(a, b, c), "setresgid"); }
int setresuid(uid_t_ a, uid_t_ b, uid_t_ c) { return drop_ok(get_setresuid()(a, b, c), "setresuid"); }

/* ------------------------------------------------------------------ exec: no child programs */
static void noexec(const char *path) __attribute__((noreturn));
static void noexec(const char *path) { LOG("netin: exec %s refused: child ends with 127\n", path ? path : "?"); _exit(127); }
int execve(const char *p, char *const a[], char *const e[]) { (void)a; (void)e; noexec(p); }
int execv(const char *p, char *const a[]) { (void)a; noexec(p); }
int execvp(const char *p, char *const a[]) { (void)a; noexec(p); }
int execl(const char *p, const char *a, ...) { (void)a; noexec(p); }
int execle(const char *p, const char *a, ...) { (void)a; noexec(p); }
int execlp(const char *p, const char *a, ...) { (void)a; noexec(p); }

/* ------------------------------------------------------------------ sockets */
int socket(int domain, int type, int proto)
{
  int fd = get_socket()(domain, type, proto);
  if (fd >= 0) { set_kind(fd, K_NONE, -1); return fd; }
  int e = errno;
  if ((e == EPERM || e == EACCES) && ((type & 0xf) == SOCK_RAW || domain == AF_PACKET)) {
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | (type & (SOCK_NONBLOCK | SOCK_CLOEXEC)), 0, sp) == 0) {
      int keep = fcntl(sp[1], F_DUPFD_CLOEXEC, 700);
      get_close()(sp[1]);
      (void)keep;                 /* the peer stays open (and silent): the placeholder never becomes readable */
      set_kind(sp[0], K_INERT, -1);
      LOG("netin: socket(%d, %d, %d) not permitted: inert placeholder fd %d\n", domain, type, proto, sp[0]);
      return sp[0];
    }
  }
  errno = e;
  return -1;
}

int bind(int fd, const struct sockaddr *a, socklen_t len)
{
  int k = kind_of(fd);
  if (k == K_INERT) return 0;
  if (a && (a->sa_family == AF_INET || a->sa_family == AF_INET6) && k == K_NONE) {
    int port = sa_port(a), t = sock_type(fd);
    for (int i = 0; i < MAXCH; i++) {
      struct chan *c = &ch[i];
      if (c->used && c->match_bind && !c->active && c->port == port && c->family == a->sa_family &&
          ((t & 0xf) == (c->stream ? SOCK_STREAM : SOCK_DGRAM))) {
        take_over(c, fd, c->stream ? SOCK_DGRAM : SOCK_DGRAM);
        if (c->server && !c->stream) queue_record(c, "bind");
        return 0;
      }
    }
    int r = get_bind()(fd, a, len);
    if (r < 0 && errno == EACCES && port > 0 && port < 1024 && len <= 28) {
      uint8_t b[28];
      memcpy(b, a, len);
      wr16(b + 2, 0);
      r = get_bind()(fd, (const struct sockaddr *)b, len);
      LOG("netin: bind port %d not permitted: fd %d bound to an ephemeral port instead (rc %d)\n", port, fd, r);
    }
    return r;
  }
  return get_bind()(fd, a, len);
}

int listen(int fd, int backlog)
{
  struct chan *c = kind_of(fd) == K_CHAN ? &ch[fdch[fd]] : NULL;
  if (c && c->stream) {
    if (c->server) queue_record(c, "listen");
    return 0;
  }
  if (kind_of(fd) == K_INERT) return 0;
  return get_listen()(fd, backlog);
}

static void flush_conn(struct chan *c)
{
  while (c->pend_len > 0) {
    ssize_t w = get_send()(c->conn_inner, c->pend, c->pend_len, MSG_DONTWAIT);
    if (w <= 0) return;
    c->pend += w; c->pend_len -= w;
  }
  if (c->pend && c->pend_len == 0) { shutdown(c->conn_inner, SHUT_WR); c->pend = NULL; }
}

static void drain_conns(void)
{
  for (int i = 0; i < MAXCH; i++) {
    struct chan *c = &ch[i];
    if (!c->used || c->conn_inner < 0) continue;
    flush_conn(c);
    char b[4096];
    for (;;) {
      ssize_t r = get_recv()(c->conn_inner, b, sizeof b, MSG_DONTWAIT);
      if (r <= 0) break;
      if (!c->resp_logged) {
        int n = 0;
        while (n < r && n < 120 && b[n] != '\r' && b[n] != '\n') n++;
        b[n] = 0;
        LOG("netin: response: %s\n", b);
        c->resp_logged = 1;
      }
    }
  }
}

static int do_accept(int fd, struct sockaddr *a, socklen_t *al, int flags)
{
  struct chan *c = &ch[fdch[fd]];
  char t;
  if (get_recv()(fd, &t, 1, MSG_DONTWAIT) != 1) { errno = EAGAIN; return -1; }
  int r = (unsigned char)t;
  if (r >= nrec) { errno = EAGAIN; return -1; }
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | (flags & (SOCK_NONBLOCK | SOCK_CLOEXEC)), 0, sp) < 0) return -1;
  int inner = fcntl(sp[1], F_DUPFD_CLOEXEC, 700);
  if (inner < 0) inner = sp[1]; else get_close()(sp[1]);
  fcntl(inner, F_SETFL, O_NONBLOCK);
  if (c->conn_inner >= 0) get_close()(c->conn_inner);
  c->conn_fd = sp[0]; c->conn_inner = inner; c->conn_open = 1; c->resp_logged = 0;
  c->pend = input + rec_off[r]; c->pend_len = rec_len[r];
  set_kind(sp[0], K_CONN, (int)(c - ch));
  flush_conn(c);
  if (a && al) *al = fill_peer(c, a, *al);
  LOG("netin: accept: connection fd %d with record %d (%d bytes)\n", sp[0], r, rec_len[r]);
  return sp[0];
}

int accept(int fd, struct sockaddr *a, socklen_t *al)
{
  if (kind_of(fd) == K_CHAN && ch[fdch[fd]].stream) return do_accept(fd, a, al, 0);
  return get_accept()(fd, a, al);
}

int accept4(int fd, struct sockaddr *a, socklen_t *al, int flags)
{
  if (kind_of(fd) == K_CHAN && ch[fdch[fd]].stream) return do_accept(fd, a, al, flags);
  return get_accept4()(fd, a, al, flags);
}

static void ubus_connect_fd(int fd);

int connect(int fd, const struct sockaddr *a, socklen_t len)
{
  if (a && a->sa_family == AF_UNIX && ubus_suffix && kind_of(fd) == K_NONE) {
    const char *p = ((const char *)a) + 2;
    size_t pl = strlen(p), sl = strlen(ubus_suffix);
    if (pl >= sl && !strcmp(p + pl - sl, ubus_suffix)) { ubus_connect_fd(fd); return 0; }
  }
  if (a && (a->sa_family == AF_INET || a->sa_family == AF_INET6) && kind_of(fd) == K_NONE) {
    int port = sa_port(a);
    for (int i = 0; i < MAXCH; i++) {
      struct chan *c = &ch[i];
      if (c->used && !c->match_bind && c->port == port && c->family == a->sa_family && !c->stream && !c->active) {
        take_over(c, fd, SOCK_DGRAM);
        memcpy(c->last_dest, sa_addr(a), a->sa_family == AF_INET6 ? 16 : 4);
        c->last_dest_port = port; c->last_dest_set = 1;
        return 0;
      }
    }
  }
  if (kind_of(fd) == K_INERT || kind_of(fd) == K_CHAN) return 0;
  return get_connect()(fd, a, len);
}

/* a message the daemon sends on a channel: remembered for the fixups; client channels get the next record */
static ssize_t chan_send(struct chan *c, const struct iovec *iov, int n, const struct sockaddr *dest)
{
  int tot = 0;
  for (int i = 0; i < n; i++) {
    int l = (int)iov[i].iov_len;
    if (tot + l > (int)sizeof c->last) l = (int)sizeof c->last - tot;
    if (l > 0) memcpy(c->last + tot, iov[i].iov_base, l);
    tot += (int)iov[i].iov_len;
  }
  c->last_len = tot < (int)sizeof c->last ? tot : (int)sizeof c->last;
  if (dest && (dest->sa_family == AF_INET || dest->sa_family == AF_INET6)) {
    memcpy(c->last_dest, sa_addr(dest), dest->sa_family == AF_INET6 ? 16 : 4);
    c->last_dest_port = sa_port(dest); c->last_dest_set = 1;
  }
  c->idle_since_send = 0;
  char hx[17];
  int hn = c->last_len < 8 ? c->last_len : 8;
  for (int i = 0; i < hn; i++) { static const char d[] = "0123456789abcdef"; hx[2 * i] = d[c->last[i] >> 4]; hx[2 * i + 1] = d[c->last[i] & 15]; }
  hx[2 * hn] = 0;
  LOG("netin: daemon sent %d bytes on fd %d ch=%d head=%s\n", tot, c->fd, (int)(c - ch), hx);
  if (!c->server) queue_record(c, "after send");
  return tot;
}

/* sendto/sendmsg on a not yet taken over socket towards a `dest` channel's port */
static struct chan *dest_channel(int fd, const struct sockaddr *dest)
{
  if (!dest || kind_of(fd) != K_NONE || (dest->sa_family != AF_INET && dest->sa_family != AF_INET6)) return NULL;
  int port = sa_port(dest);
  for (int i = 0; i < MAXCH; i++) {
    struct chan *c = &ch[i];
    if (c->used && !c->match_bind && !c->active && !c->stream && c->port == port && c->family == dest->sa_family) {
      take_over(c, fd, SOCK_DGRAM);
      return c;
    }
  }
  return NULL;
}

static ssize_t ubus_write(int fd, const struct iovec *iov, int n);

ssize_t sendto(int fd, const void *b, size_t l, int fl, const struct sockaddr *d, socklen_t dl)
{
  struct chan *c = kind_of(fd) == K_CHAN ? &ch[fdch[fd]] : dest_channel(fd, d);
  struct iovec v = {(void *)b, l};
  if (c && !c->stream) return chan_send(c, &v, 1, d);
  if (kind_of(fd) == K_UBUS) return ubus_write(fd, &v, 1);
  if (kind_of(fd) == K_INERT) return (ssize_t)l;
  return get_sendto()(fd, b, l, fl, d, dl);
}

ssize_t sendmsg(int fd, const struct msghdr *m, int fl)
{
  struct chan *c = kind_of(fd) == K_CHAN ? &ch[fdch[fd]] : dest_channel(fd, m ? m->msg_name : NULL);
  if (c && !c->stream) return chan_send(c, m->msg_iov, m->msg_iovlen, m->msg_name);
  if (kind_of(fd) == K_UBUS) return ubus_write(fd, m->msg_iov, m->msg_iovlen);
  if (kind_of(fd) == K_INERT) { ssize_t t = 0; for (int i = 0; i < m->msg_iovlen; i++) t += m->msg_iov[i].iov_len; return t; }
  return get_sendmsg()(fd, m, fl);
}

ssize_t send(int fd, const void *b, size_t l, int fl)
{
  struct iovec v = {(void *)b, l};
  if (kind_of(fd) == K_CHAN && !ch[fdch[fd]].stream) return chan_send(&ch[fdch[fd]], &v, 1, NULL);
  if (kind_of(fd) == K_UBUS) return ubus_write(fd, &v, 1);
  if (kind_of(fd) == K_INERT) return (ssize_t)l;
  return get_send()(fd, b, l, fl);
}

ssize_t write(int fd, const void *b, size_t l)
{
  struct iovec v = {(void *)b, l};
  int k = kind_of(fd);
  if (k == K_CHAN && !ch[fdch[fd]].stream) return chan_send(&ch[fdch[fd]], &v, 1, NULL);
  if (k == K_UBUS) return ubus_write(fd, &v, 1);
  if (k == K_INERT) return (ssize_t)l;
  return get_write()(fd, b, l);
}

ssize_t writev(int fd, const struct iovec *iov, int n)
{
  int k = kind_of(fd);
  if (k == K_CHAN && !ch[fdch[fd]].stream) return chan_send(&ch[fdch[fd]], iov, n, NULL);
  if (k == K_UBUS) return ubus_write(fd, iov, n);
  return get_writev()(fd, iov, n);
}

/* receive on a datagram channel: real data from the socketpair, a fake source and PKTINFO, virtual-time waits */
static ssize_t chan_recv(int fd, struct msghdr *um, int flags)
{
  struct chan *c = &ch[fdch[fd]];
  for (;;) {
    struct msghdr m;
    memset(&m, 0, sizeof m);
    m.msg_iov = um->msg_iov; m.msg_iovlen = um->msg_iovlen;
    ssize_t r = get_recvmsg()(fd, &m, flags | MSG_DONTWAIT);
    if (r >= 0) {
      um->msg_flags = m.msg_flags;
      if (um->msg_name) um->msg_namelen = fill_peer(c, um->msg_name, um->msg_namelen);
      else um->msg_namelen = 0;
      fill_control(c, um);
      LOG("netin: daemon received %d bytes on fd %d\n", (int)r, fd);
      return r;
    }
    if (errno != EAGAIN) return r;
    if ((flags & MSG_DONTWAIT) || nonblocking(fd)) { errno = EAGAIN; return -1; }
    if (!idle(c->rcvtimeo_ms)) { errno = EAGAIN; return -1; }
  }
}

ssize_t recvmsg(int fd, struct msghdr *m, int fl)
{
  if (kind_of(fd) == K_CHAN && !ch[fdch[fd]].stream) return chan_recv(fd, m, fl);
  return get_recvmsg()(fd, m, fl);
}

ssize_t recvfrom(int fd, void *b, size_t l, int fl, struct sockaddr *a, socklen_t *al)
{
  if (kind_of(fd) == K_CHAN && !ch[fdch[fd]].stream) {
    struct iovec v = {b, l};
    struct msghdr m = {a, al ? *al : 0, &v, 1, NULL, 0, 0};
    ssize_t r = chan_recv(fd, &m, fl);
    if (r >= 0 && al) *al = m.msg_namelen;
    return r;
  }
  return get_recvfrom()(fd, b, l, fl, a, al);
}

ssize_t recv(int fd, void *b, size_t l, int fl)
{
  if (kind_of(fd) == K_CHAN && !ch[fdch[fd]].stream) {
    struct iovec v = {b, l};
    struct msghdr m = {NULL, 0, &v, 1, NULL, 0, 0};
    return chan_recv(fd, &m, fl);
  }
  return get_recv()(fd, b, l, fl);
}

ssize_t read(int fd, void *b, size_t l)
{
  int k = kind_of(fd);
  if (k == K_CHAN && !ch[fdch[fd]].stream) return recv(fd, b, l, 0);
  if (k == K_CONN) flush_conn(&ch[fdch[fd]]);
  return get_read()(fd, b, l);
}

static int is_internal_fd(int fd)
{
  if (fd < 0) return 0;
  if (fd == log_fd || fd == ubus_inner) return 1;
  for (int i = 0; i < MAXCH; i++)
    if (ch[i].used && (fd == ch[i].inner || fd == ch[i].conn_inner)) return 1;
  return 0;
}

int close(int fd)
{
  int k = kind_of(fd);
  if (is_internal_fd(fd)) return 0;     /* a daemon's "close every descriptor" loop must not close the shim's ends */
  if (k == K_CONN) {
    struct chan *c = &ch[fdch[fd]];
    c->conn_open = 0;
    drain_conns();
    LOG("netin: connection fd %d closed by the daemon\n", fd);
  } else if (k == K_CHAN) {
    struct chan *c = &ch[fdch[fd]];
    LOG("netin: channel fd %d closed by the daemon\n", fd);
    c->fd = -1;
    if (!c->match_bind) {         /* a per-query socket (e.g. dnsmasq upstream): the next one becomes the channel */
      int in = c->inner;
      c->inner = -1; c->active = 0;
      if (in >= 0) get_close()(in);
    }
  }
  set_kind(fd, K_NONE, -1);
  return get_close()(fd);
}

int dup2(int o, int n)
{
  if (n != o) set_kind(n, K_NONE, -1);
  return get_dup2()(o, n);
}

int setsockopt(int fd, int lv, int opt, const void *v, socklen_t l)
{
  int k = kind_of(fd);
  if (k == K_CHAN || k == K_CONN) {
    struct chan *c = &ch[fdch[fd]];
    if ((lv == IPPROTO_IP && opt == IP_PKTINFO) || (lv == IPPROTO_IPV6 && opt == IPV6_RECVPKTINFO))
      c->want_pktinfo = (v && l >= 4) ? *(const int *)v != 0 : 1;
    if (lv == SOL_SOCKET && (opt == SO_RCVTIMEO || opt == SO_RCVTIMEO_NEW) && v) {
      int64_t s, us;
      if (opt == SO_RCVTIMEO_NEW || l >= 16) { s = ((const int64_t *)v)[0]; us = ((const int64_t *)v)[1]; }
      else { s = ((const int32_t *)v)[0]; us = ((const int32_t *)v)[1]; }
      c->rcvtimeo_ms = (s || us) ? s * 1000 + sdiv64(us, 1000) : -1;
    }
    return 0;
  }
  if (k == K_INERT || k == K_UBUS) return 0;
  int r = get_setsockopt()(fd, lv, opt, v, l);
  if (r < 0 && errno == EPERM) { LOG("netin: setsockopt(%d, %d, %d) not permitted: reported as done\n", fd, lv, opt); return 0; }
  return r;
}

int getsockopt(int fd, int lv, int opt, void *v, socklen_t *l)
{
  int k = kind_of(fd);
  if ((k == K_CHAN || k == K_CONN) && lv == SOL_SOCKET && v && l && *l >= 4) {
    if (opt == SO_ERROR) { *(int *)v = 0; *l = 4; return 0; }
    if (opt == SO_TYPE) { *(int *)v = (ch[fdch[fd]].stream ? SOCK_STREAM : SOCK_DGRAM); *l = 4; return 0; }
  }
  int r = get_getsockopt()(fd, lv, opt, v, l);
  if (r < 0 && (k == K_CHAN || k == K_CONN || k == K_INERT) && v && l) { memset(v, 0, *l); return 0; }
  return r;
}

int getsockname(int fd, struct sockaddr *a, socklen_t *l)
{
  int k = kind_of(fd);
  if ((k == K_CHAN || k == K_CONN) && l) { *l = fill_local(&ch[fdch[fd]], a, *l); return 0; }
  return get_getsockname()(fd, a, l);
}

int getpeername(int fd, struct sockaddr *a, socklen_t *l)
{
  int k = kind_of(fd);
  if (k == K_CONN && l) { *l = fill_peer(&ch[fdch[fd]], a, *l); return 0; }
  return get_getpeername()(fd, a, l);
}

/* ------------------------------------------------------------------ ubus emulator (libubus wire protocol) */
/* message = header {u8 version=0, u8 type, be16 seq, be32 peer} + one blob_attr (be32 id<<24|len) holding attrs.
 * Requests are answered when written; the replies are already in the socket when libubus polls for them. */
enum { UM_HELLO, UM_STATUS, UM_DATA, UM_PING, UM_LOOKUP, UM_INVOKE, UM_ADD_OBJECT, UM_REMOVE_OBJECT, UM_SUBSCRIBE,
       UM_UNSUBSCRIBE, UM_NOTIFY, UM_MONITOR };
enum { UA_UNSPEC, UA_STATUS, UA_OBJPATH, UA_OBJID, UA_METHOD, UA_OBJTYPE, UA_SIGNATURE, UA_DATA, UA_TARGET };
enum { US_OK, US_INVALID_COMMAND, US_INVALID_ARGUMENT, US_METHOD_NOT_FOUND, US_NOT_FOUND };
#define BLOB_EXT 0x80000000u
enum { BM_TABLE = 2, BM_STRING = 3, BM_BOOL = 7 };

#define UOBJ 64
#define UMETH 48
static struct { char name[48]; int nm; char m[UMETH][32]; } uobj[UOBJ];
static int nuobj;
static struct { char obj[48]; char m[32]; } uunauth[64];
static int nunauth;
static int ubus_inner = -1, ubus_fd = -1, next_objid = 0x800;
static uint8_t urx[1 << 17];
static int urx_len;

static void copy_word(char *dst, int cap, const char **p)
{
  int n = 0;
  while (**p == ' ' || **p == '\t') (*p)++;
  while (**p && **p != ' ' && **p != '\t' && **p != '\n') { if (n < cap - 1) dst[n++] = **p; (*p)++; }
  dst[n] = 0;
}

static int find_obj(const char *n)
{
  for (int i = 0; i < nuobj; i++) if (!strcmp(uobj[i].name, n)) return i;
  return -1;
}

static void add_obj_method(const char *o, const char *m)
{
  int i = find_obj(o);
  if (i < 0) { if (nuobj >= UOBJ) return; i = nuobj++; snprintf(uobj[i].name, sizeof uobj[i].name, "%s", o); }
  for (int j = 0; j < uobj[i].nm; j++) if (!strcmp(uobj[i].m[j], m)) return;
  if (m[0] && uobj[i].nm < UMETH) snprintf(uobj[i].m[uobj[i].nm++], 32, "%s", m);
}

static void ubus_init(void)
{
  const char *f = getenv("NETIN_UBUS_ACL");
  static char buf[32768];
  int n = 0;
  if (f && *f) {
    int fd = open(f, 0);
    if (fd >= 0) { ssize_t r; while ((r = get_read()(fd, buf + n, sizeof buf - 1 - n)) > 0) n += r; get_close()(fd); }
  }
  buf[n] = 0;
  for (const char *p = buf; *p;) {
    char w[48], o[48], m[32];
    copy_word(w, sizeof w, &p);
    if (!strcmp(w, "obj")) {
      copy_word(o, sizeof o, &p);
      add_obj_method(o, "");
      for (;;) { copy_word(m, sizeof m, &p); if (!m[0]) break; add_obj_method(o, m); }
    } else if (!strcmp(w, "unauth") && nunauth < 64) {
      copy_word(uunauth[nunauth].obj, 48, &p);
      copy_word(uunauth[nunauth].m, 32, &p);
      nunauth++;
    }
    while (*p && *p != '\n') p++;
    if (*p) p++;
  }
  add_obj_method("session", "access");     /* uhttpd checks every call with session.access */
  add_obj_method("session", "login");
}

/* blob writer */
static uint8_t ub[1 << 16];
static int ublen, ustack[8], usp;
static void bput_hdr(uint32_t id_len_raw, int at) { wr32(ub + at, id_len_raw); }
static int bopen(int id, int ext)
{
  int at = ublen;
  ublen += 4;
  ustack[usp++] = at;
  bput_hdr((uint32_t)id << 24 | (ext ? BLOB_EXT : 0), at);
  return at;
}
static void bclose(void)
{
  int at = ustack[--usp];
  uint32_t len = (uint32_t)(ublen - at);
  bput_hdr((rd32(ub + at) & 0xff000000u) | len, at);
  while (ublen & 3) ub[ublen++] = 0;
}
static void battr(int id, const void *d, int len)
{
  bopen(id, 0);
  memcpy(ub + ublen, d, len); ublen += len;
  bclose();
}
static void bu32(int id, uint32_t v) { uint8_t b[4]; wr32(b, v); battr(id, b, 4); }
static void bstr(int id, const char *s) { battr(id, s, (int)strlen(s) + 1); }
static void bm_name(const char *name)
{
  int nl = (int)strlen(name), hl = (int)pad4((uint32_t)(2 + nl + 1));
  wr16(ub + ublen, (uint32_t)nl);
  memcpy(ub + ublen + 2, name, nl);
  memset(ub + ublen + 2 + nl, 0, hl - 2 - nl);
  ublen += hl;
}
static void bm_open(int type, const char *name) { bopen(type, 1); bm_name(name); }
static void bm_bool(const char *name, int v) { bm_open(BM_BOOL, name); ub[ublen++] = (uint8_t)(v != 0); bclose(); }

static void ubus_send(int type, uint32_t seq, uint32_t peer)
{
  /* ub holds one top-level blob (id 0) at offset 8 */
  ub[0] = 0; ub[1] = (uint8_t)type; wr16(ub + 2, seq); wr32(ub + 4, peer);
  get_send()(ubus_inner, ub, ublen, MSG_DONTWAIT);
}
static void ubus_begin(void) { ublen = 8; usp = 0; bopen(0, 0); }
static void ubus_status(uint32_t seq, uint32_t peer, int st) { ubus_begin(); bu32(UA_STATUS, (uint32_t)st); bclose(); ubus_send(UM_STATUS, seq, peer); }

static int unauth_allowed(const char *obj, const char *fn)
{
  for (int i = 0; i < nunauth; i++)
    if ((!strcmp(uunauth[i].obj, obj) || !strcmp(uunauth[i].obj, "*")) && (!strcmp(uunauth[i].m, fn) || !strcmp(uunauth[i].m, "*")))
      return 1;
  return 0;
}

/* first string member `key` of a blobmsg table (data, len) */
static const char *bm_string(const uint8_t *d, int len, const char *key)
{
  for (int o = 0; o + 4 <= len;) {
    uint32_t h = rd32(d + o), al = h & 0xffffff;
    if (al < 4 || o + (int)al > len) break;
    if ((h & BLOB_EXT) && ((h >> 24) & 0x7f) == BM_STRING && al >= 7) {
      int nl = rd16(d + o + 4), hl = (int)pad4((uint32_t)(2 + nl + 1));
      if (4 + hl < (int)al && nl == (int)strlen(key) && !memcmp(d + o + 6, key, nl) && d[o + al - 1] == 0)
        return (const char *)d + o + 4 + hl;
    }
    o += (int)pad4(al);
  }
  return NULL;
}

static void ubus_handle(const uint8_t *msg, int len)
{
  int type = msg[1];
  uint32_t seq = rd16(msg + 2), peer = rd32(msg + 4);
  const uint8_t *top = msg + 8;
  int tl = (int)(rd32(top) & 0xffffff);
  if (tl > len - 8) tl = len - 8;
  const char *path = NULL, *method = NULL;
  uint32_t objid = 0; int have_id = 0;
  const uint8_t *data = NULL; int dlen = 0;
  for (int o = 4; o + 4 <= tl;) {
    uint32_t h = rd32(top + o), al = h & 0xffffff;
    int id = (int)((h >> 24) & 0x7f);
    if (al < 4 || o + (int)al > tl) break;
    const uint8_t *d = top + o + 4; int dl = (int)al - 4;
    if (id == UA_OBJPATH && dl > 0 && d[dl - 1] == 0) path = (const char *)d;
    else if (id == UA_METHOD && dl > 0 && d[dl - 1] == 0) method = (const char *)d;
    else if (id == UA_OBJID && dl == 4) { objid = rd32(d); have_id = 1; }
    else if (id == UA_DATA) { data = d; dlen = dl; }
    o += (int)pad4(al);
  }
  if (type == UM_LOOKUP) {
    int found = 0;
    for (int i = 0; i < nuobj; i++) {
      size_t pl = path ? strlen(path) : 0;
      int match = !path || !strcmp(path, uobj[i].name) ||
                  (pl && path[pl - 1] == '*' && !strncmp(path, uobj[i].name, pl - 1));
      if (!match) continue;
      found = 1;
      ubus_begin();
      bstr(UA_OBJPATH, uobj[i].name);
      bu32(UA_OBJID, 0x100 + i);
      bu32(UA_OBJTYPE, 0x400 + i);
      bopen(UA_SIGNATURE, 0);
      for (int j = 0; j < uobj[i].nm; j++) { bm_open(BM_TABLE, uobj[i].m[j]); bclose(); }
      bclose();
      bclose();
      ubus_send(UM_DATA, seq, peer);
    }
    LOG("netin: ubus lookup %s -> %s\n", path ? path : "(all)", found ? "found" : "not found");
    ubus_status(seq, peer, found ? US_OK : US_NOT_FOUND);
  } else if (type == UM_INVOKE) {
    int i = have_id ? (int)objid - 0x100 : -1;
    if (i < 0 || i >= nuobj || !method) { ubus_status(seq, peer, US_NOT_FOUND); return; }
    int known = 0;
    for (int j = 0; j < uobj[i].nm; j++) if (!strcmp(uobj[i].m[j], method)) known = 1;
    if (!known) { LOG("netin: ubus invoke %s.%s -> method not found\n", uobj[i].name, method); ubus_status(seq, peer, US_METHOD_NOT_FOUND); return; }
    ubus_begin();
    bu32(UA_OBJID, 0x100 + (uint32_t)i);
    bopen(UA_DATA, 0);
    if (!strcmp(uobj[i].name, "session") && !strcmp(method, "access")) {
      const char *sid = data ? bm_string(data, dlen, "ubus_rpc_session") : NULL;
      const char *ob = data ? bm_string(data, dlen, "object") : NULL;
      const char *fn = data ? bm_string(data, dlen, "function") : NULL;
      int allow = sid && ob && fn && !strcmp(sid, "00000000000000000000000000000000") && unauth_allowed(ob, fn);
      bm_bool("access", allow);
      LOG("netin: ubus session.access %s.%s (session %s) -> %s\n", ob ? ob : "?", fn ? fn : "?", sid ? sid : "?", allow ? "allowed" : "denied");
    } else {
      LOG("netin: ubus invoke %s.%s -> ok (empty result)\n", uobj[i].name, method);
    }
    bclose();
    bclose();
    ubus_send(UM_DATA, seq, peer);
    ubus_status(seq, peer, US_OK);
  } else if (type == UM_ADD_OBJECT) {
    ubus_begin();
    bu32(UA_OBJID, (uint32_t)next_objid);
    bu32(UA_OBJTYPE, (uint32_t)next_objid++);
    bclose();
    ubus_send(UM_DATA, seq, peer);
    ubus_status(seq, peer, US_OK);
  } else {
    ubus_status(seq, peer, US_OK);
  }
}

static ssize_t ubus_write(int fd, const struct iovec *iov, int n)
{
  (void)fd;
  ssize_t tot = 0;
  for (int i = 0; i < n; i++) {
    int l = (int)iov[i].iov_len;
    if (urx_len + l > (int)sizeof urx) l = (int)sizeof urx - urx_len;
    memcpy(urx + urx_len, iov[i].iov_base, l);
    urx_len += l;
    tot += (ssize_t)iov[i].iov_len;
  }
  while (urx_len >= 12) {
    int bl = (int)(rd32(urx + 8) & 0xffffff);
    int need = 8 + (int)pad4((uint32_t)(bl < 4 ? 4 : bl));
    if (urx_len < need) break;
    ubus_handle(urx, need);
    memcpy(urx, urx + need, urx_len - need);
    urx_len -= need;
  }
  return tot;
}

static void ubus_connect_fd(int fd)
{
  int inner = swap_socket(fd, SOCK_STREAM);
  if (inner < 0) return;
  ubus_fd = fd; ubus_inner = inner;
  set_kind(fd, K_UBUS, -1);
  ubus_begin(); bclose();
  ub[0] = 0; ub[1] = UM_HELLO; wr16(ub + 2, 0); wr32(ub + 4, 0x7a6b5c4du);   /* client id (> 1) */
  get_send()(ubus_inner, ub, ublen, MSG_DONTWAIT);
  LOG("netin: ubus connection on fd %d emulated (%d objects from the ACL model)\n", fd, nuobj);
}
