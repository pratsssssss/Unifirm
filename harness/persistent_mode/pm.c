/* libpm.so: persistent-mode guest preload for the UNIFIRM httpd harness (ARM, uClibc).
 *
 * Loaded BEFORE server/libharness.so. It does not change the harness: every call it wraps is passed on to the
 * harness or libc. It adds four things that persistent mode needs:
 *
 * 1. The gate. A one-instruction function (bx lr) at a fixed guest address PM_GATE (default 0x2a000000).
 *    The first time the harness asks for the testcase (its read(0, ...) inside accept(), after httpd's init and
 *    the login priming), we call the gate. AFL_QEMU_PERSISTENT_ADDR and AFL_ENTRYPOINT both point at it, so:
 *      - the fork server starts there (init + login run once, not per input);
 *      - qemuafl takes the memory/register snapshot there;
 *      - pm_hook.so (host side) runs there for every input: it restores state and copies the input into our
 *        buffer, then returns (r0 = length, r1 = PM_MAGIC) through the gate.
 *    Without the hook (plain qemu, fork mode, the CmpLog run) the gate returns r1 = cap != PM_MAGIC and read(0)
 *    falls through to stdin, so the same .so is safe everywhere.
 * 2. _exit() -> exit_group. uClibc's _exit uses the exit syscall, but qemuafl's AFL_QEMU_PERSISTENT_EXITS only
 *    catches exit_group on ARM. The harness ends every request with _exit(0) (close of the client fd), so this is
 *    the end of a persistent iteration: qemuafl jumps back to the gate instead of exiting.
 * 3. Exact listen-socket state. The harness drains one byte from its listen socketpair for every delivered
 *    request. That byte is kernel state, which a memory snapshot does not restore. After the gate we build a fresh
 *    socketpair with the same number of pending bytes and dup2 it onto the same fd numbers, with the same flags.
 * 4. A frozen clock. Login state is time based (get_uptime() = atoi(/proc/uptime)). The snapshot holds a session
 *    created at gate time, so after the gate every clock the target reads is "time at the gate + time spent in
 *    this input": time, gettimeofday, times, sysinfo, get_uptime. Second-resolution clocks stay constant for the
 *    first second of an input, so they cannot flip between runs. Before the gate the real clock is used.
 *
 * Env: PM_GATE=<hex addr>  PM_CLOCK=0 (ablation: real clock)  PM_LISTEN=0 (ablation: no listen reset)
 *      PM_ITIMER=0 (ablation: leave httpd's ITIMER_REAL running in the fork-server parent)
 *      PM_TIMESKIP=1 (opt-in, OFF by default: fast-forward idle select()/poll() waits; costs ~1% fork-mode
 *      reproducibility, see pass_gate())  PM_IDLE_MAX=<seconds> (with PM_TIMESKIP=1: idle cap, default 120)
 *      PM_DEBUG=1 (log to stderr).
 * Build: arm-linux-gnueabi-gcc against the rootfs uClibc (see build.sh). */
typedef unsigned long ul;
typedef unsigned long long u64;
extern void *dlsym(void *h, const char *s);
extern long syscall(long n, ...);
extern char *getenv(const char *n);
#define RTLD_NEXT ((void *)-1L)

#define PM_MAGIC 0x504d4147u          /* "PMAG", must match pm_hook.c */
#define CAP 65535                     /* the harness reads at most sizeof(g_req)-1 = 65535 bytes */

/* ARM EABI syscall numbers */
#define SYS_read 3
#define SYS_write 4
#define SYS_close 6
#define SYS_times 43
#define SYS_ioctl 54
#define SYS_dup2 63
#define SYS_gettimeofday 78
#define SYS_munmap 91
#define SYS_sysinfo 116
#define SYS_mprotect 125
#define SYS_mmap2 192
#define SYS_fcntl64 221
#define SYS_exit_group 248
#define SYS_clock_gettime 263
#define SYS_socketpair 288
#define SYS_rt_sigaction 174
#define SYS_setitimer 104
#define SIGCHLD 17
#define FIONREAD 0x541b
#define F_GETFD 1
#define F_SETFD 2
#define F_GETFL 3
#define F_SETFL 4

static ul slen(const char *s) { ul n = 0; while (s && s[n]) n++; return n; }
static void dbg(const char *s)
{
    static int on = -1;
    if (on < 0) on = getenv("PM_DEBUG") ? 1 : 0;
    if (on) syscall(SYS_write, 2, s, slen(s));
}
static ul hexval(const char *s)
{
    ul v = 0;
    if (s && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    for (; s && *s; s++) {
        int c = *s, d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10
                      : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (d < 0) break;
        v = v * 16 + d;
    }
    return v;
}
static int env_off(const char *n) { const char *v = getenv(n); return v && v[0] == '0'; }

/* ---------------- gate page ---------------- */
static ul g_gate;                      /* guest address of the gate, 0 = not mapped */
__attribute__((constructor)) static void pm_init(void)
{
    ul want = 0x2a000000;
    const char *e = getenv("PM_GATE");
    if (e && e[0]) want = hexval(e);
    /* PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS; a hint, then check we got exactly that address */
    long p = syscall(SYS_mmap2, want, 4096, 3, 0x22, -1, 0);
    if (p != (long)want) {
        dbg("[PM] gate page not at PM_GATE; persistent mode unavailable\n");
        /* p is a raw syscall return: a real pointer, or -1..-4095 encoding -errno. The old check here
         * (`p > 0 && p < -4096L`) could never be true (0 < p < -4096 is impossible once p is signed), so a
         * mapping that landed at some OTHER address than PM_GATE was never unmapped. Unsigned-range check instead. */
        if ((unsigned long)p < (unsigned long)-4095L) syscall(SYS_munmap, p, 4096);
        return;
    }
    *(volatile unsigned *)want = 0xe12fff1eu;          /* bx lr (ARM) */
    syscall(SYS_mprotect, want, 4096, 5);               /* r-x: not writable, so not in the memory snapshot */
    g_gate = want;
}

/* ---------------- clock ---------------- */
struct tv { long s, us; };
struct ts { long s, ns; };
struct tms { long u, s, cu, cs; };
struct si { long uptime; ul loads[3]; ul totalram, freeram, sharedram, bufferram, totalswap, freeswap;
            unsigned short procs, pad; ul totalhigh, freehigh; unsigned mem_unit; char f[8]; };
static int g_gated;                    /* the gate was passed in this process (and so in this input) */
static int g_clock = 1;
static u64 b_us;                       /* gettimeofday at the gate, microseconds */
static long b_ticks, b_up;             /* times() and get_uptime() at the gate */
static struct tms b_tms;
static struct si b_si;
static u64 i_mono;                     /* CLOCK_MONOTONIC when this input started (after the gate) */
static int (*n_get_uptime)(void);

static u64 mono_us(void)
{
    struct ts t;
    syscall(SYS_clock_gettime, 1, &t);
    return (u64)t.s * 1000000ull + (u64)t.ns / 1000;
}
static u64 g_skip;                     /* virtual time skipped by select/poll in this input (time skipping) */
static u64 elapsed_us(void) { return mono_us() - i_mono + g_skip; }
static int virt(void) { return g_gated && g_clock; }

static void clock_base(void)           /* called just before the gate: these values are in the snapshot */
{
    struct tv t;
    syscall(SYS_gettimeofday, &t, 0);
    b_us = (u64)t.s * 1000000ull + (u64)t.us;
    b_ticks = syscall(SYS_times, &b_tms);
    syscall(SYS_sysinfo, &b_si);
    if (!n_get_uptime) n_get_uptime = (int (*)(void))dlsym(RTLD_NEXT, "get_uptime");
    b_up = n_get_uptime ? n_get_uptime() : b_si.uptime;
}

long time(long *t)
{
    long v;
    if (virt()) v = (long)(b_us / 1000000ull) + (long)(elapsed_us() / 1000000ull);
    else { struct tv x; syscall(SYS_gettimeofday, &x, 0); v = x.s; }
    if (t) *t = v;
    return v;
}
int gettimeofday(struct tv *tv, void *tz)
{
    if (!virt()) return syscall(SYS_gettimeofday, tv, tz);
    u64 v = b_us + elapsed_us();
    if (tv) { tv->s = (long)(v / 1000000ull); tv->us = (long)(v % 1000000ull); }
    if (tz) { ((int *)tz)[0] = 0; ((int *)tz)[1] = 0; }
    return 0;
}
long times(struct tms *b)
{
    if (!virt()) return syscall(SYS_times, b);
    if (b) *b = b_tms;
    return b_ticks + (long)(elapsed_us() / 10000ull);    /* 100 ticks per second */
}
int sysinfo(struct si *s)
{
    if (!virt()) return syscall(SYS_sysinfo, s);
    if (s) { *s = b_si; s->uptime = b_si.uptime + (long)(elapsed_us() / 1000000ull); }
    return 0;
}
int get_uptime(void)
{
    if (!n_get_uptime) n_get_uptime = (int (*)(void))dlsym(RTLD_NEXT, "get_uptime");
    if (!virt()) return n_get_uptime ? n_get_uptime() : 0;
    return (int)b_up + (int)(elapsed_us() / 1000000ull);
}

/* ---------------- listen socket discovery and reset ---------------- */
static int in_socket, last_pair[2] = { -1, -1 };
static int peer_of[64];                /* peer fd + 1 of a socketpair the harness made inside socket() */
static int g_lfd = -1, g_lpeer = -1;   /* the listening socket httpd uses, and the harness's write end */
static long g_lpending;                /* bytes pending on it at the gate */

int socketpair(int d, int t, int p, int *sv)
{
    static int (*n)(int, int, int, int *);
    if (!n) n = (int (*)(int, int, int, int *))dlsym(RTLD_NEXT, "socketpair");
    int r = n(d, t, p, sv);
    if (r == 0 && in_socket) { last_pair[0] = sv[0]; last_pair[1] = sv[1]; }
    return r;
}
int socket(int d, int t, int p)
{
    static int (*n)(int, int, int);
    if (!n) n = (int (*)(int, int, int))dlsym(RTLD_NEXT, "socket");
    in_socket = 1; last_pair[0] = last_pair[1] = -1;
    int r = n(d, t, p);
    in_socket = 0;
    if (r >= 0 && r < 64 && last_pair[0] == r) peer_of[r] = last_pair[1] + 1;
    return r;
}
int listen(int fd, int b)
{
    static int (*n)(int, int);
    if (!n) n = (int (*)(int, int))dlsym(RTLD_NEXT, "listen");
    if (fd >= 0 && fd < 64 && peer_of[fd]) { g_lfd = fd; g_lpeer = peer_of[fd] - 1; }
    return n(fd, b);
}
static void listen_reset(void)
{
    if (g_lfd < 0 || g_lpeer < 0) return;
    /* fetch both ends' flags before swapping the fds; previously only g_lfd's were saved, so g_lpeer always came
     * back blocking/non-cloexec regardless of what it had (harmless here since the harness never sets anything on
     * the peer end, but asymmetric and a latent bug if that ever changes). */
    long fl = syscall(SYS_fcntl64, g_lfd, F_GETFL), fdf = syscall(SYS_fcntl64, g_lfd, F_GETFD);
    long pfl = syscall(SYS_fcntl64, g_lpeer, F_GETFL), pfdf = syscall(SYS_fcntl64, g_lpeer, F_GETFD);
    int sp[2];
    if (syscall(SYS_socketpair, 1, 1, 0, sp) != 0) return;   /* AF_UNIX, SOCK_STREAM, as the harness does */
    for (long i = 0; i < g_lpending; i++) syscall(SYS_write, sp[1], "x", 1);
    syscall(SYS_dup2, sp[0], g_lfd);
    syscall(SYS_dup2, sp[1], g_lpeer);
    syscall(SYS_close, sp[0]);
    syscall(SYS_close, sp[1]);
    if (fl >= 0) syscall(SYS_fcntl64, g_lfd, F_SETFL, fl);
    if (fdf >= 0) syscall(SYS_fcntl64, g_lfd, F_SETFD, fdf);
    if (pfl >= 0) syscall(SYS_fcntl64, g_lpeer, F_SETFL, pfl);
    if (pfdf >= 0) syscall(SYS_fcntl64, g_lpeer, F_SETFD, pfdf);
}

/* ---------------- the input ---------------- */
static unsigned char g_buf[CAP + 1];
static int g_staged;                   /* the hook delivered this input into g_buf */
static ul g_len, g_off;

/* ---------------- time skipping ----------------
 * Under the harness nothing can arrive after the request: the whole input is written and shut down before httpd
 * reads it, fork() is stubbed, there are no threads. So when httpd waits in select()/poll() with nothing ready, the
 * real call would only sleep until its timeout. After the gate we return "timed out" at once and add the timeout to
 * the virtual clock, so timers and time checks see the time pass. httpd's typical end state is exactly that: the
 * request handled, the client connection not closed (so the harness never exits), select() on the listen socket
 * every second, forever: a 2 s AFL timeout per input in fork mode. Here the input ends (exit_group 0) once
 * PM_IDLE_MAX virtual seconds (default 120, two periods of httpd's 60 s alarm) passed idle, or at once for an
 * infinite wait. ITIMER_REAL is followed in virtual time: when skipped time passes its deadline, SIGALRM is raised
 * now. CPU-bound loops never reach select(), AFL still reports them as hangs. OFF by default; PM_TIMESKIP=1 turns
 * it on (see the caveat at its use in pass_gate(), below: it costs ~1% fork-mode reproducibility).
 * (sleep/usleep/nanosleep are already no-ops in libharness.) */
static int g_tskip;
static u64 g_idle_max = 120000000ull, g_vdl, g_vint;   /* idle cap; virtual ITIMER_REAL deadline / interval (us) */
static ul hexval10(const char *s) { ul v = 0; while (*s >= '0' && *s <= '9') v = v * 10 + (ul)(*s++ - '0'); return v; }
static void idle_end(void)
{
    dbg("[PM] idle: input finished (time skipping)\n");
    syscall(SYS_exit_group, 0);
}
static void skip(u64 us)               /* advance the virtual clock; fire a due virtual alarm */
{
    if (us == ~0ull || g_skip + us > g_idle_max) idle_end();
    g_skip += us;
    if (g_vdl && elapsed_us() >= g_vdl) {
        struct itv1 { long is, ius, vs, vus; } now1 = { 0, 0, 0, 1 };
        g_vdl = g_vint ? elapsed_us() + g_vint : 0;
        syscall(SYS_setitimer, 0, &now1, 0);           /* SIGALRM now (delivered on the way back to the guest) */
    }
}
int setitimer(int which, const void *nv, void *ov)
{
    static int (*n)(int, const void *, void *);
    if (!n) n = (int (*)(int, const void *, void *))dlsym(RTLD_NEXT, "setitimer");
    int r = n(which, nv, ov);
    if (r == 0 && which == 0 && nv && virt()) {
        const long *v = nv;                            /* it_interval {s, us}, it_value {s, us} */
        u64 val = (u64)v[2] * 1000000ull + (u64)v[3];
        g_vdl = val ? elapsed_us() + val : 0;
        g_vint = (u64)v[0] * 1000000ull + (u64)v[1];
    }
    return r;
}
int select(int n, void *r, void *w, void *e, struct tv *to)
{
    static int (*nx)(int, void *, void *, void *, struct tv *);
    if (!nx) nx = (int (*)(int, void *, void *, void *, struct tv *))dlsym(RTLD_NEXT, "select");
    if (!virt() || !g_tskip || (to && !to->s && !to->us)) return nx(n, r, w, e, to);
    struct tv z = { 0, 0 };                            /* probe; on "nothing ready" it clears the sets, as a timeout does */
    int k = nx(n, r, w, e, &z);
    if (k != 0) return k;                              /* ready now (or an error): same as the blocking call */
    if (to) { skip((u64)to->s * 1000000ull + (u64)to->us); to->s = 0; to->us = 0; }
    else skip(~0ull);
    return 0;
}
struct pfd { int fd; short ev, rev; };
int poll(struct pfd *f, ul nf, int ms)
{
    static int (*nx)(struct pfd *, ul, int);
    if (!nx) nx = (int (*)(struct pfd *, ul, int))dlsym(RTLD_NEXT, "poll");
    if (!virt() || !g_tskip || ms == 0) return nx(f, nf, ms);
    int k = nx(f, nf, 0);
    if (k != 0) return k;
    skip(ms < 0 ? ~0ull : (u64)ms * 1000ull);
    return 0;
}

static void pass_gate(void)
{
    g_clock = !env_off("PM_CLOCK");
    int do_listen = !env_off("PM_LISTEN");
    if (g_lfd >= 0) {
        long n = 0;
        if (syscall(SYS_ioctl, g_lfd, FIONREAD, &n) == 0) g_lpending = n;
    }
    clock_base();
    /* httpd's init sets SIGCHLD to SIG_IGN. qemu-user passes that to the host, and a fork server started after
     * it (AFL_ENTRYPOINT = gate) then has its children reaped by the kernel: waitpid() fails, the fork server
     * exits. So the gate runs with SIGCHLD = SIG_DFL (the fork server stays in there), and the child gets
     * httpd's own setting back right after. The harness stubs fork(), so httpd never has children. */
    struct ksa { ul h, fl, rest; unsigned mask[2]; } dfl = { 0, 0, 0, { 0, 0 } }, old;
    int sa_ok = !env_off("PM_SIGCHLD") && syscall(SYS_rt_sigaction, SIGCHLD, &dfl, &old, 8) == 0;
    /* httpd's init arms ITIMER_REAL (60 s). Left running, it fires in the fork-server parent, which sits in the
     * fork server: qemu keeps the SIGALRM pending in the parent, and every child forked after that inherits it and
     * runs httpd's alarm handler at once (a block of extra edges after ~60 s of campaign, never seen in fork mode,
     * where no process lives 60 s). So the timer is stopped across the gate and re-armed with the same remaining
     * time in the child; in persistent mode every iteration re-arms it to the snapshot value. */
    struct itv { long is, ius, vs, vus; } it0 = { 0, 0, 0, 0 }, it_old = { 0, 0, 0, 0 };
    int it_ok = !env_off("PM_ITIMER") && syscall(SYS_setitimer, 0, &it0, &it_old) == 0;
    u64 v = 0;
    if (g_gate) v = ((u64 (*)(void *, ul))g_gate)(g_buf, CAP);   /* <- persistent loop starts here */
    /* everything below runs once per input */
    if (sa_ok) syscall(SYS_rt_sigaction, SIGCHLD, &old, 0, 8);
    if (it_ok && (it_old.vs || it_old.vus)) syscall(SYS_setitimer, 0, &it_old, 0);
    if (it_ok && (it_old.vs || it_old.vus)) {             /* the same deadline in virtual time (time skipping) */
        g_vdl = (u64)it_old.vs * 1000000ull + (u64)it_old.vus;
        g_vint = (u64)it_old.is * 1000000ull + (u64)it_old.ius;
    }
    /* opt-in, NOT default: see the time-skipping block comment above select()/poll() for why. Testing it (equiv6,
     * work/equiv6) found it makes ~1% of plain fork-mode inputs non-reproducible between two runs of the SAME
     * input (i00081/95/112/160/178: 4 edges around one select() call site flip, same total edge count, "ok" both
     * times, never changes crash/hang classification). Likely cause: the zero-timeout probe added in select()/
     * poll() removes the real blocking wait that used to give the harness's delivery path time to finish, so the
     * probe's result now depends on real scheduling. Left opt-in until that race has an actual fix; see LOG.md
     * 2026-12-05 for the numbers. */
    g_tskip = (getenv("PM_TIMESKIP") && getenv("PM_TIMESKIP")[0] == '1');
    { const char *e = getenv("PM_IDLE_MAX"); if (e && e[0]) g_idle_max = (u64)hexval10(e) * 1000000ull; }
    g_gated = 1;
    i_mono = mono_us();
    if ((unsigned)(v >> 32) == PM_MAGIC) {
        g_staged = 1;
        g_len = (unsigned)v;
        if (g_len > CAP) g_len = CAP;
        g_off = 0;
    }
    if (do_listen) listen_reset();
    dbg(g_staged ? "[PM] gate: input from hook\n" : "[PM] gate: no hook, input from stdin\n");
}

long read(int fd, void *b, ul n)
{
    static long (*nr)(int, void *, ul);
    if (!nr) nr = (long (*)(int, void *, ul))dlsym(RTLD_NEXT, "read");
    if (fd == 0) {
        if (!g_gated) pass_gate();
        if (g_staged) {
            ul k = g_len - g_off;
            if (k > n) k = n;
            unsigned char *d = (unsigned char *)b;
            for (ul i = 0; i < k; i++) d[i] = g_buf[g_off + i];
            g_off += k;
            return (long)k;
        }
    }
    return nr(fd, b, n);
}

/* ---------------- end of an input ---------------- */
void _exit(int c)
{
    syscall(SYS_exit_group, c);        /* persistent: qemuafl turns this into a jump back to the gate */
    for (;;) ;
}
