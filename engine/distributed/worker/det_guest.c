/*
 * det_guest.c -> core/engine/distributed/bin/det_guest.so (ARM32 uClibc LD_PRELOAD shim)
 *
 * Virtualizes clock, PRNG, and /dev/urandom sources inside dynamically linked
 * guest firmware binaries (stabilizing Set-Cookie session priming in
 * core/harness/web_harness/harness.c and time/nonce branches) without modifying target binaries.
 */
typedef unsigned char uint8_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef unsigned long size_t;

typedef long time_t_g;
struct timeval_g { long tv_sec; long tv_usec; };
struct timespec_g { long tv_sec; long tv_nsec; };
struct tms_g { long tms_utime; long tms_stime; long tms_cutime; long tms_cstime; };

extern void *dlsym(void *handle, const char *symbol);
extern char *getenv(const char *name);

#define RTLD_NEXT ((void *)-1L)
#define MAX_TRACK_FD 1024
#define MAX_TRACK_FP 128

static int g_inited = 0;
static uint64_t g_rng[2];
static uint64_t g_clock_base = 1700000000ULL;
static uint64_t g_tick_us = 0;
static uint8_t g_rng_fd[MAX_TRACK_FD];
static void *g_rng_fp[MAX_TRACK_FP];

static int (*real_open)(const char *, int, ...) = 0;
static int (*real_open64)(const char *, int, ...) = 0;
static int (*real_openat)(int, const char *, int, ...) = 0;
static long (*real_read)(int, void *, unsigned long) = 0;
static int (*real_close)(int) = 0;
static void *(*real_fopen)(const char *, const char *) = 0;
static void *(*real_fopen64)(const char *, const char *) = 0;
static unsigned long (*real_fread)(void *, unsigned long, unsigned long, void *) = 0;
static int (*real_fclose)(void *) = 0;

static int str_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *a == *b) { a++; b++; }
    return *a == 0 && *b == 0;
}

static uint64_t parse_u64_hex_or_dec(const char *s, uint64_t def) {
    if (!s || !s[0]) return def;
    uint64_t v = 0;
    int hex = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { s += 2; hex = 1; }
    else {
        for (const char *p = s; *p; p++) {
            if ((*p >= 'a' && *p <= 'f') || (*p >= 'A' && *p <= 'F')) { hex = 1; break; }
        }
    }
    while (*s) {
        char c = *s++;
        uint64_t d;
        if (c >= '0' && c <= '9') d = (uint64_t)(c - '0');
        else if (hex && c >= 'a' && c <= 'f') d = (uint64_t)(10 + c - 'a');
        else if (hex && c >= 'A' && c <= 'F') d = (uint64_t)(10 + c - 'A');
        else break;
        v = hex ? ((v << 4) | d) : (v * 10ULL + d);
    }
    return v ? v : def;
}

static uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void det_init_once(void) {
    if (g_inited) return;
    g_inited = 1;
    uint64_t seed = parse_u64_hex_or_dec(getenv("DET_SEED"), 0x51A7A90123456789ULL);
    uint64_t base = parse_u64_hex_or_dec(getenv("DET_CLOCK_BASE"), 1700000000ULL);
    g_clock_base = base;
    g_tick_us = 0;
    uint64_t sm = seed;
    g_rng[0] = splitmix64(&sm) | 1ULL;
    g_rng[1] = splitmix64(&sm) | 1ULL;
}

static uint64_t rotl64(uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }

static uint64_t det_next_u64(void) {
    det_init_once();
    uint64_t s0 = g_rng[0];
    uint64_t s1 = g_rng[1];
    uint64_t result = rotl64(s0 + s1, 17) + s0;
    s1 ^= s0;
    g_rng[0] = rotl64(s0, 49) ^ s1 ^ (s1 << 21);
    g_rng[1] = rotl64(s1, 28);
    return result;
}

static void det_fill(void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t i = 0;
    while (i < len) {
        uint64_t w = det_next_u64();
        size_t take = len - i;
        if (take > 8) take = 8;
        for (size_t k = 0; k < take; k++) p[i + k] = (uint8_t)(w >> (k * 8));
        i += take;
    }
}

static int is_rng_path(const char *path) {
    return str_eq(path, "/dev/urandom") || str_eq(path, "/dev/random");
}

static void resolve_io(void) {
    if (!real_open) real_open = (int (*)(const char *, int, ...))dlsym(RTLD_NEXT, "open");
    if (!real_open64) real_open64 = (int (*)(const char *, int, ...))dlsym(RTLD_NEXT, "open64");
    if (!real_openat) real_openat = (int (*)(int, const char *, int, ...))dlsym(RTLD_NEXT, "openat");
    if (!real_read) real_read = (long (*)(int, void *, unsigned long))dlsym(RTLD_NEXT, "read");
    if (!real_close) real_close = (int (*)(int))dlsym(RTLD_NEXT, "close");
    if (!real_fopen) real_fopen = (void *(*)(const char *, const char *))dlsym(RTLD_NEXT, "fopen");
    if (!real_fopen64) real_fopen64 = (void *(*)(const char *, const char *))dlsym(RTLD_NEXT, "fopen64");
    if (!real_fread) real_fread = (unsigned long (*)(void *, unsigned long, unsigned long, void *))dlsym(RTLD_NEXT, "fread");
    if (!real_fclose) real_fclose = (int (*)(void *))dlsym(RTLD_NEXT, "fclose");
}

time_t_g time(time_t_g *tloc) {
    det_init_once();
    g_tick_us += 17;
    time_t_g sec = (time_t_g)(g_clock_base + g_tick_us / 1000000ULL);
    if (tloc) *tloc = sec;
    return sec;
}

int gettimeofday(struct timeval_g *tv, void *tz) {
    (void)tz;
    det_init_once();
    g_tick_us += 17;
    if (tv) {
        tv->tv_sec = (long)(g_clock_base + g_tick_us / 1000000ULL);
        tv->tv_usec = (long)(g_tick_us % 1000000ULL);
    }
    return 0;
}

int clock_gettime(int clk_id, struct timespec_g *tp) {
    (void)clk_id;
    det_init_once();
    g_tick_us += 17;
    if (tp) {
        tp->tv_sec = (long)(g_clock_base + g_tick_us / 1000000ULL);
        tp->tv_nsec = (long)((g_tick_us % 1000000ULL) * 1000ULL);
    }
    return 0;
}

long times(struct tms_g *buf) {
    det_init_once();
    g_tick_us += 1000;
    if (buf) {
        buf->tms_utime = (long)(g_tick_us / 10000ULL);
        buf->tms_stime = 1;
        buf->tms_cutime = 0;
        buf->tms_cstime = 0;
    }
    return (long)(g_clock_base * 100ULL + g_tick_us / 10000ULL);
}

void srand(unsigned int seed) {
    det_init_once();
    uint64_t sm = ((uint64_t)seed << 32) ^ g_rng[0];
    g_rng[0] = splitmix64(&sm) | 1ULL;
    g_rng[1] = splitmix64(&sm) | 1ULL;
}

int rand(void) { return (int)(det_next_u64() & 0x7fffffffU); }

int rand_r(unsigned int *seedp) {
    uint64_t x = seedp ? (uint64_t)(*seedp) : 1ULL;
    x = splitmix64(&x);
    if (seedp) *seedp = (unsigned int)x;
    return (int)(x & 0x7fffffffU);
}

void srandom(unsigned int seed) { srand(seed); }
long random(void) { return (long)(det_next_u64() & 0x7fffffffUL); }

long getrandom(void *buf, unsigned long buflen, unsigned int flags) {
    (void)flags;
    if (buf && buflen) det_fill(buf, (size_t)buflen);
    return (long)buflen;
}

int open(const char *path, int flags, ...) {
    resolve_io();
    if (is_rng_path(path)) {
        int fd = real_open("/dev/null", 0, 0);
        if (fd >= 0 && fd < MAX_TRACK_FD) g_rng_fd[fd] = 1;
        return fd;
    }
    if (flags & 0100) {
        __builtin_va_list ap;
        __builtin_va_start(ap, flags);
        unsigned int mode = __builtin_va_arg(ap, unsigned int);
        __builtin_va_end(ap);
        return real_open(path, flags, mode);
    }
    return real_open(path, flags);
}

int open64(const char *path, int flags, ...) {
    resolve_io();
    if (!real_open64) real_open64 = real_open;
    if (is_rng_path(path)) {
        int fd = real_open64("/dev/null", 0, 0);
        if (fd >= 0 && fd < MAX_TRACK_FD) g_rng_fd[fd] = 1;
        return fd;
    }
    if (flags & 0100) {
        __builtin_va_list ap;
        __builtin_va_start(ap, flags);
        unsigned int mode = __builtin_va_arg(ap, unsigned int);
        __builtin_va_end(ap);
        return real_open64(path, flags, mode);
    }
    return real_open64(path, flags);
}

int openat(int dirfd, const char *path, int flags, ...) {
    resolve_io();
    if (is_rng_path(path)) {
        int fd = real_openat(dirfd, "/dev/null", 0, 0);
        if (fd >= 0 && fd < MAX_TRACK_FD) g_rng_fd[fd] = 1;
        return fd;
    }
    if (flags & 0100) {
        __builtin_va_list ap;
        __builtin_va_start(ap, flags);
        unsigned int mode = __builtin_va_arg(ap, unsigned int);
        __builtin_va_end(ap);
        return real_openat(dirfd, path, flags, mode);
    }
    return real_openat(dirfd, path, flags);
}

long read(int fd, void *buf, unsigned long count) {
    resolve_io();
    if (fd >= 0 && fd < MAX_TRACK_FD && g_rng_fd[fd]) {
        if (buf && count) det_fill(buf, (size_t)count);
        return (long)count;
    }
    return real_read(fd, buf, count);
}

int close(int fd) {
    resolve_io();
    if (fd >= 0 && fd < MAX_TRACK_FD) g_rng_fd[fd] = 0;
    return real_close(fd);
}

void *fopen(const char *path, const char *mode) {
    resolve_io();
    if (is_rng_path(path)) {
        void *fp = real_fopen("/dev/null", "rb");
        if (fp) {
            for (int i = 0; i < MAX_TRACK_FP; i++) {
                if (!g_rng_fp[i]) { g_rng_fp[i] = fp; break; }
            }
        }
        return fp;
    }
    return real_fopen(path, mode);
}

void *fopen64(const char *path, const char *mode) {
    resolve_io();
    if (!real_fopen64) real_fopen64 = real_fopen;
    if (is_rng_path(path)) {
        void *fp = real_fopen64("/dev/null", "rb");
        if (fp) {
            for (int i = 0; i < MAX_TRACK_FP; i++) {
                if (!g_rng_fp[i]) { g_rng_fp[i] = fp; break; }
            }
        }
        return fp;
    }
    return real_fopen64(path, mode);
}

unsigned long fread(void *ptr, unsigned long size, unsigned long nmemb, void *stream) {
    resolve_io();
    for (int i = 0; i < MAX_TRACK_FP; i++) {
        if (g_rng_fp[i] == stream && stream != 0) {
            size_t total = (size_t)size * (size_t)nmemb;
            if (ptr && total) det_fill(ptr, total);
            return nmemb;
        }
    }
    return real_fread(ptr, size, nmemb, stream);
}

int fclose(void *stream) {
    resolve_io();
    for (int i = 0; i < MAX_TRACK_FP; i++) {
        if (g_rng_fp[i] == stream) g_rng_fp[i] = 0;
    }
    return real_fclose(stream);
}
