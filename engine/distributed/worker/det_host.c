/*
 * det_host.c -> core/engine/distributed/bin/det_host.so (Host x86_64 LD_PRELOAD for afl-qemu-trace)
 *
 * Ensures deterministic time & getrandom syscalls even for STATICALLY LINKED
 * guest binaries whose gettimeofday / clock_gettime / getrandom calls are
 * forwarded by qemuafl/linux-user/syscall.c to host glibc / syscall().
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MAX_TRACK_FD 4096

static int g_inited = 0;
static uint64_t g_rng[2];
static uint64_t g_clock_base = 1700000000ULL;
static uint64_t g_tick_us = 0;
static uint8_t g_rng_fd[MAX_TRACK_FD];

static int (*real_clock_gettime)(clockid_t, struct timespec *) = NULL;
static int (*real_open)(const char *, int, ...) = NULL;
static int (*real_open64)(const char *, int, ...) = NULL;
static int (*real_openat)(int, const char *, int, ...) = NULL;
static ssize_t (*real_read)(int, void *, size_t) = NULL;
static int (*real_close)(int) = NULL;
static long (*real_syscall)(long, ...) = NULL;

static uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void init_once(void) {
    if (g_inited) return;
    g_inited = 1;
    const char *s = getenv("DET_SEED");
    uint64_t seed = s && s[0] ? strtoull(s, NULL, 16) : 0x51A7A90123456789ULL;
    const char *b = getenv("DET_CLOCK_BASE");
    if (b && b[0]) g_clock_base = strtoull(b, NULL, 10);
    if (!seed) seed = 0x51A7A90123456789ULL;
    uint64_t sm = seed;
    g_rng[0] = splitmix64(&sm) | 1ULL;
    g_rng[1] = splitmix64(&sm) | 1ULL;
}

static uint64_t rotl64(uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }

static uint64_t next_u64(void) {
    init_once();
    uint64_t s0 = g_rng[0];
    uint64_t s1 = g_rng[1];
    uint64_t res = rotl64(s0 + s1, 17) + s0;
    s1 ^= s0;
    g_rng[0] = rotl64(s0, 49) ^ s1 ^ (s1 << 21);
    g_rng[1] = rotl64(s1, 28);
    return res;
}

static void fill_bytes(void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t i = 0;
    while (i < len) {
        uint64_t w = next_u64();
        size_t take = len - i;
        if (take > 8) take = 8;
        for (size_t k = 0; k < take; k++) p[i + k] = (uint8_t)(w >> (k * 8));
        i += take;
    }
}

static void resolve_syms(void) {
    if (!real_clock_gettime) real_clock_gettime = dlsym(RTLD_NEXT, "clock_gettime");
    if (!real_open) real_open = dlsym(RTLD_NEXT, "open");
    if (!real_open64) real_open64 = dlsym(RTLD_NEXT, "open64");
    if (!real_openat) real_openat = dlsym(RTLD_NEXT, "openat");
    if (!real_read) real_read = dlsym(RTLD_NEXT, "read");
    if (!real_close) real_close = dlsym(RTLD_NEXT, "close");
    if (!real_syscall) real_syscall = dlsym(RTLD_NEXT, "syscall");
}

static int is_rng_path(const char *path) {
    return path && (!strcmp(path, "/dev/urandom") || !strcmp(path, "/dev/random"));
}

time_t time(time_t *tloc) {
    init_once();
    g_tick_us += 17;
    time_t sec = (time_t)(g_clock_base + g_tick_us / 1000000ULL);
    if (tloc) *tloc = sec;
    return sec;
}

int gettimeofday(struct timeval *tv, void *tz) {
    (void)tz;
    init_once();
    g_tick_us += 17;
    volatile uintptr_t ptr = (uintptr_t)tv;
    if (ptr) {
        tv->tv_sec = (time_t)(g_clock_base + g_tick_us / 1000000ULL);
        tv->tv_usec = (suseconds_t)(g_tick_us % 1000000ULL);
    }
    return 0;
}

int clock_gettime(clockid_t clk_id, struct timespec *tp) {
    resolve_syms();
    if (clk_id == CLOCK_REALTIME
#ifdef CLOCK_REALTIME_COARSE
        || clk_id == CLOCK_REALTIME_COARSE
#endif
    ) {
        init_once();
        g_tick_us += 17;
        volatile uintptr_t ptr = (uintptr_t)tp;
        if (ptr) {
            tp->tv_sec = (time_t)(g_clock_base + g_tick_us / 1000000ULL);
            tp->tv_nsec = (long)((g_tick_us % 1000000ULL) * 1000ULL);
        }
        return 0;
    }
    return real_clock_gettime(clk_id, tp);
}

int open(const char *path, int flags, ...) {
    resolve_syms();
    if (is_rng_path(path)) {
        int fd = real_open("/dev/null", O_RDONLY);
        if (fd >= 0 && fd < MAX_TRACK_FD) g_rng_fd[fd] = 1;
        return fd;
    }
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode_t mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
        return real_open(path, flags, mode);
    }
    return real_open(path, flags);
}

int open64(const char *path, int flags, ...) {
    resolve_syms();
    if (!real_open64) real_open64 = real_open;
    if (is_rng_path(path)) {
        int fd = real_open64("/dev/null", O_RDONLY);
        if (fd >= 0 && fd < MAX_TRACK_FD) g_rng_fd[fd] = 1;
        return fd;
    }
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode_t mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
        return real_open64(path, flags, mode);
    }
    return real_open64(path, flags);
}

int openat(int dirfd, const char *path, int flags, ...) {
    resolve_syms();
    if (is_rng_path(path)) {
        int fd = real_openat(dirfd, "/dev/null", O_RDONLY);
        if (fd >= 0 && fd < MAX_TRACK_FD) g_rng_fd[fd] = 1;
        return fd;
    }
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode_t mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
        return real_openat(dirfd, path, flags, mode);
    }
    return real_openat(dirfd, path, flags);
}

ssize_t read(int fd, void *buf, size_t count) {
    resolve_syms();
    if (fd >= 0 && fd < MAX_TRACK_FD && g_rng_fd[fd]) {
        if (buf && count) fill_bytes(buf, count);
        return (ssize_t)count;
    }
    return real_read(fd, buf, count);
}

int close(int fd) {
    resolve_syms();
    if (fd >= 0 && fd < MAX_TRACK_FD) g_rng_fd[fd] = 0;
    return real_close(fd);
}

long syscall(long number, ...) {
    resolve_syms();
    va_list ap;
    va_start(ap, number);
    long a1 = va_arg(ap, long);
    long a2 = va_arg(ap, long);
    long a3 = va_arg(ap, long);
    long a4 = va_arg(ap, long);
    long a5 = va_arg(ap, long);
    long a6 = va_arg(ap, long);
    va_end(ap);

#ifdef __NR_getrandom
    if (number == __NR_getrandom) {
        void *buf = (void *)a1;
        size_t len = (size_t)a2;
        if (buf && len) fill_bytes(buf, len);
        return (long)len;
    }
#endif
    return real_syscall(number, a1, a2, a3, a4, a5, a6);
}

__attribute__((constructor))
static void det_host_ctor(void) {
    /* Suppress host core-collector pipes (e.g. systemd-coredump / wsl-capture-crash)
     * that ignore RLIMIT_CORE=0 and serialize SIGSEGV children under parallel load. */
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    init_once();
}
