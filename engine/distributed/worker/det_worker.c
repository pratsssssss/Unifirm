/*
 * det_worker.c -> core/engine/distributed/bin/det_worker
 *
 * Deterministic C forkserver executor driving qemuafl (afl-qemu-trace) for core/ UNIFIRM.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define FORKSRV_FD 198
#define FS_OPT_ENABLED 0x80000001U
#define FS_OPT_MAPSIZE 0x40000000U
#define FS_OPT_SHDMEM_FUZZ 0x01000000U
#define FS_OPT_GET_MAPSIZE(x) ((((x) & 0x00fffffeU) >> 1) + 1U)
#define DEFAULT_MAP_SIZE 65536U
#define MAX_DICT_TOKENS 2048
#define MAX_SPLICE_FILES 512

typedef struct {
    uint32_t state[8];
    uint64_t count;
    uint8_t buf[64];
} sha256_ctx;

static const uint32_t K256[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_transform(sha256_ctx *ctx, const uint8_t data[64]) {
    uint32_t m[64], a, b, c, d, e, f, g, h, t1, t2;
    for (int i = 0; i < 16; i++) {
        m[i] = ((uint32_t)data[i * 4] << 24) | ((uint32_t)data[i * 4 + 1] << 16) |
               ((uint32_t)data[i * 4 + 2] << 8) | (uint32_t)data[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR32(m[i - 15], 7) ^ ROR32(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = ROR32(m[i - 2], 17) ^ ROR32(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }
    a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
    e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        t1 = h + S1 + ch + K256[i] + m[i];
        uint32_t S0 = ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(sha256_ctx *ctx) {
    ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
    ctx->count = 0;
}

static void sha256_update(sha256_ctx *ctx, const uint8_t *data, size_t len) {
    size_t idx = (size_t)(ctx->count & 63U);
    ctx->count += len;
    for (size_t i = 0; i < len; i++) {
        ctx->buf[idx++] = data[i];
        if (idx == 64) { sha256_transform(ctx, ctx->buf); idx = 0; }
    }
}

static void sha256_final(sha256_ctx *ctx, uint8_t out[32]) {
    uint64_t bits = ctx->count * 8ULL;
    uint8_t pad = 0x80;
    sha256_update(ctx, &pad, 1);
    uint8_t zero = 0;
    while ((ctx->count & 63U) != 56) sha256_update(ctx, &zero, 1);
    uint8_t lenb[8];
    for (int i = 0; i < 8; i++) lenb[i] = (uint8_t)(bits >> ((7 - i) * 8));
    sha256_update(ctx, lenb, 8);
    for (int i = 0; i < 8; i++) {
        out[i * 4] = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
}

static void sha256_hex(const uint8_t *data, size_t len, char out[65]) {
    sha256_ctx ctx;
    uint8_t raw[32];
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, raw);
    for (int i = 0; i < 32; i++) sprintf(out + i * 2, "%02x", raw[i]);
    out[64] = 0;
}

static uint64_t g_s[4];

static uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void rng_seed_hex(const char *hex) {
    uint64_t hi = 0x51A7A90123456789ULL, lo = 0x9E3779B97F4A7C15ULL;
    char tmp[17];
    if (hex && strlen(hex) >= 16) {
        memcpy(tmp, hex, 16); tmp[16] = 0;
        hi = strtoull(tmp, NULL, 16);
        if (strlen(hex) >= 32) {
            memcpy(tmp, hex + 16, 16); tmp[16] = 0;
            lo = strtoull(tmp, NULL, 16);
        }
    }
    uint64_t a = hi ^ 0xA0761D6478BD642FULL;
    uint64_t b = lo ^ 0xE7037ED1A0B428DBULL;
    g_s[0] = splitmix64(&a);
    g_s[1] = splitmix64(&b);
    g_s[2] = splitmix64(&a);
    g_s[3] = splitmix64(&b);
}

static inline uint64_t rotl(uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }

static uint64_t rng_u64(void) {
    uint64_t result = rotl(g_s[1] * 5ULL, 7) * 9ULL;
    uint64_t t = g_s[1] << 17;
    g_s[2] ^= g_s[0]; g_s[3] ^= g_s[1]; g_s[1] ^= g_s[2]; g_s[0] ^= g_s[3];
    g_s[2] ^= t; g_s[3] = rotl(g_s[3], 45);
    return result;
}

static uint32_t rng_below(uint32_t limit) {
    if (limit <= 1) return 0;
    return (uint32_t)(rng_u64() % limit);
}

static uint8_t count_class_lookup8[256];
static void init_count_class(void) {
    memset(count_class_lookup8, 0, sizeof(count_class_lookup8));
    count_class_lookup8[1] = 1;
    count_class_lookup8[2] = 2;
    count_class_lookup8[3] = 4;
    for (int i = 4; i <= 7; i++) count_class_lookup8[i] = 8;
    for (int i = 8; i <= 15; i++) count_class_lookup8[i] = 16;
    for (int i = 16; i <= 31; i++) count_class_lookup8[i] = 32;
    for (int i = 32; i <= 127; i++) count_class_lookup8[i] = 64;
    for (int i = 128; i <= 255; i++) count_class_lookup8[i] = 128;
}

typedef struct { uint8_t *data; size_t len; } blob_t;
static blob_t g_dict[MAX_DICT_TOKENS];
static int g_ndict = 0;
static blob_t g_splice[MAX_SPLICE_FILES];
static int g_nsplice = 0;

static uint8_t *read_whole_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return NULL; }
    uint8_t *b = (uint8_t *)malloc((size_t)sz + 1);
    if (!b) { fclose(f); return NULL; }
    size_t rd = fread(b, 1, (size_t)sz, f);
    fclose(f);
    b[rd] = 0;
    *out_len = rd;
    return b;
}

static void load_dict(const char *path) {
    if (!path || !path[0]) return;
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[4096];
    while (fgets(line, sizeof(line), f) && g_ndict < MAX_DICT_TOKENS) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\n' || *p == '\r' || *p == 0) continue;
        char *q1 = strchr(p, '"');
        if (!q1) continue;
        q1++;
        uint8_t buf[2048];
        size_t len = 0;
        while (*q1 && *q1 != '"' && len < sizeof(buf)) {
            if (*q1 == '\\' && q1[1]) {
                q1++;
                if (*q1 == 'x' && q1[1] && q1[2]) {
                    char hx[3] = { q1[1], q1[2], 0 };
                    buf[len++] = (uint8_t)strtoul(hx, NULL, 16);
                    q1 += 3;
                    continue;
                } else if (*q1 == 'n') buf[len++] = '\n';
                else if (*q1 == 'r') buf[len++] = '\r';
                else if (*q1 == 't') buf[len++] = '\t';
                else buf[len++] = (uint8_t)*q1;
                q1++;
            } else {
                buf[len++] = (uint8_t)*q1++;
            }
        }
        if (len > 0) {
            g_dict[g_ndict].data = (uint8_t *)malloc(len);
            memcpy(g_dict[g_ndict].data, buf, len);
            g_dict[g_ndict].len = len;
            g_ndict++;
        }
    }
    fclose(f);
}

static int cmp_str_ptr(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static void load_splice_dir(const char *dir) {
    if (!dir || !dir[0]) return;
    DIR *d = opendir(dir);
    if (!d) return;
    char *names[MAX_SPLICE_FILES];
    int n = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL && n < MAX_SPLICE_FILES) {
        if (ent->d_name[0] == '.') continue;
        names[n++] = strdup(ent->d_name);
    }
    closedir(d);
    qsort(names, (size_t)n, sizeof(char *), cmp_str_ptr);
    for (int i = 0; i < n; i++) {
        char path[4096];
        snprintf(path, sizeof(path), "%s/%s", dir, names[i]);
        size_t sz = 0;
        uint8_t *b = read_whole_file(path, &sz);
        if (b && sz > 0) {
            g_splice[g_nsplice].data = b;
            g_splice[g_nsplice].len = sz;
            g_nsplice++;
        } else {
            free(b);
        }
        free(names[i]);
    }
}

static const int8_t INTERESTING_8[] = { -128, -1, 0, 1, 16, 32, 64, 100, 127 };
static const int16_t INTERESTING_16[] = { -32768, -129, 128, 255, 256, 512, 1000, 1024, 4096, 32767 };
static const int32_t INTERESTING_32[] = { -2147483648LL, -100663046, -32769, 32768, 65535, 65536, 100663045, 2147483647 };

static size_t mutate_havoc(const uint8_t *src, size_t src_len, uint8_t *dst, size_t max_len) {
    size_t len = src_len > max_len ? max_len : src_len;
    if (len == 0) { dst[0] = (uint8_t)rng_below(256); len = 1; }
    else memcpy(dst, src, len);

    if (g_nsplice > 0 && rng_below(5) == 0 && len >= 4) {
        blob_t *other = &g_splice[rng_below((uint32_t)g_nsplice)];
        if (other->len >= 4) {
            size_t cut1 = 1 + rng_below((uint32_t)(len - 1));
            size_t cut2 = rng_below((uint32_t)(other->len - 1));
            size_t tail = other->len - cut2;
            if (cut1 + tail > max_len) tail = max_len - cut1;
            memcpy(dst + cut1, other->data + cut2, tail);
            len = cut1 + tail;
        }
    }

    uint32_t n_ops = 1U << (1 + rng_below(4));
    for (uint32_t op_i = 0; op_i < n_ops; op_i++) {
        if (len == 0) { dst[0] = (uint8_t)rng_below(256); len = 1; }
        uint32_t op = rng_below(g_ndict > 0 ? 11 : 9);
        switch (op) {
            case 0: dst[rng_below((uint32_t)len)] ^= (uint8_t)(1U << rng_below(8)); break;
            case 1: dst[rng_below((uint32_t)len)] = (uint8_t)INTERESTING_8[rng_below(sizeof(INTERESTING_8))]; break;
            case 2: if (len >= 2) { size_t p = rng_below((uint32_t)(len - 1)); int16_t v = INTERESTING_16[rng_below(sizeof(INTERESTING_16)/2)]; memcpy(dst+p, &v, 2); } break;
            case 3: if (len >= 4) { size_t p = rng_below((uint32_t)(len - 3)); int32_t v = INTERESTING_32[rng_below(sizeof(INTERESTING_32)/4)]; memcpy(dst+p, &v, 4); } break;
            case 4: { size_t p = rng_below((uint32_t)len); int d = 1 + (int)rng_below(35); dst[p] = rng_below(2) ? dst[p] + (uint8_t)d : dst[p] - (uint8_t)d; break; }
            case 5: dst[rng_below((uint32_t)len)] = (uint8_t)rng_below(256); break;
            case 6: if (len >= 2) { size_t dl = 1 + rng_below((uint32_t)(len < 32 ? len : 32)); if (dl >= len) dl = len - 1; size_t p = rng_below((uint32_t)(len - dl)); memmove(dst+p, dst+p+dl, len-p-dl); len -= dl; } break;
            case 7: if (len + 4 < max_len) { size_t mb = len < 64 ? len : 64; size_t blk = 1 + rng_below((uint32_t)mb); if (len+blk > max_len) blk = max_len - len; size_t sp = rng_below((uint32_t)(len - blk + 1)); size_t ip = rng_below((uint32_t)(len + 1)); uint8_t tb[64]; memcpy(tb, dst+sp, blk); memmove(dst+ip+blk, dst+ip, len-ip); memcpy(dst+ip, tb, blk); len += blk; } break;
            case 8: { size_t blk = 1 + rng_below((uint32_t)(len < 64 ? len : 64)); size_t p = rng_below((uint32_t)(len - blk + 1)); memset(dst+p, rng_below(2) ? 'A' : (uint8_t)rng_below(256), blk); break; }
            case 9: { blob_t *tok = &g_dict[rng_below((uint32_t)g_ndict)]; if (tok->len <= len) { size_t p = rng_below((uint32_t)(len - tok->len + 1)); memcpy(dst+p, tok->data, tok->len); } break; }
            case 10: { blob_t *tok = &g_dict[rng_below((uint32_t)g_ndict)]; if (len + tok->len <= max_len) { size_t p = rng_below((uint32_t)(len + 1)); memmove(dst+p+tok->len, dst+p, len-p); memcpy(dst+p, tok->data, tok->len); len += tok->len; } break; }
        }
    }
    return len;
}

typedef void *(*cm_init_fn)(void *, unsigned int);
typedef size_t (*cm_fuzz_fn)(void *, uint8_t *, size_t, uint8_t **, uint8_t *, size_t, size_t);
typedef void (*cm_deinit_fn)(void *);
typedef uint8_t (*cm_qget_fn)(void *, const uint8_t *);
typedef uint32_t (*cm_fcount_fn)(void *, const uint8_t *, size_t);

static int g_shm_id = -1;
static int g_shm_fuzz_id = -1;
static pid_t g_fsrv_pid = -1;

static void cleanup_ipc(void) {
    if (g_fsrv_pid > 0) {
        kill(g_fsrv_pid, SIGKILL);
        waitpid(g_fsrv_pid, NULL, 0);
        g_fsrv_pid = -1;
    }
    if (g_shm_id >= 0) { shmctl(g_shm_id, IPC_RMID, NULL); g_shm_id = -1; }
    if (g_shm_fuzz_id >= 0) { shmctl(g_shm_fuzz_id, IPC_RMID, NULL); g_shm_fuzz_id = -1; }
}

static void on_sig(int sig) {
    cleanup_ipc();
    _exit(128 + sig);
}

static int read_exact_timed(int fd, void *buf, size_t n, int timeout_ms) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < n) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr == 0) return 0;
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        ssize_t r = read(fd, p + got, n - got);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            return -1;
        }
        got += (size_t)r;
    }
    return 1;
}

typedef struct {
    int offset;
    char sha256[65];
    size_t byte_len;
    int is_crash;
    int is_hang;
    int crash_signal;
    uint32_t *edge_idx;
    uint8_t *edge_bits;
    size_t n_edges;
} disc_t;

int main(int argc, char **argv) {
    const char *target = NULL, *qemu = "/afl/afl-qemu-trace", *seed_path = NULL;
    const char *targs[32]; int n_targs = 0;
    const char *prng_hex = NULL, *virgin_path = NULL, *out_dir = NULL;
    const char *mut_path = NULL, *dict_path = NULL, *splice_dir = NULL;
    const char *persist_addr = NULL, *persist_hook = NULL;
    int budget = 500, timeout_ms = 5000, custom_pct = 80, eval_only = 0;
    size_t max_input = 65536;
    uint32_t req_map_size = DEFAULT_MAP_SIZE;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--target") && i + 1 < argc) target = argv[++i];
        else if (!strcmp(argv[i], "--target-arg") && i + 1 < argc) {   /* core/run.sh glue: server launch args */
            if (n_targs < 32) targs[n_targs++] = argv[++i]; else ++i;
        }
        else if (!strcmp(argv[i], "--qemu") && i + 1 < argc) qemu = argv[++i];
        else if (!strcmp(argv[i], "--seed") && i + 1 < argc) seed_path = argv[++i];
        else if (!strcmp(argv[i], "--prng-seed") && i + 1 < argc) prng_hex = argv[++i];
        else if (!strcmp(argv[i], "--budget") && i + 1 < argc) budget = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--timeout-ms") && i + 1 < argc) timeout_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--virgin-map") && i + 1 < argc) virgin_path = argv[++i];
        else if (!strcmp(argv[i], "--out-dir") && i + 1 < argc) out_dir = argv[++i];
        else if (!strcmp(argv[i], "--mutator") && i + 1 < argc) mut_path = argv[++i];
        else if (!strcmp(argv[i], "--custom-pct") && i + 1 < argc) custom_pct = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--dict") && i + 1 < argc) dict_path = argv[++i];
        else if (!strcmp(argv[i], "--splice-dir") && i + 1 < argc) splice_dir = argv[++i];
        else if (!strcmp(argv[i], "--persistent-addr") && i + 1 < argc) persist_addr = argv[++i];
        else if (!strcmp(argv[i], "--persistent-hook") && i + 1 < argc) persist_hook = argv[++i];
        else if (!strcmp(argv[i], "--max-input") && i + 1 < argc) max_input = (size_t)atol(argv[++i]);
        else if (!strcmp(argv[i], "--map-size") && i + 1 < argc) req_map_size = (uint32_t)atol(argv[++i]);
        else if (!strcmp(argv[i], "--eval-only")) eval_only = 1;
    }

    if (!target || !seed_path || !out_dir) {
        fprintf(stderr, "usage: det_worker --target BIN --seed FILE --out-dir DIR [opts]\n");
        return 2;
    }

    init_count_class();
    rng_seed_hex(prng_hex);
    load_dict(dict_path);
    load_splice_dir(splice_dir);
    mkdir(out_dir, 0755);

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    atexit(cleanup_ipc);

    size_t seed_len = 0;
    uint8_t *seed_buf = read_whole_file(seed_path, &seed_len);
    if (!seed_buf) { fprintf(stderr, "det_worker: cannot read seed %s\n", seed_path); return 2; }

    void *cm_dl = NULL, *cm_ctx = NULL;
    cm_fuzz_fn cm_fuzz = NULL;
    cm_deinit_fn cm_deinit = NULL;
    if (mut_path && mut_path[0]) {
        cm_dl = dlopen(mut_path, RTLD_NOW);
        if (!cm_dl) { fprintf(stderr, "det_worker: dlopen %s failed: %s\n", mut_path, dlerror()); return 2; }
        cm_init_fn cm_init = (cm_init_fn)dlsym(cm_dl, "afl_custom_init");
        cm_fuzz = (cm_fuzz_fn)dlsym(cm_dl, "afl_custom_fuzz");
        cm_deinit = (cm_deinit_fn)dlsym(cm_dl, "afl_custom_deinit");
        cm_qget_fn cm_qget = (cm_qget_fn)dlsym(cm_dl, "afl_custom_queue_get");
        cm_fcount_fn cm_fcount = (cm_fcount_fn)dlsym(cm_dl, "afl_custom_fuzz_count");
        if (!cm_init || !cm_fuzz) { fprintf(stderr, "det_worker: missing custom mutator symbols\n"); return 2; }
        uint32_t mut_u32 = (uint32_t)(rng_u64() & 0xffffffffU);
        if (!mut_u32) mut_u32 = 0xDEADBEEF;
        cm_ctx = cm_init(NULL, mut_u32);
        if (cm_qget) cm_qget(cm_ctx, (const uint8_t *)seed_path);
        if (cm_fcount) (void)cm_fcount(cm_ctx, seed_buf, seed_len);
    }

    uint32_t alloc_map = req_map_size > DEFAULT_MAP_SIZE ? req_map_size : DEFAULT_MAP_SIZE;
    g_shm_id = shmget(IPC_PRIVATE, alloc_map, IPC_CREAT | IPC_EXCL | 0600);
    if (g_shm_id < 0) { perror("shmget trace"); return 2; }
    uint8_t *trace_bits = (uint8_t *)shmat(g_shm_id, NULL, 0);
    if (trace_bits == (void *)-1) { perror("shmat trace"); return 2; }

    int use_persist = (persist_addr && persist_addr[0] && persist_hook && persist_hook[0]);
    uint32_t *shm_fuzz_len = NULL;
    uint8_t *shm_fuzz_buf = NULL;
    if (use_persist) {
        g_shm_fuzz_id = shmget(IPC_PRIVATE, sizeof(uint32_t) + max_input, IPC_CREAT | IPC_EXCL | 0600);
        if (g_shm_fuzz_id < 0) { perror("shmget fuzz"); return 2; }
        uint8_t *fm = (uint8_t *)shmat(g_shm_fuzz_id, NULL, 0);
        if (fm == (void *)-1) { perror("shmat fuzz"); return 2; }
        shm_fuzz_len = (uint32_t *)fm;
        shm_fuzz_buf = fm + sizeof(uint32_t);
    }

    char cur_in_path[4096];
    snprintf(cur_in_path, sizeof(cur_in_path), "%s/.cur_input", out_dir);
    int in_fd = open(cur_in_path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (in_fd < 0) { perror("open .cur_input"); return 2; }

    int ctl_pipe[2], st_pipe[2];
    if (pipe(ctl_pipe) != 0 || pipe(st_pipe) != 0) { perror("pipe"); return 2; }

    int devnull = open("/dev/null", O_RDWR);
    int debug = getenv("DET_DEBUG") != NULL;

    g_fsrv_pid = fork();
    if (g_fsrv_pid < 0) { perror("fork"); return 2; }
    if (g_fsrv_pid == 0) {
        dup2(in_fd, STDIN_FILENO);
        close(in_fd);
        if (!debug && devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
        }
        if (devnull >= 0) close(devnull);
        dup2(ctl_pipe[0], FORKSRV_FD);
        dup2(st_pipe[1], FORKSRV_FD + 1);
        close(ctl_pipe[0]); close(ctl_pipe[1]);
        close(st_pipe[0]); close(st_pipe[1]);

        char shm_env[32];
        snprintf(shm_env, sizeof(shm_env), "%d", g_shm_id);
        setenv("__AFL_SHM_ID", shm_env, 1);
        if (use_persist) {
            char fshm_env[32], cnt_env[32];
            snprintf(fshm_env, sizeof(fshm_env), "%d", g_shm_fuzz_id);
            snprintf(cnt_env, sizeof(cnt_env), "%d", eval_only ? 1 : (budget > 0 ? budget : 1));
            setenv("__AFL_SHM_FUZZ_ID", fshm_env, 1);
            setenv("AFL_QEMU_PERSISTENT_ADDR", persist_addr, 1);
            setenv("AFL_QEMU_PERSISTENT_HOOK", persist_hook, 1);
            setenv("AFL_QEMU_PERSISTENT_GPR", "1", 1);
            setenv("AFL_QEMU_PERSISTENT_CNT", cnt_env, 1);
        }
        char *qargv[35];
        int qa = 0;
        qargv[qa++] = (char *)qemu; qargv[qa++] = (char *)target;
        for (int k = 0; k < n_targs; k++) qargv[qa++] = (char *)targs[k];
        qargv[qa] = NULL;
        execv(qemu, qargv);
        _exit(127);
    }

    close(ctl_pipe[0]);
    close(st_pipe[1]);
    if (devnull >= 0) close(devnull);

    uint32_t fs_status = 0;
    if (read_exact_timed(st_pipe[0], &fs_status, 4, 15000) <= 0) {
        fprintf(stderr, "det_worker: forkserver handshake failed\n");
        return 3;
    }
    uint32_t map_size = DEFAULT_MAP_SIZE;
    if ((fs_status & FS_OPT_ENABLED) && (fs_status & FS_OPT_MAPSIZE)) {
        uint32_t reported = FS_OPT_GET_MAPSIZE(fs_status);
        if (reported <= alloc_map) map_size = reported;
    }
    if ((fs_status & FS_OPT_ENABLED) && (fs_status & FS_OPT_SHDMEM_FUZZ)) {
        uint32_t ack = FS_OPT_ENABLED | FS_OPT_SHDMEM_FUZZ;
        if (write(ctl_pipe[1], &ack, 4) != 4) { perror("ack shmem"); return 3; }
    } else {
        use_persist = 0;
    }

    uint8_t *local_virgin = (uint8_t *)malloc(map_size);
    uint8_t *init_virgin = (uint8_t *)malloc(map_size);
    memset(init_virgin, 0xff, map_size);
    if (virgin_path && virgin_path[0]) {
        size_t vsz = 0;
        uint8_t *vb = read_whole_file(virgin_path, &vsz);
        if (vb) {
            memcpy(init_virgin, vb, vsz < map_size ? vsz : map_size);
            free(vb);
        }
    }
    memcpy(local_virgin, init_virgin, map_size);

    uint8_t *mut_buf = (uint8_t *)malloc(max_input + 1);
    int total_iters = eval_only ? 1 : budget;
    disc_t *discs = (disc_t *)calloc((size_t)(total_iters > 0 ? total_iters : 1), sizeof(disc_t));
    int ndisc = 0;
    uint32_t was_killed = 0;
    int execs_done = 0;

    for (int off = 0; off < total_iters; off++) {
        size_t mlen = 0;
        if (eval_only) {
            mlen = seed_len > max_input ? max_input : seed_len;
            memcpy(mut_buf, seed_buf, mlen);
        } else if (cm_fuzz && (int)rng_below(100) < custom_pct) {
            uint8_t *out_p = NULL;
            size_t clen = cm_fuzz(cm_ctx, seed_buf, seed_len, &out_p, NULL, 0, max_input);
            if (out_p && clen > 0) {
                mlen = clen > max_input ? max_input : clen;
                memcpy(mut_buf, out_p, mlen);
            } else {
                mlen = mutate_havoc(seed_buf, seed_len, mut_buf, max_input);
            }
        } else {
            mlen = mutate_havoc(seed_buf, seed_len, mut_buf, max_input);
        }

        if (use_persist && shm_fuzz_buf && shm_fuzz_len) {
            *shm_fuzz_len = (uint32_t)mlen;
            if (mlen) memcpy(shm_fuzz_buf, mut_buf, mlen);
        }
        if (ftruncate(in_fd, 0) == 0) {
            lseek(in_fd, 0, SEEK_SET);
            size_t woff = 0;
            while (woff < mlen) {
                ssize_t w = write(in_fd, mut_buf + woff, mlen - woff);
                if (w <= 0) break;
                woff += (size_t)w;
            }
            lseek(in_fd, 0, SEEK_SET);
        }

        memset(trace_bits, 0, map_size);
        __sync_synchronize();

        if (write(ctl_pipe[1], &was_killed, 4) != 4) {
            fprintf(stderr, "det_worker: forkserver write ctl failed at %d\n", off);
            break;
        }
        was_killed = 0;

        int32_t child_pid = -1;
        if (read_exact_timed(st_pipe[0], &child_pid, 4, 10000) <= 0 || child_pid <= 0) {
            fprintf(stderr, "det_worker: forkserver bad child_pid at %d\n", off);
            break;
        }

        int child_status = 0;
        int is_hang = 0;
        int rr = read_exact_timed(st_pipe[0], &child_status, 4, timeout_ms);
        if (rr == 0) {
            is_hang = 1;
            kill(child_pid, SIGKILL);
            was_killed = 1;
            read_exact_timed(st_pipe[0], &child_status, 4, 5000);
        } else if (rr < 0) {
            fprintf(stderr, "det_worker: forkserver lost child status at %d\n", off);
            break;
        }
        execs_done++;

        int is_crash = 0, crash_sig = 0;
        if (!is_hang && WIFSIGNALED(child_status)) {
            is_crash = 1;
            crash_sig = WTERMSIG(child_status);
        } else if (!is_hang && WIFEXITED(child_status) && WEXITSTATUS(child_status) == 124) {
            is_hang = 1;
        }

        size_t new_cnt = 0;
        if (!is_hang) {
            for (uint32_t i = 0; i < map_size; i++) {
                uint8_t raw = trace_bits[i];
                if (raw) {
                    uint8_t cls = count_class_lookup8[raw];
                    if (cls & local_virgin[i]) new_cnt++;
                }
            }
        }

        if (new_cnt > 0 || is_crash || is_hang) {
            disc_t *d = &discs[ndisc++];
            d->offset = off;
            d->byte_len = mlen;
            d->is_crash = is_crash;
            d->is_hang = is_hang;
            d->crash_signal = crash_sig;
            sha256_hex(mut_buf, mlen, d->sha256);

            if (new_cnt > 0) {
                d->edge_idx = (uint32_t *)malloc(new_cnt * sizeof(uint32_t));
                d->edge_bits = (uint8_t *)malloc(new_cnt);
                size_t k = 0;
                for (uint32_t i = 0; i < map_size; i++) {
                    uint8_t raw = trace_bits[i];
                    if (raw) {
                        uint8_t cls = count_class_lookup8[raw];
                        uint8_t diff = cls & local_virgin[i];
                        if (diff) {
                            d->edge_idx[k] = i;
                            d->edge_bits[k] = cls;
                            local_virgin[i] &= (uint8_t)(~cls);
                            k++;
                        }
                    }
                }
                d->n_edges = k;
            }

            char cand_path[4096];
            snprintf(cand_path, sizeof(cand_path), "%s/cand_%06d.bin", out_dir, off);
            FILE *cf = fopen(cand_path, "wb");
            if (cf) {
                if (mlen) fwrite(mut_buf, 1, mlen, cf);
                fclose(cf);
            }
        }
    }

    uint8_t *delta_buf = (uint8_t *)malloc(map_size);
    for (uint32_t i = 0; i < map_size; i++) delta_buf[i] = (uint8_t)(init_virgin[i] ^ local_virgin[i]);
    char delta_sha[65];
    sha256_hex(delta_buf, map_size, delta_sha);

    char res_path[4096];
    snprintf(res_path, sizeof(res_path), "%s/result.json", out_dir);
    FILE *rf = fopen(res_path, "w");
    if (!rf) { perror("open result.json"); return 4; }
    fprintf(rf, "{\"execs_completed\":%d,\"map_size\":%u,\"bitmap_delta_sha256\":\"%s\",\"discoveries\":[",
            execs_done, map_size, delta_sha);
    for (int i = 0; i < ndisc; i++) {
        disc_t *d = &discs[i];
        fprintf(rf, "%s{\"local_exec_offset\":%d,\"input_sha256\":\"%s\",\"byte_len\":%zu,"
                    "\"is_crash\":%s,\"is_hang\":%s,\"crash_signal\":%d,\"new_edge_buckets\":[",
                i ? "," : "", d->offset, d->sha256, d->byte_len,
                d->is_crash ? "true" : "false", d->is_hang ? "true" : "false", d->crash_signal);
        for (size_t j = 0; j < d->n_edges; j++) {
            fprintf(rf, "%s[%u,%u]", j ? "," : "", d->edge_idx[j], d->edge_bits[j]);
        }
        fprintf(rf, "]}");
        free(d->edge_idx);
        free(d->edge_bits);
    }
    fprintf(rf, "]}\n");
    fclose(rf);

    if (cm_deinit && cm_ctx) cm_deinit(cm_ctx);
    if (cm_dl) dlclose(cm_dl);
    close(ctl_pipe[1]);
    close(st_pipe[0]);
    close(in_fd);
    unlink(cur_in_path);
    cleanup_ipc();
    free(discs);
    free(mut_buf);
    free(delta_buf);
    free(local_virgin);
    free(init_virgin);
    free(seed_buf);
    return 0;
}
