/* pm_hook.so: qemuafl AFL_QEMU_PERSISTENT_HOOK for the UNIFIRM httpd harness (host x86_64, runs inside
 * afl-qemu-trace, not in the ARM guest).
 *
 * qemuafl calls afl_persistent_hook() at the gate (libpm.so, AFL_QEMU_PERSISTENT_ADDR) for every input:
 * once right after it took the snapshot, then after every iteration (after its own restore and the
 * SIGSTOP/SIGCONT handshake with afl-fuzz, with the next input already in shared memory). Here we
 *   0. (first call) repair qemuafl's snapshot region list: with __AFL_SHM_ID=0 (first shm in a fresh container)
 *      qemuafl leaves every anonymous region (stack, heap, .bss) out of it (snap_rebuild);
 *   1. unmap every guest mmap made during the last input: qemuafl records them but its unmap is a no-op on 32-bit
 *      guests (signed interval query, see trk_unmap); reset qemu's brk_page / mmap_next_start (qstate);
 *      restore guest memory (hot/cold, see below) unless PM_RESTORE=qemu;
 *   2. restore the file-descriptor table to the snapshot (close new fds, bring back closed/replaced ones);
 *   3. cancel interval timers (alarm) armed during the last input;
 *   4. copy the input into the guest buffer whose address/size the gate got in r0/r1, and return
 *      r0 = length, r1 = PM_MAGIC through the gate.
 *
 * Memory restore. qemuafl's AFL_QEMU_PERSISTENT_MEM keeps a copy of every writable guest region and memcpy's all
 * of it back on every iteration: about 9 MB here, mostly the 8 MB guest stack that is never touched. We take the
 * region list (exported symbols memory_snapshot / memory_snapshot_len, rebuilt by snap_rebuild), set its length to 0
 * so qemuafl only resets brk (its unmap of new mmaps does nothing, trk_unmap does it), and restore ourselves:
 *   - hot pages (non-zero at the snapshot, or file-backed): memcpy from the saved copy;
 *   - cold runs (all-zero anonymous pages, >= COLD_MIN pages long): madvise(MADV_DONTNEED). For anonymous private
 *     memory that gives zero pages back, which is exactly the snapshot content; untouched pages cost nothing.
 *   - a snapshot region the guest unmapped or re-protected during the iteration is mapped again with
 *     target_mmap / target_mprotect before the copy (qemuafl would segfault there: "TODO avoid munmap of snapshot
 *     pages").
 *
 * Env: PM_RESTORE=qemu (leave qemuafl's full memcpy)  PM_FDRESET=0  PM_TIMERS=0  PM_QSTATE=0  (ablations)
 *      PM_SNAPFIX=0 (keep qemuafl's region list, including its shmid-0 bug, see snap_rebuild)
 *      PM_UNMAP=0 (keep qemuafl's no-op unmap of an iteration's mmaps, see trk_unmap)
 *      PM_STATS=<file> (append timing stats every 2^k iterations)  PM_CHECK=1 (verify the restore, slow).
 * Build: gcc -O2 -shared -fPIC -I/afl/qemu_mode/qemuafl (see build.sh). */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <dlfcn.h>
#include <time.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include "qemuafl/api.h"

#define PM_MAGIC 0x504d4147u
#define PAGE 4096ul
#define COLD_MIN 16                    /* zero runs shorter than this are cheaper to memcpy than to madvise */
#define FDMAX 256                      /* guest fds we track; TSL_FD (197) is inside, afl's 198/199 are closed */
#define FDRES 900                      /* our duplicates of snapshot fds live at >= this number */
#define PAGE_READ 1
#define PAGE_WRITE 2
#define PAGE_EXEC 4
#define PAGE_VALID 8
#define PAGE_WRITE_ORG 0x10

struct saved_region { void *addr; size_t size; void *saved; };   /* qemuafl cpu-exec.c */
static struct saved_region **q_snap;
static size_t *q_snap_len;
static int (*q_page_get_flags)(uint32_t);
static int32_t (*q_target_mmap)(uint32_t, uint32_t, int, int, int, uint32_t);
static int (*q_target_mprotect)(uint32_t, uint32_t, int);

static uint64_t gbase;
static int opt_restore = 1, opt_fd = 1, opt_timers = 1, opt_check, opt_qstate = 1, opt_snapfix = 1;
static const char *opt_stats;

/* ---------------- qemu-user state outside guest memory ----------------
 * Two pieces of qemu's own state decide where the guest's next brk/mmap lands; neither is in guest memory:
 *   brk_page         (static, linux-user/syscall.c): end of the heap pages qemu has mapped. qemuafl resets
 *                    target_brk but not brk_page, and unmaps the heap pages added after the snapshot; the next
 *                    heap growth then memsets pages that are no longer mapped (a crash that is not the target's).
 *   mmap_next_start  (linux-user/mmap.c): where qemu's next mmap search starts. Not reset by qemuafl, so after the
 *                    first iteration httpd's per-request mmap buffers land at other addresses than in a fresh
 *                    process (a format-string %n input then writes elsewhere: different behaviour).
 * brk_page is a static: we find it in afl-qemu-trace's .symtab (the binary is not stripped) and check the result
 * against target_brk == afl_get_brk(). sigact_table (static, guest signal handlers) is only compared, to count
 * iterations that changed a handler (stats). */
#include <elf.h>
static uint32_t *q_brk_page, *q_target_brk, *q_mmap_next_start, s_brk_page, s_mmap_next_start;
static uint8_t *q_sigact; static size_t q_sigact_size; static uint8_t *s_sigact;
static uint64_t sig_changes;

static int symtab_lookup(const char **names, uint64_t *vals, int n)   /* st_value of each name, 0 = not found */
{
    FILE *f = fopen("/proc/self/exe", "rb");
    if (!f) return 0;
    Elf64_Ehdr eh; Elf64_Shdr *sh = NULL; int found = 0;
    if (fread(&eh, sizeof eh, 1, f) != 1) goto out;
    sh = malloc(eh.e_shnum * sizeof *sh);
    fseek(f, eh.e_shoff, SEEK_SET);
    if (fread(sh, sizeof *sh, eh.e_shnum, f) != eh.e_shnum) goto out;
    for (int i = 0; i < eh.e_shnum; i++) {
        if (sh[i].sh_type != SHT_SYMTAB) continue;
        Elf64_Shdr *st = &sh[sh[i].sh_link];
        char *str = malloc(st->sh_size);
        Elf64_Sym *sym = malloc(sh[i].sh_size);
        fseek(f, st->sh_offset, SEEK_SET); if (fread(str, 1, st->sh_size, f) != st->sh_size) { free(str); free(sym); goto out; }
        fseek(f, sh[i].sh_offset, SEEK_SET); if (fread(sym, 1, sh[i].sh_size, f) != sh[i].sh_size) { free(str); free(sym); goto out; }
        for (size_t k = 0; k < sh[i].sh_size / sizeof *sym; k++)
            for (int j = 0; j < n; j++)
                if (!vals[j] && sym[k].st_name < st->sh_size && !strcmp(str + sym[k].st_name, names[j])) {
                    vals[j] = sym[k].st_value; found++;
                    if (!strcmp(names[j], "sigact_table")) q_sigact_size = sym[k].st_size;
                }
        free(str); free(sym);
    }
out:
    free(sh); fclose(f);
    return found;
}

static void qstate_init(void)
{
    const char *nm[] = { "brk_page", "target_brk", "mmap_next_start", "sigact_table" };
    uint64_t v[4] = { 0 };
    uint8_t *dyn = dlsym(RTLD_DEFAULT, "mmap_next_start");
    uint32_t (*get_brk)(void) = (uint32_t (*)(void))dlsym(RTLD_DEFAULT, "afl_get_brk");
    if (!dyn || !get_brk || symtab_lookup(nm, v, 4) < 3 || !v[0] || !v[1] || !v[2]) {
        fprintf(stderr, "[PM] qemu brk/mmap state not found; heap/mmap placement is not reset\n");
        opt_qstate = 0; return;
    }
    uintptr_t base = (uintptr_t)dyn - v[2];                 /* PIE load bias of afl-qemu-trace */
    q_brk_page = (uint32_t *)(base + v[0]);
    q_target_brk = (uint32_t *)(base + v[1]);
    q_mmap_next_start = (uint32_t *)dyn;
    if (*q_target_brk != get_brk()) {
        fprintf(stderr, "[PM] symbol check failed (target_brk %x != afl_get_brk %x); not resetting brk_page\n",
                *q_target_brk, get_brk());
        q_brk_page = NULL;
    }
    if (v[3] && q_sigact_size) { q_sigact = (uint8_t *)(base + v[3]); s_sigact = malloc(q_sigact_size);
                                 memcpy(s_sigact, q_sigact, q_sigact_size); }
    if (q_brk_page) s_brk_page = *q_brk_page;
    s_mmap_next_start = *q_mmap_next_start;
}
static void qstate_restore(void)
{
    if (q_brk_page) *q_brk_page = s_brk_page;
    *q_mmap_next_start = s_mmap_next_start;
    if (q_sigact) {                    /* skip SIGCHLD: libpm's gate sets SIG_DFL around the fork server on purpose */
        size_t es = q_sigact_size / 64, o = 16 * es;          /* 64 entries, index = signo - 1 */
        if (memcmp(q_sigact, s_sigact, o) || memcmp(q_sigact + o + es, s_sigact + o + es, q_sigact_size - o - es))
            sig_changes++;
        /* Previously this only COUNTED changes (sig_changes) and never restored them, so a sigaction() made by
         * the target during one iteration (e.g. installing a SIGSEGV/SIGPIPE handler on some error path) silently
         * carried into every later iteration, same class of leak as brk_page/mmap_next_start above. Restore every
         * entry except SIGCHLD's, which the gate manages on purpose. */
        memcpy(q_sigact, s_sigact, o);
        memcpy(q_sigact + o + es, s_sigact + o + es, q_sigact_size - o - es);
    }
}

/* ---------------- memory ---------------- */
struct run { uint8_t *addr; uint8_t *saved; size_t len; int cold; };
struct reg { uint8_t *addr; uint8_t *saved; size_t size; int prot; };
static struct run *runs; static size_t nruns, aruns;
static struct reg *regs_; static size_t nregs;
static size_t hot_bytes, cold_bytes, total_bytes;

static void add_run(uint8_t *a, uint8_t *s, size_t len, int cold)
{
    if (nruns && runs[nruns - 1].cold == cold && runs[nruns - 1].addr + runs[nruns - 1].len == a &&
        runs[nruns - 1].saved + runs[nruns - 1].len == s) { runs[nruns - 1].len += len; return; }
    if (nruns == aruns) { aruns = aruns ? aruns * 2 : 256; runs = realloc(runs, aruns * sizeof *runs); }
    runs[nruns++] = (struct run){ a, s, len, cold };
}

static int is_zero(const uint8_t *p)
{
    const uint64_t *q = (const uint64_t *)p;
    for (size_t i = 0; i < PAGE / 8; i++) if (q[i]) return 0;
    return 1;
}

/* inode of the host mapping that contains host address a (0 = anonymous) */
static unsigned long map_inode(uintptr_t a)
{
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    unsigned long ino = 0;
    while (f && fgets(line, sizeof line, f)) {
        unsigned long lo, hi, off, inode; char perm[8]; unsigned dmaj, dmin;
        if (sscanf(line, "%lx-%lx %7s %lx %x:%x %lu", &lo, &hi, perm, &off, &dmaj, &dmin, &inode) == 7 &&
            a >= lo && a < hi) { ino = inode; break; }
    }
    if (f) fclose(f);
    return ino;
}

/* qemuafl bug (accel/tcg/cpu-exec.c, collect_memory_snapshot): it skips the mapping whose /proc/self/maps inode
 * equals atoi(__AFL_SHM_ID), meaning AFL's own SysV coverage map (a SysV segment's "inode" is its shmid). In a fresh
 * IPC namespace (every new docker container) the first segment AFL creates gets shmid 0, and every anonymous
 * mapping also shows inode 0: the guest stack, heap and anonymous .bss are then silently left out of the snapshot,
 * and iteration 2+ runs on the previous iteration's stack and heap (here: a jump to NULL in iteration 2).
 * We rebuild the region list with qemuafl's own rules, identifying the SysV segment by its "/SYSV" path instead,
 * and hand it back to qemuafl (so PM_RESTORE=qemu is fixed too). */
static size_t snap_skipped;            /* regions the unpatched qemuafl list was missing */
static void snap_rebuild(void)
{
    unsigned long *rva = dlsym(RTLD_DEFAULT, "reserved_va");
    uint64_t gmax = (rva && *rva) ? *rva - 1 : 0xffffffffull;          /* GUEST_ADDR_MAX */
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return;
    size_t n = 0, cap = 32, before = *q_snap_len;
    struct saved_region *v = malloc(cap * sizeof *v);
    char line[1024];
    while (fgets(line, sizeof line, f)) {
        unsigned long lo, hi, off, inode; char perm[8]; unsigned dmaj, dmin; char path[512] = "";
        int k = sscanf(line, "%lx-%lx %7s %lx %x:%x %lu %511s", &lo, &hi, perm, &off, &dmaj, &dmin, &inode, path);
        if (k < 7 || lo < gbase || lo - gbase > gmax) continue;            /* !h2g_valid(min) */
        if (hi - 1 < gbase || hi - 1 - gbase > gmax) hi = gbase + gmax + 1;
        if (!strncmp(path, "/SYSV", 5)) continue;                          /* AFL's shm, as qemuafl intended */
        uint32_t g = (uint32_t)(lo - gbase);
        int fl = q_page_get_flags(g);
        int ok = (fl & PAGE_WRITE) != 0;                                   /* page_check_range(min, len, flags) */
        for (unsigned long a = lo; ok && a < hi; a += PAGE)
            if ((q_page_get_flags((uint32_t)(a - gbase)) & fl) != fl) ok = 0;
        if (!ok) continue;
        if (n == cap) v = realloc(v, (cap *= 2) * sizeof *v);
        void *sv = malloc(hi - lo);
        memcpy(sv, (void *)lo, hi - lo);
        v[n++] = (struct saved_region){ (void *)lo, hi - lo, sv };
    }
    fclose(f);
    for (size_t i = 0; i < before; i++) free((*q_snap)[i].saved);
    free(*q_snap);
    *q_snap = v; *q_snap_len = n;
    snap_skipped = n > before ? n - before : 0;
    if (snap_skipped || getenv("PM_DEBUG"))
        fprintf(stderr, "[PM] snapshot regions: qemuafl %zu, rebuilt %zu (__AFL_SHM_ID=%s)\n", before, n,
                getenv("__AFL_SHM_ID") ? getenv("__AFL_SHM_ID") : "-");
}

/* PM_AUDIT=1: list guest pages that are writable (or were, before qemu write-protected them for SMC) but are in no
 * snapshot region: memory that would carry over from one iteration to the next */
static void snap_audit(void)
{
    unsigned long *rva = dlsym(RTLD_DEFAULT, "reserved_va");
    uint64_t gmax = (rva && *rva) ? *rva - 1 : 0xffffffffull;
    uint64_t start = 0; int in = 0, pf = 0; size_t miss = 0;
    for (uint64_t g = 0; g <= gmax; g += PAGE) {
        int f = q_page_get_flags((uint32_t)g);
        int w = (f & PAGE_VALID) && (f & (PAGE_WRITE | PAGE_WRITE_ORG));
        if (w) {
            uintptr_t h = (uintptr_t)(g + gbase); int cov = 0;
            for (size_t i = 0; i < *q_snap_len && !cov; i++)
                cov = h >= (uintptr_t)(*q_snap)[i].addr && h < (uintptr_t)(*q_snap)[i].addr + (*q_snap)[i].size;
            w = !cov;
        }
        if (w && !in) { start = g; in = 1; pf = f; }
        if (!w && in) { fprintf(stderr, "[PM] audit: not in snapshot %08llx-%08llx flags=%x\n",
                                (unsigned long long)start, (unsigned long long)g, pf); miss += (g - start) / PAGE; in = 0; }
    }
    if (in) miss += (gmax + 1 - start) / PAGE;
    fprintf(stderr, "[PM] audit: %zu writable guest pages outside the snapshot\n", miss);
}

static void mem_takeover(void)
{
    q_snap = dlsym(RTLD_DEFAULT, "memory_snapshot");
    q_snap_len = dlsym(RTLD_DEFAULT, "memory_snapshot_len");
    q_page_get_flags = dlsym(RTLD_DEFAULT, "page_get_flags");
    q_target_mmap = dlsym(RTLD_DEFAULT, "target_mmap");
    q_target_mprotect = dlsym(RTLD_DEFAULT, "target_mprotect");
    if (!q_snap || !q_snap_len || !*q_snap || !*q_snap_len || !q_page_get_flags || !q_target_mmap ||
        !q_target_mprotect) {
        fprintf(stderr, "[PM] hot/cold restore unavailable (no AFL_QEMU_PERSISTENT_MEM snapshot or symbols); "
                        "qemuafl restores memory\n");
        opt_restore = 0;
        return;
    }
    if (opt_snapfix) snap_rebuild();
    if (getenv("PM_AUDIT")) snap_audit();
    if (!opt_restore) return;
    nregs = *q_snap_len;
    regs_ = calloc(nregs, sizeof *regs_);
    for (size_t i = 0; i < nregs; i++) {
        struct saved_region *r = &(*q_snap)[i];
        uint8_t *a = r->addr, *s = r->saved;
        regs_[i] = (struct reg){ a, s, r->size, q_page_get_flags((uint32_t)((uintptr_t)a - gbase)) };
        int anon = map_inode((uintptr_t)a) == 0;
        total_bytes += r->size;
        for (size_t o = 0; o < r->size; o += PAGE) {
            int z = anon && is_zero(s + o);
            add_run(a + o, s + o, PAGE, z);
        }
    }
    /* short cold runs become hot (one memcpy of zeros beats one syscall), then merge neighbours again */
    struct run *old = runs; size_t n = nruns;
    runs = NULL; nruns = aruns = 0;
    for (size_t i = 0; i < n; i++) {
        int cold = old[i].cold && old[i].len >= COLD_MIN * PAGE;
        add_run(old[i].addr, old[i].saved, old[i].len, cold);
    }
    free(old);
    for (size_t i = 0; i < nruns; i++) *(runs[i].cold ? &cold_bytes : &hot_bytes) += runs[i].len;
    *q_snap_len = 0;                   /* qemuafl: keep brk reset + unmap of new mmaps, skip its memcpy */
}

static uint64_t fix_calls;
static void mem_fix_mappings(void)
{
    fix_calls++;
    for (size_t i = 0; i < nregs; i++) {
        uint32_t g = (uint32_t)((uintptr_t)regs_[i].addr - gbase);
        int want = regs_[i].prot;
        for (size_t o = 0; o < regs_[i].size; o += PAGE) {
            int f = q_page_get_flags(g + o);
            if ((f & (PAGE_VALID | PAGE_READ | PAGE_WRITE | PAGE_EXEC | PAGE_WRITE_ORG)) ==
                (want & (PAGE_VALID | PAGE_READ | PAGE_WRITE | PAGE_EXEC | PAGE_WRITE_ORG))) continue;
            int prot = (want & PAGE_READ ? PROT_READ : 0) | (want & (PAGE_WRITE | PAGE_WRITE_ORG) ? PROT_WRITE : 0) |
                       (want & PAGE_EXEC ? PROT_EXEC : 0);
            if (getenv("PM_DEBUG"))
                fprintf(stderr, "[PM] fix g=%x flags now=%x snap=%x\n", g + (uint32_t)o, f, want);
            if (!(f & PAGE_VALID))
                q_target_mmap(g + o, PAGE, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            else
                q_target_mprotect(g + o, PAGE, prot);
        }
    }
}

/* qemuafl bug 2 (linux-user/mmap.c): every guest mmap made in the child is recorded in mmap_tree, and
 * afl_target_unmap_trackeds() is meant to unmap them all at each restore. The tree is keyed by abi_long, which is a
 * signed 32-bit type for ARM, and the query is mmap_tree_iter_first(root, 0, (abi_ulong)-1), i.e. [0, -1]: an empty
 * interval, so nothing is ever unmapped. Effects seen on httpd: the two 12 KB request buffers of every iteration stay
 * mapped (each iteration's buffers land 24 KB lower), and the heap pages brk added stay mapped, so the next brk()
 * fails and uClibc's malloc falls back to a 1 MB mmap: a different heap layout, different responses, different
 * edges (GetDhcpServer: 1707/1702/1716 edges for the same input). We walk the tree ourselves (read only), then call
 * qemu's target_munmap for each recorded interval, which also removes the node (its own query range is positive). */
struct rbn { unsigned long pc; struct rbn *r, *l; };
struct trk_node { struct rbn rb; int32_t start, end, last; };
static struct rbn **q_trk_root;
static int32_t (*q_target_munmap)(uint32_t, uint32_t);
static int opt_unmap = 1, force_fix;
static uint64_t trk_unmapped, trk_overlap;
static void trk_init(void)
{
    const char *nm[] = { "mmap_tree_root", "mmap_next_start" }; uint64_t v[2] = { 0, 0 };
    uint8_t *dyn = dlsym(RTLD_DEFAULT, "mmap_next_start");
    q_target_munmap = dlsym(RTLD_DEFAULT, "target_munmap");
    if (dyn && q_target_munmap && symtab_lookup(nm, v, 2) == 2)
        q_trk_root = (struct rbn **)((uintptr_t)dyn - v[1] + v[0]);
    else {
        fprintf(stderr, "[PM] mmap_tree_root/target_munmap not found; mmaps of an iteration are not unmapped\n");
        opt_unmap = 0;
    }
}
static int overlaps_snapshot(uint32_t s, uint32_t e)
{
    size_t n = opt_restore ? nregs : (q_snap_len ? *q_snap_len : 0);
    for (size_t i = 0; i < n; i++) {
        uintptr_t h = opt_restore ? (uintptr_t)regs_[i].addr : (uintptr_t)(*q_snap)[i].addr;
        size_t sz = opt_restore ? regs_[i].size : (*q_snap)[i].size;
        uint32_t a = (uint32_t)(h - gbase), b = a + (uint32_t)sz;
        if (s < b && a < e) return 1;
    }
    return 0;
}
static void trk_unmap(void)
{
    static struct rbn *stk[256]; static uint32_t iv[4096][2];
    size_t sp = 0, n = 0;
    struct rbn *x = *q_trk_root;
    while ((x || sp) && n < 4096) {                    /* in-order walk; collect first, target_munmap edits the tree */
        while (x && sp < 256) { stk[sp++] = x; x = x->l; }
        x = stk[--sp];
        struct trk_node *t = (struct trk_node *)x;
        iv[n][0] = (uint32_t)t->start; iv[n][1] = (uint32_t)t->end; n++;
        x = x->r;
    }
    for (size_t i = 0; i < n; i++) {
        if (iv[i][1] <= iv[i][0]) continue;
        if (overlaps_snapshot(iv[i][0], iv[i][1])) {
            trk_overlap++;
            if (!opt_restore) continue;                /* qemuafl already copied the snapshot back: keep it */
            force_fix = 1;                             /* mapped again + copied by mem_restore below */
        }
        q_target_munmap(iv[i][0], iv[i][1] - iv[i][0]);
        trk_unmapped++;
    }
}

static uint64_t smc_pages;
static void smc_scan(const char *when)      /* PM_DEBUG: pages qemu write-protected because they hold code */
{
    for (size_t i = 0; i < nregs; i++) {
        uint32_t g = (uint32_t)((uintptr_t)regs_[i].addr - gbase);
        for (size_t o = 0; o < regs_[i].size; o += 1024) {
            int f = q_page_get_flags(g + o);
            if ((f & PAGE_WRITE_ORG) && !(f & PAGE_WRITE)) {
                smc_pages++;
                if (getenv("PM_DEBUG")) fprintf(stderr, "[PM] %s: code page in snapshot g=%x flags=%x\n", when, g + (uint32_t)o, f);
            }
        }
    }
}
static void mem_restore(void)
{
    if (getenv("PM_DEBUG")) smc_scan("restore");
    /* guard: a snapshot region the guest unmapped/re-protected must be mapped again before we write it.
     * page_get_flags is an interval-tree lookup; the first page of every region is checked every iteration
     * (munmap of a heap chunk removes a whole region), every page with PM_CHECK=1. */
    for (size_t i = 0; i < nregs; i++) {
        uint32_t g = (uint32_t)((uintptr_t)regs_[i].addr - gbase);
        if ((q_page_get_flags(g) & (PAGE_VALID | PAGE_WRITE | PAGE_WRITE_ORG)) !=
            (regs_[i].prot & (PAGE_VALID | PAGE_WRITE | PAGE_WRITE_ORG)) || opt_check || force_fix) {
            mem_fix_mappings();
            break;
        }
    }
    force_fix = 0;
    for (size_t i = 0; i < nruns; i++) {
        struct run *r = &runs[i];
        if (r->cold) madvise(r->addr, r->len, MADV_DONTNEED);
        else memcpy(r->addr, r->saved, r->len);
    }
    if (opt_check) {
        for (size_t i = 0; i < nregs; i++)
            if (memcmp(regs_[i].addr, regs_[i].saved, regs_[i].size)) {
                fprintf(stderr, "[PM] CHECK FAILED: region %p+%zx differs after restore\n",
                        (void *)regs_[i].addr, regs_[i].size);
                abort();
            }
    }
}

/* ---------------- file descriptors ---------------- */
static unsigned char fd_open[FDMAX];
static int fd_dup[FDMAX], fd_flags[FDMAX];
static dev_t fd_dev[FDMAX]; static ino_t fd_ino[FDMAX];
static struct pollfd pfd[FDMAX];

static void fd_snapshot(void)
{
    for (int fd = 0; fd < FDMAX; fd++) {
        struct stat st;
        pfd[fd].fd = fd; pfd[fd].events = 0;
        if (fcntl(fd, F_GETFD) == -1 || fstat(fd, &st)) continue;
        fd_open[fd] = 1;
        fd_flags[fd] = fcntl(fd, F_GETFD);
        fd_dev[fd] = st.st_dev; fd_ino[fd] = st.st_ino;
        fd_dup[fd] = fcntl(fd, F_DUPFD_CLOEXEC, FDRES);
    }
}

static int fd_restore(void)
{
    int changed = 0;
    poll(pfd, FDMAX, 0);               /* one syscall: POLLNVAL marks every closed fd */
    for (int fd = 0; fd < FDMAX; fd++) {
        int now = !(pfd[fd].revents & POLLNVAL);
        if (now && !fd_open[fd]) { close(fd); changed++; continue; }
        if (!fd_open[fd]) continue;
        struct stat st;
        if (now && !fstat(fd, &st) && st.st_dev == fd_dev[fd] && st.st_ino == fd_ino[fd]) continue;
        if (fd_dup[fd] >= 0) { dup2(fd_dup[fd], fd); fcntl(fd, F_SETFD, fd_flags[fd]); changed++; }
    }
    return changed;
}

/* ---------------- timers ---------------- */
static int timer_was_set;
static void timers_snapshot(void)
{
    struct itimerval v;
    getitimer(ITIMER_REAL, &v);
    timer_was_set = v.it_value.tv_sec || v.it_value.tv_usec;
}
static void timers_reset(void)
{
    if (timer_was_set) return;         /* never seen here: the fork server child starts with no timers */
    struct itimerval z = { { 0, 0 }, { 0, 0 } };
    setitimer(ITIMER_REAL, &z, NULL);
}

/* ---------------- stats ---------------- */
static uint64_t now_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }
static uint64_t iters, ns_restore, fd_changes;
static void stats(void)
{
    if (!opt_stats || (iters & (iters - 1))) return;
    FILE *f = fopen(opt_stats, "a");
    if (!f) return;
    fprintf(f, "pid=%d iters=%llu restore_avg_us=%.1f mode=%s total_kb=%zu hot_kb=%zu cold_kb=%zu runs=%zu "
               "regions=%zu fd_changes=%llu sig_changes=%llu qstate=%d fix_calls=%llu smc_pages=%llu snap_added=%zu "
               "unmapped=%llu unmap_overlap=%llu\n", getpid(), (unsigned long long)iters,
            iters ? ns_restore / 1000.0 / iters : 0.0, opt_restore ? "hotcold" : "qemu", total_bytes >> 10,
            hot_bytes >> 10, cold_bytes >> 10, nruns, nregs, (unsigned long long)fd_changes,
            (unsigned long long)sig_changes, opt_qstate, (unsigned long long)fix_calls, (unsigned long long)smc_pages, snap_skipped,
            (unsigned long long)trk_unmapped, (unsigned long long)trk_overlap);
    fclose(f);
}

/* ---------------- qemuafl entry points ---------------- */
int afl_persistent_hook_init(void)
{
    const char *e;
    if ((e = getenv("PM_RESTORE")) && !strcmp(e, "qemu")) opt_restore = 0;
    if ((e = getenv("PM_SNAPFIX")) && e[0] == '0') opt_snapfix = 0;
    if ((e = getenv("PM_UNMAP")) && e[0] == '0') opt_unmap = 0;
    if ((e = getenv("PM_FDRESET")) && e[0] == '0') opt_fd = 0;
    if ((e = getenv("PM_TIMERS")) && e[0] == '0') opt_timers = 0;
    if ((e = getenv("PM_CHECK")) && e[0] == '1') opt_check = 1;
    if ((e = getenv("PM_STATS")) && e[0]) opt_stats = e;
    if ((e = getenv("PM_QSTATE")) && e[0] == '0') opt_qstate = 0;
    /* The CmpLog fork server loads this hook too but never runs a persistent loop (qemuafl: "no persistent for
     * cmplog"), so nothing would copy the input from shared memory. Ask for file/stdin input there instead:
     * libpm.so then reads stdin. */
    if (getenv("__AFL_CMPLOG_SHM_ID")) return 0;
    return 1;
}

void afl_persistent_hook(struct arm_regs *r, uint64_t guest_base, uint8_t *in, uint32_t len)
{
    static int first = 1;
    uint64_t t0 = now_ns();
    gbase = guest_base;
    if (first) {
        first = 0;
        mem_takeover();                /* also repairs qemuafl's region list (snap_rebuild) */
        if (opt_fd) fd_snapshot();
        if (opt_timers) timers_snapshot();
        if (opt_qstate) qstate_init();
        if (opt_unmap) trk_init();
    } else {
        if (opt_unmap) trk_unmap();        /* before qstate/memory: munmap must not undo their work */
        if (opt_qstate) qstate_restore();
        if (opt_restore) mem_restore();
        if (opt_fd) fd_changes += fd_restore();
        if (opt_timers) timers_reset();
        iters++;
        ns_restore += now_ns() - t0;
        stats();
    }
    if (getenv("PM_DEBUG"))
        fprintf(stderr, "[PM] hook iter=%llu r0=%x r1=%x sp=%x lr=%x pc=%x cpsr=%x\n", (unsigned long long)iters,
                r->r0, r->r1, r->sp, r->lr, r->pc, r->cpsr);
    if (getenv("PM_PROBE")) {          /* PM_PROBE=hexaddr,hexaddr: qemu page flags of those guest pages */
        char buf[256]; strncpy(buf, getenv("PM_PROBE"), 255); buf[255] = 0;
        for (char *t = strtok(buf, ","); t; t = strtok(NULL, ","))
            fprintf(stderr, "[PM] probe %s flags=%x\n", t, q_page_get_flags ? q_page_get_flags((uint32_t)strtoul(t, 0, 16)) : -1);
        static void **root; static unsigned char *fc, *pmem;
        if (!root) {
            const char *nm[] = { "mmap_tree_root", "mmap_next_start" }; uint64_t v[2] = { 0, 0 };
            uint8_t *dyn = dlsym(RTLD_DEFAULT, "mmap_next_start");
            if (symtab_lookup(nm, v, 2) == 2 && dyn) root = (void **)((uintptr_t)dyn - v[1] + v[0]);
            fc = dlsym(RTLD_DEFAULT, "afl_fork_child"); pmem = dlsym(RTLD_DEFAULT, "persistent_memory");
        }
        fprintf(stderr, "[PM] probe afl_fork_child=%d persistent_memory=%d mmap_tree_root=%p\n", fc ? *fc : -1,
                pmem ? *pmem : -1, root ? *root : (void *)-1);
    }
    uint32_t cap = r->r1;
    if (!r->r0 || cap > (1u << 24)) return;      /* not our gate's calling convention: leave registers alone */
    if (len > cap) len = cap;
    memcpy((void *)(uintptr_t)(guest_base + r->r0), in, len);
    r->r0 = len;
    r->r1 = PM_MAGIC;
}
