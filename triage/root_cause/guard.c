/* guard.so: guard-page heap for rctriage's heap-oracle replay (from cyber/harness/oracle/guard.c + PACT-HEAP-STAT). */
/* Guard-page heap (Electric Fence style) for triage replays, preloaded next to the harness.
 * Every malloc gets its own mapping whose end touches a PROT_NONE page, so the first byte
 * written past the block faults at the faulting instruction. Blocks whose size is a multiple
 * of 4 (structs) are 8-aligned and their 0-7 slack bytes hold a canary checked on free;
 * other sizes (strings) are placed byte-exact against the guard page. Freed blocks become
 * PROT_NONE (use-after-free also faults). Pointers we did not allocate go to libc.
 * v2 (triage): a side table remembers every block (allocation id, size, allocating call site,
 * freeing call site), so a fault can be explained: guard_explain(addr) prints
 * "PACT-HEAP kind=OOB|UAF ..." (used by fault.so). Double and invalid frees are reported here. */
typedef unsigned long ul;
extern void *mmap(void *a, ul n, int p, int f, int fd, long o);
extern int mprotect(void *a, ul n, int p);
extern void *dlsym(void *h, const char *s);
extern void *memcpy(void *d, const void *s, ul n);
extern long write(int fd, const void *b, ul n);
extern int raise(int s);
#define PG 4096UL
#define MAGIC 0x47554152UL
#define CAN 0xAB
#define NT (1 << 16)

struct hdr { ul magic, size, base, len; };
struct ent { ul user, size, base, len, site, fsite, id; int live; };
static struct ent tab[NT];
static ul nAlloc;
static void (*realFree)(void *);
static void *(*realRealloc)(void *, ul);

static struct hdr *hdrOf(void *p) { return (struct hdr *)(((ul)p - sizeof(struct hdr)) & ~7UL); }

static void put(const char *m) { ul n = 0; while (m[n]) n++; write(2, m, n); }
static void putx(const char *k, ul v)
{
    char b[16]; int i = 15;
    b[i] = 0;
    do { b[--i] = "0123456789abcdef"[v & 15]; v >>= 4; } while (v);
    put(k); put(b + i);
}

static struct ent *findUser(ul p)
{
    for (ul i = nAlloc; i > 0 && i + NT > nAlloc; i--) {
        struct ent *e = &tab[(i - 1) % NT];
        if (e->user == p) return e;
    }
    return 0;
}

static void report(const char *kind, struct ent *e, ul addr)
{
    put("PACT-HEAP kind="); put(kind);
    putx(" addr=", addr);
    if (e) {
        putx(" obj=", e->user); putx(" size=", e->size); putx(" id=", e->id);
        putx(" off=", addr - e->user); putx(" alloc_site=", e->site);
        if (!e->live) putx(" free_site=", e->fsite);
    }
    put("\n");
}

/* called by fault.so with the faulting address: is it ours? */
int guard_explain(ul addr)
{
    putx("PACT-HEAP-STAT allocs=", nAlloc); put("\n");   /* proves the guard heap served this run */
    for (ul i = nAlloc; i > 0 && i + NT > nAlloc; i--) {
        struct ent *e = &tab[(i - 1) % NT];
        if (addr < e->base || addr >= e->base + e->len) continue;
        if (!e->live) report("UAF", e, addr);
        else if (addr >= e->user + e->size) report("OOB", e, addr);
        else report("IN_OBJECT", e, addr);
        return 1;
    }
    return 0;
}

static void *gmalloc(ul n, ul site)
{
    ul a = (n % 4 == 0) ? 8 : 1;
    ul span = (n + a - 1) & ~(a - 1);
    ul body = (span + sizeof(struct hdr) + 8 + PG - 1) & ~(PG - 1);
    char *m = mmap(0, body + PG, 3, 0x22, -1, 0);
    if (m == (char *)-1) return 0;
    mprotect(m + body, PG, 0);
    char *p = m + body - span;
    struct hdr *h = hdrOf(p);
    h->magic = MAGIC; h->size = n; h->base = (ul)m; h->len = body + PG;
    for (ul i = n; i < span; i++) p[i] = (char)CAN;
    struct ent *e = &tab[nAlloc % NT];
    e->user = (ul)p; e->size = n; e->base = (ul)m; e->len = body + PG; e->site = site; e->fsite = 0;
    e->id = ++nAlloc; e->live = 1;
    return p;
}

static void gfree(void *p, ul site)
{
    if (!p) return;
    struct ent *e = findUser((ul)p);
    if (e && !e->live) { report("DOUBLE_FREE", e, (ul)p); putx("PACT-HEAP free2_site=", site); put("\n"); raise(6); }
    if (!e) {
        struct hdr *h = hdrOf(p);
        if (h->magic != MAGIC) {
            if (!realFree) realFree = dlsym((void *)-1L, "free");
            realFree(p);
            return;
        }
    }
    struct hdr *h = hdrOf(p);
    if (h->magic != MAGIC) { report("INVALID_FREE", e, (ul)p); raise(6); }
    ul a = (h->size % 4 == 0) ? 8 : 1, span = (h->size + a - 1) & ~(a - 1);
    for (ul i = h->size; i < span; i++)
        if ((unsigned char)((char *)p)[i] != CAN) {
            put("GUARD: heap overflow into slack bytes (found at free)\n");
            report("OOB_SLACK", e, (ul)p + i);
            raise(11);
        }
    h->magic = 0;
    if (e) { e->live = 0; e->fsite = site; }
    mprotect((void *)h->base, h->len, 0);
}

#define CALLER ((ul)__builtin_return_address(0))
void *malloc(ul n) { return gmalloc(n, CALLER); }
void free(void *p) { gfree(p, CALLER); }
void *calloc(ul n, ul s) { return gmalloc(n * s, CALLER); } /* mmap memory is already zero */

void *realloc(void *p, ul n)
{
    ul site = CALLER;
    if (!p) return gmalloc(n, site);
    struct hdr *h = hdrOf(p);
    if (!findUser((ul)p) && h->magic != MAGIC) {
        if (!realRealloc) realRealloc = dlsym((void *)-1L, "realloc");
        return realRealloc(p, n);
    }
    void *q = gmalloc(n, site);
    if (q) memcpy(q, p, h->size < n ? h->size : n);
    gfree(p, site);
    return q;
}
