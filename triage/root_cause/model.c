/* model.so: triage-only preload, loaded BEFORE harness/web_harness/libharness.so (never used while fuzzing).
 * It does not change the harness: every call is logged and then passed through to it.
 *
 * Logs (stderr, one line each):
 *   TRI-CMD <command>            system / doSystemCmd / do_file_cmd / popen, after format expansion
 *   TRI-GV <site> <len> <key>    every GetValue-family read: caller return address, value length, key
 *   TRI-SV <site> <len> <key>    every SetValue-family write
 *   TRI-STATE ...                crash-time state (called by ctx.so at a fault): number of config keys written by
 *                                SetValue in this run, a hash of their names, request keys, whether a Cookie was sent
 * The triage script uses TRI-GV to name the input source of an overflow that happens in a GetValue copy, and
 * TRI-CMD to decide where a shell metacharacter came from (request value or firmware constant).
 *
 * Optional realistic configuration model (MODEL_REAL=1), used only as reachability evidence:
 * the harness copies every request parameter into its configuration store, so GetValue("any.key") returns request
 * data. The real router's GetValue (libCfm.so @0x3a38) asks the cfm daemon, which holds only values written by
 * SetValue (libCfm.so @0x3c9c refuses keys > 0x1ff and values > 0x5db bytes) and the factory configuration; it
 * returns 0 for keys > 511 bytes and copies at most 1499 bytes. With MODEL_REAL=1 a key that appears as a request
 * parameter and was not written by SetValue in this run is answered from the factory default.cfg (MODEL_CFG),
 * values are cut to 1499 bytes and oversized SetValue calls are refused (TRI-MASK / TRI-CAP / TRI-REFUSE lines).
 *
 * MODEL_API (run.sh, from the vendor) says which config API the image uses: cfm (default: GetValue/SetValue
 * family, libCfm limits 511/1499), nvram (nvram adapter: nvram_get/acosNvramConfig_get/_set, no length limits known, so
 * none applied), none (cgi adapter: no config store; nothing is masked). Wrappers for an API the image does not
 * import are never called.
 *
 * Build: arm-linux-gnueabi-gcc against the rootfs uClibc (see build.sh). */
typedef unsigned long ul;
extern void *dlsym(void *h, const char *s);
extern long write(int fd, const void *b, ul n);
extern char *getenv(const char *n);
extern int vsnprintf(char *s, ul n, const char *f, __builtin_va_list ap);
extern int open(const char *p, int f, ...);
extern long syscall(long n, ...);
#define RTLD_NEXT ((void *)-1L)
#define KEYMAX 511
#define VALMAX 1499
#define RA() ((ul)__builtin_return_address(0))

static ul slen(const char *s) { ul n = 0; while (s && s[n]) n++; return n; }
static int seq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static int pre3(const char *a, const char *b) { return a[0] == b[0] && a[1] == b[1] && a[2] == b[2]; }
/* one write() per log line: written in pieces, a PACT plugin line could land in the middle of it */
static char lb[9100];
static ul lbn;
static void put(const char *s, ul n)
{
    for (ul i = 0; i < n; i++) {
        lb[lbn++] = s[i];
        if (s[i] == '\n' || lbn == sizeof lb) { write(2, lb, lbn); lbn = 0; }
    }
}
static void puts2(const char *s) { put(s, slen(s)); }
static char *hex(ul v, char *b)
{
    int i = 11; b[i] = 0;
    do { b[--i] = "0123456789abcdef"[v & 15]; v >>= 4; } while (v);
    return b + i;
}
static char *dec(ul v, char *b)
{
    int i = 11; b[i] = 0;
    do { b[--i] = '0' + v % 10; v /= 10; } while (v);
    return b + i;
}

static void esc(const char *s)
{
    static char b[9000];
    ul o = 0, n = slen(s);
    for (ul i = 0; i < n && o < sizeof b - 8; i++) {
        unsigned char c = s[i];
        if (c == '\\') { b[o++] = '\\'; b[o++] = '\\'; }
        else if (c == '\n') { b[o++] = '\\'; b[o++] = 'n'; }
        else if (c == '\r') { b[o++] = '\\'; b[o++] = 'r'; }
        else if (c < 32 || c > 126) {
            b[o++] = '\\'; b[o++] = 'x';
            b[o++] = "0123456789abcdef"[c >> 4]; b[o++] = "0123456789abcdef"[c & 15];
        } else b[o++] = c;
    }
    put(b, o);
}
static void logline(const char *tag, const char *s) { puts2(tag); esc(s); put("\n", 1); }
static void logkv(const char *tag, ul site, ul len, const char *key)
{
    char b[16];
    puts2(tag); puts2(hex(site, b)); put(" ", 1); puts2(dec(len, b)); put(" ", 1); esc(key); put("\n", 1);
}

/* ---------------- stdin capture (the harness reads the test case lazily with read(0, ...)) ---- */
static char cap[1 << 17];
static ul ncap;
long read(int fd, void *buf, ul n)
{
    static long (*rr)(int, void *, ul);
    if (!rr) rr = (long (*)(int, void *, ul))dlsym(RTLD_NEXT, "read");
    long r = rr(fd, buf, n);
    if (fd == 0 && r > 0)
        for (long i = 0; i < r && ncap < sizeof cap - 1; i++) cap[ncap++] = ((char *)buf)[i];
    return r;
}

/* ---------------- request parameter names ---------------- */
#define NK 1024
static char *names[NK]; static int nNames; static ul namesAt = (ul)-1;
static char *written[NK]; static int nWritten;
static char npoolb[1 << 16], wpoolb[1 << 15]; static ul nnp, nwp;   /* request names / written keys */
static int cookie;
static char *keepIn(char *pool, ul size, ul *used, const char *s, ul n)
{
    if (*used + n + 1 > size) return 0;
    char *d = pool + *used;
    for (ul i = 0; i < n; i++) d[i] = s[i];
    d[n] = 0; *used += n + 1;
    return d;
}
static int hexv(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
static void addName(const char *s, ul n)
{
    char t[512]; ul o = 0;
    for (ul i = 0; i < n && o < sizeof t - 1; i++) {
        if (s[i] == '%' && i + 2 < n && hexv(s[i + 1]) >= 0 && hexv(s[i + 2]) >= 0) {
            t[o++] = (char)(hexv(s[i + 1]) * 16 + hexv(s[i + 2])); i += 2;
        } else t[o++] = s[i] == '+' ? ' ' : s[i];
    }
    t[o] = 0;
    if (o && nNames < NK) { char *k = keepIn(npoolb, sizeof npoolb, &nnp, t, o); if (k) names[nNames++] = k; }
}
static void scanPairs(const char *s, ul n)   /* "k=v&k=v", as the harness parses query strings and bodies */
{
    ul i = 0;
    while (i < n) {
        ul a = i;
        while (i < n && s[i] != '&' && s[i] != ' ' && s[i] != '\r' && s[i] != '\n') i++;
        for (ul j = a; j < i; j++) if (s[j] == '=') { addName(s + a, j - a); break; }
        if (i < n && s[i] != '&') return;
        i++;
    }
}
/* (re)parse the captured request(s); the harness reads stdin only after the login priming, so this is redone
 * whenever more input has arrived since the last parse */
static void collectNames(void)
{
    if (namesAt == ncap) return;
    nnp = 0; nNames = 0; namesAt = ncap; cookie = 0;
    ul i = 0;
    while (i < ncap) {
        ul ls = i;
        while (i < ncap && cap[i] != '\n') i++;
        for (ul j = ls; j < i; j++)
            if (cap[j] == '?') { scanPairs(cap + j + 1, i - j - 1); break; }
        while (i < ncap) {                   /* headers up to the blank line */
            ul hs = ++i;
            while (i < ncap && cap[i] != '\n') i++;
            if (i - hs >= 7 && (cap[hs] == 'C' || cap[hs] == 'c') && (cap[hs + 1] == 'o' || cap[hs + 1] == 'O') &&
                (cap[hs + 2] == 'o' || cap[hs + 2] == 'O') && (cap[hs + 6] == ':')) cookie = 1;
            if (i - hs <= 1) { i++; break; }
        }
        ul bs = i;                           /* body: up to the next request line */
        while (i < ncap && !(cap[i] == '\n' && i + 4 < ncap && (pre3(cap + i + 1, "GET") || pre3(cap + i + 1, "POS")))) i++;
        if (i > bs) scanPairs(cap + bs, i - bs);
        if (i < ncap) i++;
    }
}
static int inList(char **l, int n, const char *k) { for (int i = 0; i < n; i++) if (seq(l[i], k)) return 1; return 0; }
static int fromRequest(const char *k) { collectNames(); return inList(names, nNames, k); }

/* crash-time state, called by ctx.so */
void tri_state(void)
{
    collectNames();
    ul h = 2166136261UL;                 /* FNV-1a over the SetValue-written key names, order-independent sum */
    ul sum = 0;
    for (int i = 0; i < nWritten; i++) {
        h = 2166136261UL;
        for (const char *p = written[i]; *p; p++) { h ^= (unsigned char)*p; h *= 16777619UL; }
        sum += h;
    }
    int inj = 0;
    for (int i = 0; i < nNames; i++) if (!inList(written, nWritten, names[i])) inj++;
    char b[16];
    puts2("TRI-STATE written="); puts2(dec(nWritten, b)); puts2(" written_hash="); puts2(hex(sum, b));
    puts2(" request_keys="); puts2(dec(nNames, b)); puts2(" request_only_keys="); puts2(dec(inj, b));
    puts2(" cookie="); puts2(dec(cookie, b)); put("\n", 1);
}

/* ---------------- realistic configuration model ---------------- */
static int real = -1;
static int isReal(void) { if (real < 0) real = getenv("MODEL_REAL") ? 1 : 0; return real; }
static int limits = -1;   /* libCfm key/value limits apply (MODEL_API unset or cfm) */
static int cfmLimits(void)
{
    if (limits < 0) { const char *a = getenv("MODEL_API"); limits = (!a || !a[0] || seq(a, "cfm")) ? 1 : 0; }
    return limits;
}

static char *cfg; static ul ncfg; static int cfgDone;
static const char *factory(const char *k)        /* default.cfg: key=value lines */
{
    if (!cfgDone) {
        cfgDone = 1;
        const char *p = getenv("MODEL_CFG");
        static char buf[1 << 17];
        int fd = p ? open(p, 0) : -1;
        if (fd >= 0) {
            long r; while ((r = syscall(3, fd, buf + ncfg, sizeof buf - 1 - ncfg)) > 0) ncfg += r;
            syscall(6, fd);
            cfg = buf; cfg[ncfg] = 0;
        }
    }
    if (!cfg) return "";
    ul kl = slen(k), i = 0;
    while (i < ncfg) {
        ul ls = i;
        while (i < ncfg && cfg[i] != '\n') i++;
        if (i - ls > kl && cfg[ls + kl] == '=') {
            ul j = 0; while (j < kl && cfg[ls + j] == k[j]) j++;
            if (j == kl) {
                static char v[2048]; ul o = 0;
                for (ul x = ls + kl + 1; x < i && cfg[x] != '\r' && o < sizeof v - 1; x++) v[o++] = cfg[x];
                v[o] = 0;
                return v;
            }
        }
        i++;
    }
    return "";
}

typedef int (*getfn)(const char *, const char *, char *);
static char tmp[1 << 17];
static int modelGet(ul site, const char *name, char *buf, getfn next, const char *f)
{
    if (!name) return next(f, name, buf);
    if (!isReal()) {
        /* same unbounded copy as the harness, but the read is logged BEFORE the copy, so an overflow that faults
         * inside the copy still names its key */
        tmp[0] = 0;
        int r = next(f, name, tmp);
        ul n = slen(tmp);
        logkv("TRI-GV ", site, n, name);
        if (buf) { for (ul i = 0; i <= n; i++) buf[i] = tmp[i]; }
        return r;
    }
    if (cfmLimits() && slen(name) > KEYMAX) { logkv("TRI-GV ", site, 0, name); return 0; }   /* real: buffer untouched */
    if (fromRequest(name) && !inList(written, nWritten, name)) {
        const char *d = factory(name);
        logline("TRI-MASK ", name);
        ul n = slen(d);
        if (buf) { for (ul i = 0; i <= n; i++) buf[i] = d[i]; }
        logkv("TRI-GV ", site, n, name);
        return (int)n;
    }
    tmp[0] = 0;
    int r = next(f, name, tmp);
    ul n = slen(tmp);
    if (cfmLimits() && n > VALMAX) { n = VALMAX; logline("TRI-CAP ", name); }
    if (buf) { for (ul i = 0; i < n; i++) buf[i] = tmp[i]; buf[n] = 0; }
    logkv("TRI-GV ", site, n, name);
    return r > (int)n ? (int)n : r;
}

#define NEXT(name) static void *n_##name; if (!n_##name) n_##name = dlsym(RTLD_NEXT, #name)
typedef int (*get2)(const char *, char *);
static int c_GetValue(const char *f, const char *k, char *b) { (void)f; NEXT(GetValue); return ((get2)n_GetValue)(k, b); }
static int c_GetCfmValue(const char *f, const char *k, char *b) { (void)f; NEXT(GetCfmValue); return ((get2)n_GetCfmValue)(k, b); }
static int c_GetUrlValue(const char *f, const char *k, char *b) { (void)f; NEXT(GetUrlValue); return ((get2)n_GetUrlValue)(k, b); }
static int c_envram(const char *f, const char *k, char *b) { (void)f; NEXT(envram_get_value); return ((get2)n_envram_get_value)(k, b); }
static int c_ini(const char *f, const char *k, char *b) { NEXT(GetIniFileValue); return ((getfn)n_GetIniFileValue)(f, k, b); }
static int c_vos(const char *f, const char *k, char *b) { NEXT(vos_get_value_from_file); return ((getfn)n_vos_get_value_from_file)(f, k, b); }

int GetValue(const char *k, char *b) { return modelGet(RA(), k, b, c_GetValue, 0); }
int GetCfmValue(const char *k, char *b) { return modelGet(RA(), k, b, c_GetCfmValue, 0); }
int GetUrlValue(const char *k, char *b) { return modelGet(RA(), k, b, c_GetUrlValue, 0); }
int envram_get_value(const char *k, char *b) { return modelGet(RA(), k, b, c_envram, 0); }
int GetIniFileValue(const char *f, const char *k, char *b) { return modelGet(RA(), k, b, c_ini, f); }
int vos_get_value_from_file(const char *f, const char *k, char *b) { return modelGet(RA(), k, b, c_vos, f); }
typedef char *(*nget)(const char *);
static char *nvGet(ul site, const char *k, char *v)
{
    if (!k) return v;
    if (isReal()) {
        if (fromRequest(k) && !inList(written, nWritten, k)) { logline("TRI-MASK ", k); v = (char *)factory(k); }
        else if (cfmLimits() && v && slen(v) > VALMAX) { static char c[VALMAX + 1]; for (int i = 0; i < VALMAX; i++) c[i] = v[i]; c[VALMAX] = 0; v = c; }
    }
    logkv("TRI-GV ", site, slen(v), k);
    return v;
}
char *bcm_nvram_get(const char *k) { ul s = RA(); NEXT(bcm_nvram_get); return nvGet(s, k, ((nget)n_bcm_nvram_get)(k)); }
/* nvram adapter (MODEL_API=nvram): libnvram nvram_get and libacos_shared acosNvramConfig_get */
char *nvram_get(const char *k) { ul s = RA(); NEXT(nvram_get); return nvGet(s, k, ((nget)n_nvram_get)(k)); }
char *acosNvramConfig_get(const char *k) { ul s = RA(); NEXT(acosNvramConfig_get); return nvGet(s, k, ((nget)n_acosNvramConfig_get)(k)); }

static int modelSet(ul site, const char *k, const char *v)
{
    if (!k || !v) return 1;
    logkv("TRI-SV ", site, slen(v), k);
    if (isReal() && cfmLimits() && (slen(k) > KEYMAX || slen(v) > VALMAX)) { logline("TRI-REFUSE ", k); return 0; }
    if (!inList(written, nWritten, k) && nWritten < NK) { char *c = keepIn(wpoolb, sizeof wpoolb, &nwp, k, slen(k)); if (c) written[nWritten++] = c; }
    return 1;
}
typedef int (*set2)(const char *, const char *);
int SetValue(const char *k, const char *v) { ul s = RA(); NEXT(SetValue); if (!modelSet(s, k, v)) return -1; return ((set2)n_SetValue)(k, v); }
int SetUrlValue(const char *k, const char *v) { ul s = RA(); NEXT(SetUrlValue); if (!modelSet(s, k, v)) return -1; return ((set2)n_SetUrlValue)(k, v); }
int envram_set_value(const char *k, const char *v) { ul s = RA(); NEXT(envram_set_value); if (!modelSet(s, k, v)) return -1; return ((set2)n_envram_set_value)(k, v); }
int bcm_nvram_set(const char *k, const char *v) { ul s = RA(); NEXT(bcm_nvram_set); if (!modelSet(s, k, v)) return -1; return ((set2)n_bcm_nvram_set)(k, v); }
int nvram_set(const char *k, const char *v) { ul s = RA(); NEXT(nvram_set); if (!modelSet(s, k, v)) return -1; return ((set2)n_nvram_set)(k, v); }
int acosNvramConfig_set(const char *k, const char *v) { ul s = RA(); NEXT(acosNvramConfig_set); if (!modelSet(s, k, v)) return -1; return ((set2)n_acosNvramConfig_set)(k, v); }

/* ---------------- command log ---------------- */
static char cmdbuf[4096];
int system(const char *c) { NEXT(system); if (c) logline("TRI-CMD ", c); return ((int (*)(const char *))n_system)(c); }
void *popen(const char *c, const char *m) { NEXT(popen); if (c) logline("TRI-CMD ", c); return ((void *(*)(const char *, const char *))n_popen)(c, m); }
int doSystemCmd(const char *fmt, ...)
{
    NEXT(doSystemCmd);
    __builtin_va_list ap; __builtin_va_start(ap, fmt);
    vsnprintf(cmdbuf, sizeof cmdbuf, fmt, ap); __builtin_va_end(ap);
    logline("TRI-CMD ", cmdbuf);
    return ((int (*)(const char *, ...))n_doSystemCmd)("%s", cmdbuf);
}
int do_file_cmd(const char *fmt, ...)
{
    NEXT(do_file_cmd);
    __builtin_va_list ap; __builtin_va_start(ap, fmt);
    vsnprintf(cmdbuf, sizeof cmdbuf, fmt, ap); __builtin_va_end(ap);
    logline("TRI-CMD ", cmdbuf);
    return ((int (*)(const char *, ...))n_do_file_cmd)("%s", cmdbuf);
}
