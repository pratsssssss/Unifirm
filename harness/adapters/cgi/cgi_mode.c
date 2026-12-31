/*
 * CGI mode for the harness. Included at the end of harness/web_harness/harness.c (one .so for all
 * targets). Everything here is OFF unless HARNESS_CGI=1, so runs without the cgi adapter see no change.
 *
 * Some ARM images run a small httpd that starts htdocs/cgibin
 * once per request. cgibin is one program with many names (hedwig.cgi, service.cgi, ...) and
 * picks the handler from argv[0]. The bugs are in cgibin, so cgibin is the fuzz target.
 *
 * The fuzz input stays a raw HTTP request (same seeds, mutator and triage as GoAhead). At the
 * start of cgibin's main() (wrapped from the __uClibc_main call, after AFL's fork server and
 * after libc is set up) this file:
 *   1. reads the request from stdin,
 *   2. sets the CGI variables (REQUEST_METHOD, QUERY_STRING, CONTENT_LENGTH, HTTP_COOKIE,
 *      HTTP_SOAPACTION, ...) with setenv(),
 *   3. sets argv[0] to /htdocs/web/<last part of the URL path> (/hedwig.cgi -> /htdocs/web/hedwig.cgi),
 *   4. puts only the body back on stdin (a pipe),
 *   5. stores the query and body values in the harness table, so the command-injection oracle
 *      knows which values came from the request.
 * Then the real __uClibc_main runs cgibin's main() as usual. One request per run.
 */

extern int setenv(const char *, const char *, int);
static void cgi_put(const char *k, int kn, const char *v, int vn){
    char *kk = dupz(k, kn), *vv = dupz(v, vn);
    setenv(kk, vv, 1);
    free(kk); free(vv);
}
static void cgi_puts(const char *k, const char *v){ setenv(k, v, 1); }

extern char **__environ;
extern int pipe(int *);
extern int dup2(int, int);
static char g_cgi_name[128];

/* request (base,len) -> CGI variables, argv[0] name, body on fd 0 */
static void cgi_prepare(char **argv){
    read_request_once();
    char *base = g_req; int len = g_reqlen;
    if (g_sub_n > 0) len = g_sub_len[0];                 /* CGI = one request per run */
    g_cur_sub = 1;
    parse_request_range(base, len);                      /* request values -> oracle taint */

    /* request line: METHOD SP TARGET SP VERSION */
    int i = 0, ms = 0; while (i < len && base[i] != ' ' && base[i] != '\r' && base[i] != '\n') i++;
    int me = i; while (i < len && base[i] == ' ') i++;
    int ts = i; while (i < len && base[i] != ' ' && base[i] != '\r' && base[i] != '\n') i++;
    int te = i;
    int qs = ts; while (qs < te && base[qs] != '?') qs++;   /* path = [ts,qs)  query = (qs,te) */
    cgi_put("REQUEST_METHOD", 14, base + ms, me - ms);
    cgi_put("REQUEST_URI", 11, base + ts, te - ts);
    cgi_put("SCRIPT_NAME", 11, base + ts, qs - ts);
    cgi_put("QUERY_STRING", 12, base + (qs < te ? qs + 1 : te), qs < te ? te - qs - 1 : 0);
    {   /* SCRIPT_FILENAME = document root + path (cgibin does strstr(getenv("SCRIPT_FILENAME"), ...)) */
        const char *root = "/htdocs/web"; int rn = 11, pn = qs - ts; if (pn > 1000) pn = 1000;
        char sf[1100]; memcpy(sf, root, rn); memcpy(sf + rn, base + ts, pn); sf[rn + pn] = 0;
        cgi_puts("SCRIPT_FILENAME", sf);
    }
    cgi_puts("DOCUMENT_ROOT", "/htdocs/web");
    cgi_puts("GATEWAY_INTERFACE", "CGI/1.1");
    cgi_puts("SERVER_NAME", "192.168.0.1");
    cgi_puts("SERVER_SOFTWARE", "Linux, HTTP/1.1, DIR-Series Ver 1.0");
    cgi_puts("SERVER_PROTOCOL", "HTTP/1.1");
    cgi_puts("REMOTE_ADDR", "192.168.0.100");
    cgi_puts("REMOTE_PORT", "12345");
    cgi_puts("SERVER_ADDR", "192.168.0.1");
    cgi_puts("SERVER_PORT", "80");

    /* headers: Content-Type / Content-Length as is, every other "A-B: v" as HTTP_A_B */
    while (i < len && base[i] != '\n') i++; i++;
    int body = len;
    while (i < len){
        if (base[i] == '\r' || base[i] == '\n'){             /* blank line = end of headers */
            body = i + ((base[i] == '\r' && i + 1 < len && base[i + 1] == '\n') ? 2 : 1); break;
        }
        int ls = i; while (i < len && base[i] != '\n') i++;
        int le = i; if (le > ls && base[le - 1] == '\r') le--;
        i++;
        int c = ls; while (c < le && base[c] != ':') c++;
        if (c >= le || c == ls) continue;
        int vs = c + 1; while (vs < le && (base[vs] == ' ' || base[vs] == '\t')) vs++;
        char key[80]; int kn = 0;
        if (ci_eq(base + ls, "content-type", 12) && c - ls == 12){ for (const char *p = "CONTENT_TYPE"; *p; p++) key[kn++] = *p; }
        else if (ci_eq(base + ls, "content-length", 14) && c - ls == 14){ for (const char *p = "CONTENT_LENGTH"; *p; p++) key[kn++] = *p; }
        else {
            for (const char *p = "HTTP_"; *p; p++) key[kn++] = *p;
            for (int k = ls; k < c && kn < (int)sizeof(key) - 1; k++){
                char ch = base[k];
                if (ch >= 'a' && ch <= 'z') ch -= 32; else if (ch == '-') ch = '_';
                key[kn++] = ch;
            }
        }
        cgi_put(key, kn, base + vs, le - vs);
    }
    if (body > len) body = len;
    if (!getenv("CONTENT_LENGTH") && len > body){             /* POST without Content-Length */
        char nb[16]; int n = len - body, k = 15; nb[k] = 0;
        do { nb[--k] = (char)('0' + n % 10); n /= 10; } while (n && k > 0);
        cgi_puts("CONTENT_LENGTH", nb + k);
    }

    /* argv[0] = last path part: /hedwig.cgi -> hedwig.cgi, /HNAP1/ -> hnap.cgi */
    int ps = ts, pe = qs; while (pe > ps && base[pe - 1] == '/') pe--;
    int bs = pe; while (bs > ps && base[bs - 1] != '/') bs--;
    int n = pe - bs; if (n > (int)sizeof(g_cgi_name) - 1) n = sizeof(g_cgi_name) - 1;
    memcpy(g_cgi_name, base + bs, n); g_cgi_name[n] = 0;
    if (n == 5 && ci_eq(g_cgi_name, "hnap1", 5)){ const char *h = "hnap.cgi"; int k = 0; while ((g_cgi_name[k] = h[k])) k++; }
    /* argv[0] as the real httpd gives it: the full path under the document root */
    static char g_cgi_path[160];
    { const char *r = "/htdocs/web/"; int k = 0; while (r[k]) { g_cgi_path[k] = r[k]; k++; }
      for (int j = 0; g_cgi_name[j] && k < (int)sizeof(g_cgi_path) - 1; j++) g_cgi_path[k++] = g_cgi_name[j];
      g_cgi_path[k] = 0; }
    if (g_cgi_name[0] && argv && argv[0]) argv[0] = g_cgi_path;
    /* the web UI always sends Referer; cgibin strdup()s it unchecked (would crash every Referer-less request) */
    if (!getenv("HTTP_REFERER")) cgi_puts("HTTP_REFERER", "http://192.168.0.1/");

    /* body on stdin: a pipe holding only the body (pipe size 64 KiB >= max request) */
    int pfd[2];
    if (pipe(pfd) == 0){
        int bl = len - body; const char *bp = base + body;
        while (bl > 0){ long w = write(pfd[1], bp, bl > 60000 ? 60000 : bl); if (w <= 0) break; bp += w; bl -= (int)w; }
        load_close(); real_close(pfd[1]);
        dup2(pfd[0], 0); real_close(pfd[0]);
    }
    if (getenv("HARNESS_DEBUG")){
        write(2, "[CGI] ", 6); write(2, g_cgi_name, strlen(g_cgi_name)); write(2, "\n", 1);
    }
}

/* cgibin's _start calls __uClibc_main through the PLT, so LD_PRELOAD catches it. With HARNESS_CGI=1
 * the real __uClibc_main gets cgi_main instead of main: libc is set up by then (setenv works) and
 * AFL's fork server (at _start) has already forked, so each child reads its own request.
 * Without HARNESS_CGI this is a plain pass-through. */
typedef int (*main_t)(int, char **, char **);
typedef void (*uc_main_t)(main_t, int, char **, void (*)(void), void (*)(void), void (*)(void), void *);
static main_t g_real_main;
static int cgi_main(int argc, char **argv, char **envp){
    (void)envp;
    cgi_prepare(argv);
    return g_real_main(argc, argv, __environ);
}
void __uClibc_main(main_t mainf, int argc, char **argv,
                   void (*app_init)(void), void (*app_fini)(void), void (*rtld_fini)(void), void *stack_end){
    static uc_main_t real;
    if (!real) real = (uc_main_t)dlsym(RTLD_NEXT, "__uClibc_main");
    if (g_cgi){ g_real_main = mainf; mainf = cgi_main; }
    real(mainf, argc, argv, app_init, app_fini, rtld_fini, stack_end);
    _exit(0);                                                 /* not reached */
}
