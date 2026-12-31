/*
 * UNIFIRM desock harness  (ARMv7-A LD_PRELOAD)  for AC15 /bin/httpd.
 *
 * Rehosts httpd from the firmware image alone under qemu-user: fakes the router
 * hardware/OS so startup never aborts, and feeds ONE HTTP request from stdin into
 * the real GoAhead parser + /goform dispatch, then exits cleanly on close (EOF).
 * Compatible with AFL fork mode and Layer 1's persistent in-memory hook.
 *
 * Interposes (from httpd/libCfm's actual imports):
 *   net : socket bind listen setsockopt accept accept4 ioctl connect close
 *   cfg : GetValue SetValue GetCfmValue GetUrlValue SetUrlValue GetIniFileValue
 *         UnSetValue ConnectCfm DisconnectCfm CommitCfm CommitUrlCfm verify_value
 *         vos_get_value_from_file envram_get_value envram_set_value
 *         bcm_nvram_get bcm_nvram_set bcm_nvram_match bcm_nvram_commit
 * recv/read/select/poll are NOT interposed -- real socketpairs make them work
 * natively (select-readability, EOF, response drain), which is far more faithful.
 *
 * Config getters/setters are backed by an in-memory KV table seeded with defaults
 * and populated from the request's POST/query params -- so a handler's
 * GetValue("name") returns the FUZZER-controlled value (unbounded, preserving the
 * real buffer-overflow behaviour downstream).
 */
#include <stdint.h>
#include <stddef.h>

/* ---- self-declared libc (no sysroot needed; resolved from uClibc at runtime) ---- */
extern void *dlsym(void *, const char *);
extern long  syscall(long, ...);
extern int   socketpair(int, int, int, int *);
extern long  read(int, void *, unsigned long);
extern long  write(int, const void *, unsigned long);
extern int   shutdown(int, int);
extern void *malloc(unsigned long);
extern void  free(void *);
extern char *getenv(const char *);
extern void  _exit(int);
extern unsigned long strlen(const char *);
static int my_strcmp(const char *a, const char *b){   /* internal use only */
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}
/* NOTE: strcmp/strncmp are NOT interposed. httpd uses the real libc versions.
   Auth is handled by real session priming (login first) below, not by forcing
   string comparisons -- which was process-wide and never reached anyway. */
extern char *strstr(const char *, const char *);
extern void *memcpy(void *, const void *, unsigned long);
#define RTLD_NEXT ((void *)-1L)
#define AF_INET 2
#define SIOCGIFADDR 0x8915
#define SIOCGIFFLAGS 0x8913
#define SIOCGIFNETMASK 0x891b
#define SIOCGIFBRDADDR 0x8919
#define SIOCGIFHWADDR 0x8927
#define SIOCGIFMTU 0x8921
#define SIOCGIFINDEX 0x8933
#define SHUT_WR 1

/* ===================== in-memory config KV ===================== */
#define MAXKV 512
/* set_sub = the 1-based fuzzed sub-request index that last wrote this key via a REQUEST
 * (0 = seed default / login). A GetValue reading a key whose set_sub is an EARLIER request
 * than the current one = a cross-request Set*->Get* state propagation (the state-novelty
 * signal for Layer 4). */
static struct { char *k, *v; int set_sub; } kv[MAXKV];
static int nkv;
static int g_cur_sub = 0;              /* current sub-request being delivered (0=prelude) */
static char g_cur_ep[64];              /* STATE-GATE: handler/endpoint of the current request (last path segment) */
static char *dupz(const char *s, int n){ char *d=malloc(n+1); memcpy(d,s,n); d[n]=0; return d; }
static void kv_set(const char *k, const char *v){
    for (int i=0;i<nkv;i++) if (!my_strcmp(kv[i].k,k)){ kv[i].v=dupz(v,strlen(v)); kv[i].set_sub=g_cur_sub; return; }
    if (nkv<MAXKV){ kv[nkv].k=dupz(k,strlen(k)); kv[nkv].v=dupz(v,strlen(v)); kv[nkv].set_sub=g_cur_sub; nkv++; }
}
static const char *kv_get(const char *k){
    for (int i=0;i<nkv;i++) if (!my_strcmp(kv[i].k,k)) return kv[i].v;
    return 0;
}
static int kv_sub(const char *k){      /* set_sub of a key, or -1 if unknown */
    for (int i=0;i<nkv;i++) if (!my_strcmp(kv[i].k,k)) return kv[i].set_sub;
    return -1;
}

/* ===================== request capture ===================== */
static char  g_req[65536];
static int   g_reqlen;
static char  g_req2[sizeof(g_req)+160]; static int g_req2len;   /* fuzzed req + real cookie */
static int   g_client_fd = -1, g_client_peer = -1, g_listen_fd = -1, g_listen_peer = -1;

/* ---- session priming: log in once, capture httpd's real session token, then
   replay the fuzzed request behind it. phase: 0=need login, 1=login delivered,
   2=fuzzed request delivered. Disable with HARNESS_NOPRIME=1 (e.g. for /login itself). */
static int   g_phase = 0;
static int   g_prime = 1;
static int   g_persistent = 0;   /* HARNESS_PERSISTENT=1: loop one request per AFL iter */
static char  g_token[64];        /* the admin+N session token from Set-Cookie */
/* ---- multi-request (pipelined) delivery support (Layer-3 SEQ / auth-mix) ----
 * The fuzzed stdin blob may contain up to MAX_SUBREQ back-to-back HTTP/1.1 requests
 * (Content-Length framed). We deliver them on successive accept() cycles within ONE
 * fork-mode exec, so SetValue/login state in request #1 persists (process-global kv)
 * into request #2. A single request (the common case) is delivered exactly as before,
 * so fork-mode stability is unchanged. */
#define MAX_SUBREQ 4
static int   g_sub_off[MAX_SUBREQ], g_sub_len[MAX_SUBREQ];
static int   g_sub_n = 0, g_sub_cur = 0;
static int   g_inflight = 0;      /* what is on the client fd: 0 none, 1 login, 2 fuzzed */
static const char LOGIN_REQ[] =
    "POST /login/Auth HTTP/1.1\r\nHost: 192.168.0.1\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Content-Length: 29\r\nConnection: close\r\n\r\n"
    "username=admin&password=admin";

static int hexv(char c){ if(c>='0'&&c<='9')return c-'0'; if(c>='a'&&c<='f')return c-'a'+10;
    if(c>='A'&&c<='F')return c-'A'+10; return -1; }
static void urldec(char *s){                 /* in place */
    char *o=s;
    for (char *p=s; *p; p++){
        if (*p=='%' && hexv(p[1])>=0 && hexv(p[2])>=0){ *o++=(char)(hexv(p[1])*16+hexv(p[2])); p+=2; }
        else if (*p=='+') *o++=' ';
        else *o++=*p;
    }
    *o=0;
}
/* ---- small byte helpers for request framing ---- */
static int ci_eq(const char *a, const char *b, int n){ /* case-insensitive, n bytes */
    for (int i=0;i<n;i++){ char x=a[i],y=b[i];
        if(x>='A'&&x<='Z')x+=32; if(y>='A'&&y<='Z')y+=32; if(x!=y) return 0; }
    return 1;
}
static const char *mem_find(const char *h, int hl, const char *n, int nl){
    if (nl<=0 || hl<nl) return 0;
    for (int i=0;i<=hl-nl;i++){ int k=0; while(k<nl && h[i+k]==n[k]) k++; if(k==nl) return h+i; }
    return 0;
}
/* Content-Length value within the first `hlen` header bytes of a request (-1 if none). */
static int hdr_content_length(const char *base, int hlen){
    for (int i=0;i+15<=hlen;i++){
        if (ci_eq(base+i,"content-length:",15)){
            int j=i+15; while (j<hlen && (base[j]==' '||base[j]=='\t')) j++;
            int v=0, any=0; while (j<hlen && base[j]>='0'&&base[j]<='9'){ v=v*10+(base[j]-'0'); j++; any=1; }
            return any? v : -1;
        }
    }
    return -1;
}
/* true if this request (base,len) carries a Cookie: header line (auth intent). */
static int has_cookie(const char *base, int len){
    /* skip the request line, then check each header line's start */
    int i=0; while (i<len && !(base[i]=='\n')) i++; i++;   /* past request line */
    while (i < len){
        if (base[i]=='\r' || base[i]=='\n') break;          /* end of headers */
        if (i+6<=len && ci_eq(base+i,"cookie",6)) return 1;
        while (i<len && base[i]!='\n') i++; i++;             /* next line */
    }
    return 0;
}
static void parse_kv_pairs(char *s){          /* "a=b&c=d" -> table (urldecoded) */
    while (s && *s){
        char *amp=s; while (*amp && *amp!='&') amp++;
        char save=*amp; *amp=0;
        char *eq=s; while (*eq && *eq!='=') eq++;
        if (*eq=='='){ *eq=0; char key[256], val[4096];
            int kn=0; for (char *p=s;*p&&kn<255;p++) key[kn++]=*p; key[kn]=0;
            int vn=0; for (char *p=eq+1;*p&&vn<4095;p++) val[vn++]=*p; val[vn]=0;
            urldec(key); urldec(val); if (key[0]) kv_set(key,val);
        }
        if (!save) break; s=amp+1;
    }
}
static void seed_defaults(void){
    kv_set("lan.ip","192.168.0.1"); kv_set("lan.netmask","255.255.255.0");
    kv_set("wan.mode","0"); kv_set("wans.flag","0"); kv_set("cgi_debug","0");
    kv_set("wl2g.public.enable","1"); kv_set("wl5g.public.enable","1");
    kv_set("time.timezone","0");
    /* credentials so GoAhead websSecurityHandler's Basic-auth check passes
       (send  Authorization: Basic YWRtaW46YWRtaW4=  == admin:admin) */
    kv_set("sys.username","admin");      kv_set("sys.userpass","admin");
    kv_set("sys.baseusername","admin");  kv_set("sys.baseuserpass","admin");
    kv_set("lan.webipen","0");           /* no IP-based access restriction */
    /* additional factory-default config keys so handlers that GetValue() these before
       their interesting logic see a plausible non-empty value and proceed into deeper
       branches instead of early-returning on an empty string. Conservative factory
       values only (no bounds/validation logic is bypassed -- the real handler code still
       runs in full). */
    kv_set("wan.type","dhcp");           kv_set("wan1.type","dhcp");
    kv_set("wisp.flag","0");             kv_set("adsl.mode","0");
    kv_set("wl2g.ssid0.enable","1");     kv_set("wl5g.ssid0.enable","1");
    kv_set("firewall.en","0");           kv_set("qos.enable","0");
    kv_set("ddns1.en","0");              kv_set("vpn.mode","0");
    kv_set("sys.workmode","router");     kv_set("wan.dns","8.8.8.8");
}
/* Parse ONE request's query string + body (bounded to [base,base+len)) into the kv
 * store. Bounded so request #1's body is not mis-attributed to request #2 in a pipeline. */
static void parse_request_range(char *base, int len){
    char *sp1=0,*q=0;
    for (int i=0;i<len;i++){ if(base[i]==' '){ sp1=base+i+1; break; } }
    if (sp1){ for (char *p=sp1; p<base+len && *p!=' ' && *p!='\r'; p++) if(*p=='?'){ q=p+1; break; } }
    /* STATE-GATE: record the endpoint = last '/'-segment of the path (e.g.
     * "/goform/WifiBasicGet" -> "WifiBasicGet"), so a gate scopes to its own handler. */
    if (sp1){
        char *pend = sp1; while (pend < base+len && *pend!=' ' && *pend!='\r' && *pend!='?') pend++;
        char *seg = sp1; for (char *p=sp1; p<pend; p++) if (*p=='/') seg=p+1;
        int n=0; for (char *p=seg; p<pend && n<63; p++) g_cur_ep[n++]=*p; g_cur_ep[n]=0;
    }
    if (q){ char *end=q; while (end<base+len && *end!=' ') end++;
            int qn=(int)(end-q); if(qn>0){ char *tmp=dupz(q,qn); parse_kv_pairs(tmp); free(tmp); } }
    const char *b = mem_find(base,len,"\r\n\r\n",4);
    if (b){ b+=4; int bn=(int)((base+len)-b);
            if (bn>0){ char *tmp=dupz(b,bn); parse_kv_pairs(tmp); free(tmp); } }
}
/* Split the stdin blob into up to MAX_SUBREQ Content-Length-framed requests. */
static void split_requests(void){
    g_sub_n=0; g_sub_cur=0; int pos=0;
    while (pos<g_reqlen && g_sub_n<MAX_SUBREQ){
        char *base=g_req+pos; int rem=g_reqlen-pos;
        const char *he=mem_find(base,rem,"\r\n\r\n",4);
        int total;
        if (!he){ total=rem; }
        else {
            int hlen=(int)(he-base)+4;
            int cl=hdr_content_length(base,hlen);
            total = hlen + (cl>0?cl:0);
            if (total<=0 || total>rem) total=rem;   /* malformed / truncated -> take the rest */
        }
        g_sub_off[g_sub_n]=pos; g_sub_len[g_sub_n]=total; g_sub_n++;
        pos+=total;
        while (pos<g_reqlen && (g_req[pos]=='\r'||g_req[pos]=='\n'||g_req[pos]==' ')) pos++;
    }
    if (g_sub_n==0){ g_sub_off[0]=0; g_sub_len[0]=g_reqlen; g_sub_n=1; }
}

/* Clean one-shot exit is driven by close(client)->_exit (fast path). If httpd
   blocks in its event loop instead, interpose select/poll below force the exit
   after the request has been consumed. (A pthread/alarm watchdog is NOT used:
   the constructor runs before libpthread init, and httpd overrides SIGALRM.) */
/* CRITICAL (AFL correctness): the fuzzed request is read LAZILY, on first use inside
 * accept() -- NOT here in the constructor. LD_PRELOAD constructors run inside the
 * dynamic linker, BEFORE the executable's entry point, which is where AFL installs its
 * fork-server. Reading stdin in the constructor consumes the testcase in the fork-server
 * PARENT, so every forked child inherits the same stale request and AFL's per-testcase
 * stdin is ignored -> coverage is frozen and no crash is ever reached. read_request_once()
 * runs in main() after the fork, so each child reads its own testcase. */
static int g_req_read = 0;
static void read_request_once(void){
    if (g_req_read) return;
    g_req_read = 1;
    long n; while (g_reqlen < (int)sizeof(g_req)-1 &&
                   (n=read(0, g_req+g_reqlen, sizeof(g_req)-1-g_reqlen)) > 0) g_reqlen+=n;
    g_req[g_reqlen]=0;
    if (g_reqlen>0) split_requests();   /* per-sub-request kv parse happens at delivery */
}
/* P5 (portability): dump the guest's /proc/self/maps to $HARNESS_DUMPMAPS and exit,
 * BEFORE httpd runs. Because this runs with the exact same LD_PRELOAD set as triage's
 * seg-run (libdl:segloc:harness:grad), the captured module load addresses match the
 * faulting-PC addresses triage sees -- so triage can build its PC->module table
 * dynamically instead of hardcoding this-binary ranges (which also drift as libs grow).
 * Gated: only active when HARNESS_DUMPMAPS is set, so normal fork-mode runs are unaffected. */
#define SYS_openat_h 322
#define SYS_read_h   3
#define SYS_write_h  4
#define SYS_close_h  6
static void dump_maps_and_exit(const char *path){
    long in = syscall(SYS_openat_h, -100 /*AT_FDCWD*/, "/proc/self/maps", 0 /*O_RDONLY*/);
    long of = syscall(SYS_openat_h, -100, path, 0x41 /*O_WRONLY|O_CREAT*/, 0644);
    char b[4096]; long n;
    if (in >= 0 && of >= 0)
        while ((n = syscall(SYS_read_h, in, b, sizeof b)) > 0) syscall(SYS_write_h, of, b, n);
    syscall(SYS_close_h, in); syscall(SYS_close_h, of);
    _exit(0);
}

__attribute__((constructor))
static void harness_init(void){
    const char *mdump = getenv("HARNESS_DUMPMAPS");
    if (mdump && mdump[0]) dump_maps_and_exit(mdump);  /* P5: capture real load map, then exit */
    seed_defaults();
    if (getenv("HARNESS_NOPRIME")) g_prime = 0;   /* skip login (e.g. to fuzz /login itself) */
    if (getenv("HARNESS_PERSISTENT")) g_persistent = 1;  /* P4: persistent-loop support */
}

/* ===================== real fn pointers ===================== */
#define REAL(name, ret, ...) \
    static ret (*real_##name)(__VA_ARGS__); \
    static void load_##name(void){ if(!real_##name) real_##name=(ret(*)(__VA_ARGS__))dlsym(RTLD_NEXT,#name); }
REAL(close, int, int)
REAL(socket, int, int,int,int)
REAL(connect, int, int,const void*,unsigned)
REAL(ioctl, int, int,unsigned long,void*)

/* ===================== network interposers ===================== */
static void dbg(const char *s){ if (getenv("HARNESS_DEBUG")) { write(2,s,strlen(s)); } }
int socket(int dom, int type, int proto){
    load_socket();
    if (dom==AF_INET) dbg("[H] socket(AF_INET)\n");
    if (dom==AF_INET){
        int sp[2];
        if (socketpair(1/*AF_UNIX*/, type&0xff, 0, sp)==0){
            write(sp[1], "x", 1);             /* make listen end readable -> select fires */
            g_listen_fd=sp[0]; g_listen_peer=sp[1];
            return sp[0];
        }
    }
    return real_socket(dom,type,proto);
}
int bind(int fd, const void *a, unsigned l){ (void)a;(void)l; return fd==g_listen_fd?0:0; }
int listen(int fd, int b){ (void)fd;(void)b; return 0; }
int setsockopt(int fd,int lv,int on,const void*v,unsigned l){ (void)fd;(void)lv;(void)on;(void)v;(void)l; return 0; }

/* Conditional session-cookie injection for ONE sub-request [base,base+len).
 *   - request HAS a Cookie header  -> AUTHENTICATED intent: replace it with the real
 *     primed session token as the first header (into g_req2); return 1 (deliver g_req2).
 *   - request has NO Cookie header -> UNAUTHENTICATED: return 0 (caller delivers as-is,
 *     so httpd's real security handler runs and takes the genuine pre-auth path).
 * This makes the Layer-3 auth-mix faithful: auth vs. pre-auth is decided per request,
 * and real authentication is never disabled. */
static int build_delivered(const char *base, int len){
    g_req2len = 0;
    if (!g_token[0]) return 0;                 /* no token captured -> deliver as-is */
    if (!has_cookie(base, len)) return 0;      /* unauth request -> real pre-auth path */
    const char *eol = mem_find(base, len, "\r\n", 2);
    if (!eol) return 0;
    int head = (int)((eol + 2) - base), o = 0;
    memcpy(g_req2, base, head); o = head;       /* request line */
    const char *c = "Cookie: password=";
    for (const char *p=c; *p; p++) g_req2[o++] = *p;
    for (char *p=g_token; *p; p++) g_req2[o++] = *p;
    g_req2[o++]='\r'; g_req2[o++]='\n';
    /* copy the rest, line by line, skipping any existing Cookie: header */
    int i = head;
    while (i < len){
        int ls = i; while (i < len && base[i] != '\n') i++;
        int le = (i < len) ? i+1 : i;
        int skip = (le-ls >= 6) && ci_eq(base+ls, "cookie", 6);
        if (!skip){ memcpy(g_req2+o, base+ls, le-ls); o += le-ls; }
        i = le;
    }
    g_req2len = o;
    return 1;
}

/* deliver a request to httpd via a real socketpair (so select/recv work), with a
   LAN client IP and a clean EOF; drain the listen fd so the client fd is serviced. */
static int deliver(const void *data, int len, void *addr, unsigned *alen){
    if (addr && alen && *alen>=16){
        unsigned char *sa=(unsigned char*)addr;
        sa[0]=AF_INET; sa[1]=0; sa[2]=0x30; sa[3]=0x39;    /* 192.168.0.100:12345 */
        sa[4]=192; sa[5]=168; sa[6]=0; sa[7]=100;
        for (int i=8;i<16;i++) sa[i]=0; *alen=16;
    }
    int sp[2];
    if (socketpair(1,1,0,sp)!=0) return -1;
    if (len>0) write(sp[1], data, len);
    shutdown(sp[1], SHUT_WR);
    g_client_fd=sp[0]; g_client_peer=sp[1];
    char t; read(g_listen_fd, &t, 1);                   /* drain listen-readable byte */
    return sp[0];
}

int accept(int fd, void *addr, unsigned *alen){
    dbg("[H] accept()\n");
    if (fd != g_listen_fd) return -1;
    if (g_prime && g_phase==0){                         /* prime the session (login) */
        dbg("[H] priming: delivering login\n");
        g_phase = 1; g_inflight = 1;
        return deliver(LOGIN_REQ, (int)sizeof(LOGIN_REQ)-1, addr, alen);
    }
    read_request_once();        /* read+split THIS child's testcase from stdin (post-fork) */
    if (g_sub_cur >= g_sub_n) return -1;                /* all sub-requests delivered */
    int i = g_sub_cur++;
    g_cur_sub = i + 1;                /* 1-based: enables cross-request Set*->Get* detection */
    char *base = g_req + g_sub_off[i]; int len = g_sub_len[i];
    parse_request_range(base, len);   /* persist this request's params into the shared kv */
    g_phase = 2; g_inflight = 2;
    dbg("[H] delivering fuzzed sub-request\n");
    return (build_delivered(base, len) ? deliver(g_req2, g_req2len, addr, alen)
                                       : deliver(base, len, addr, alen));
}
int accept4(int fd, void *a, unsigned *l, int flags){ (void)flags; return accept(fd,a,l); }

int connect(int fd, const void *addr, unsigned len){
    /* cfm daemon is AF_UNIX (sa_family at offset 0); pretend success */
    load_connect();
    if (addr && ((const unsigned char*)addr)[0]==1 /*AF_UNIX*/) return 0;
    return real_connect(fd,addr,len);
}

int close(int fd){
    load_close();
    if (fd==g_client_fd){
        if (g_inflight==1){                    /* login done -> re-arm for the fuzzed req(s) */
            dbg("[H] login complete; re-arming listen for fuzzed request\n");
            write(g_listen_peer, "x", 1);      /* make listen fd readable again */
            real_close(fd); g_client_fd=-1; g_inflight=0; return 0;
        }
        /* a fuzzed sub-request finished */
        if (g_sub_cur < g_sub_n){              /* more pipelined requests -> re-arm, no exit */
            dbg("[H] sub-request done; re-arming for next in sequence\n");
            write(g_listen_peer, "x", 1);
            real_close(fd); g_client_fd=-1; g_inflight=0; return 0;
        }
        /* last fuzzed sub-request is done */
        if (g_persistent){
            /* Persistent loop body (P4): tidy up this request and RE-ARM for the next
             * AFL iteration, then exit so AFL_QEMU_PERSISTENT_EXITS resets PC to START
             * (httpd's service loop). Each iteration thus runs one fresh fuzzed request;
             * httpd allocates/frees its own webs_t per connection, so GoAhead per-request
             * state resets naturally (avoids the webs_t/sym leak of a mid-request loop). */
            dbg("[H] persistent: request done; re-arming for next iteration\n");
            real_close(fd); g_client_fd = -1;
            write(g_listen_peer, "x", 1);      /* listen readable again for the next cycle */
            g_phase    = 1;                    /* iters 1+ skip re-login, deliver fuzzed req */
            g_inflight = 0;
            g_req_read = 0; g_reqlen = 0;      /* force re-read of the next testcase */
            g_sub_n = 0; g_sub_cur = 0; g_cur_sub = 0;   /* reset the sub-request pipeline */
            _exit(0);                          /* EXITS -> PC = PERSISTENT_ADDR (service loop) */
        }
        _exit(0);                              /* fork mode: one-shot exit */
    }
    return real_close(fd);
}

/* capture the session token from httpd's login response (Set-Cookie: password=TOKEN)
   and optionally echo responses to stderr for debugging. */
#define SYS_sendto 290
#define SYS_write_s 4
long send(int fd, const void *buf, unsigned long n, int flags){
    if (fd==g_client_fd){
        if (getenv("HARNESS_RESP")){
            syscall(SYS_write_s, 2, "[RESP]", 6); syscall(SYS_write_s, 2, buf, n);
            syscall(SYS_write_s, 2, "\n", 1);
        }
        if (g_phase==1 && !g_token[0]){
            const char *s=(const char*)buf;
            for (unsigned i=0; i+9<=n; i++){
                if (s[i]=='p'&&s[i+1]=='a'&&s[i+2]=='s'&&s[i+3]=='s'&&s[i+4]=='w'
                    &&s[i+5]=='o'&&s[i+6]=='r'&&s[i+7]=='d'&&s[i+8]=='='){
                    unsigned j=i+9, k=0;
                    while (j<n && k<62 && s[j]!=';' && s[j]!='\r' && s[j]!='\n' && s[j]!=' ')
                        g_token[k++]=s[j++];
                    g_token[k]=0; break;
                }
            }
        }
    }
    return syscall(SYS_sendto, fd, buf, n, flags, 0, 0);
}

/* ---- ioctl: give httpd a live br0 at 192.168.0.1 ---- */
struct ifreq_min { char name[16]; union { unsigned char sa[16]; short flags; } u; };
int ioctl(int fd, unsigned long req, void *arg){
    load_ioctl();
    struct ifreq_min *ifr = (struct ifreq_min*)arg;
    switch (req){
        case SIOCGIFADDR: case SIOCGIFBRDADDR: {
            if (ifr){ ifr->u.sa[0]=AF_INET; ifr->u.sa[1]=0;
                ifr->u.sa[2]=0; ifr->u.sa[3]=0;      /* port */
                ifr->u.sa[4]=192; ifr->u.sa[5]=168; ifr->u.sa[6]=0; ifr->u.sa[7]=1; }
            return 0; }
        case SIOCGIFNETMASK: {
            if (ifr){ ifr->u.sa[0]=AF_INET; ifr->u.sa[4]=255; ifr->u.sa[5]=255;
                      ifr->u.sa[6]=255; ifr->u.sa[7]=0; } return 0; }
        case SIOCGIFFLAGS: { if (ifr) ifr->u.flags=0x1|0x2|0x40; /*UP|BROADCAST|RUNNING*/ return 0; }
        case SIOCGIFHWADDR: { if (ifr){ ifr->u.sa[0]=1; for(int i=0;i<6;i++) ifr->u.sa[2+i]=0x11*(i+1);} return 0; }
        case SIOCGIFMTU: { if (ifr) ifr->u.flags=1500; return 0; }
        case SIOCGIFINDEX: { if (ifr) ifr->u.flags=1; return 0; }
    }
    return real_ioctl(fd,req,arg);
}

/* ===================== config/cfm/nvram interposers ===================== */
/* ---- over-long-copy ORACLE for memory corruption (Family-B, CWE-121) --------
 * The dominant stack-overflow mechanism here is a handler doing GetValue("param",
 * localbuf) where a fuzzer-injected value longer than the fixed buffer smashes the
 * stack (the unbounded copy below models the real httpd behaviour). A genuine
 * corruption faults natively and is a confirmed crash. But an over-long value that
 * reaches the copy without (yet) faulting is a reachable overflow AFL would miss.
 * When HARNESS_OVERFLOW_ORACLE=<N> is set, we do the real unbounded copy FIRST
 * (natural faults still happen and still look natural), then, if the value exceeded
 * N bytes, deliberately SIGSEGV so AFL records the reachable over-long copy.
 *   - Lives in the SHARED harness -> fair to BOTH engines, exactly like the command
 *     -injection oracle; the UNIFIRM win stays attributable to *reaching* the sink.
 *   - Default OFF (unset / N<=0) -> the validated fork-mode behaviour is unchanged.
 *   - Set N well above legitimate config-value lengths (router values are short;
 *     N=512..1024 is a good start) to keep the false-positive rate low.
 *   - Triage separates the three fault sources by re-running the representative:
 *       cmd-oracle off + ovf-oracle off still crashes -> CONFIRMED natural overflow;
 *       crashes only with the ovf-oracle on                -> reachable over-long copy
 *       (lower-confidence Family-B); disable with HARNESS_NO_OVERFLOW_ORACLE=1.     */
static long my_atol(const char *s){
    long r=0; if(!s) return 0;
    while (*s>='0' && *s<='9'){ r = r*10 + (*s - '0'); s++; }
    return r;
}
static long g_ovf_thresh = -2;                 /* -2=uninit, <=0=OFF, >0=threshold */
static void ovf_check(unsigned long vlen){
    if (g_ovf_thresh == -2)
        g_ovf_thresh = getenv("HARNESS_NO_OVERFLOW_ORACLE") ? 0
                                                            : my_atol(getenv("HARNESS_OVERFLOW_ORACLE"));
    if (g_ovf_thresh > 0 && (long)vlen > g_ovf_thresh){
        if (getenv("HARNESS_DEBUG")){ write(2,"[OVERFLOW] over-long value reached GetValue sink\n",48); }
        *(volatile int *)0 = 0x4F565246;       /* 'OVRF' SIGSEGV -> AFL records over-long copy */
    }
}

/* ---- Layer-4 gradient at the GetValue sink (the P1-fix) ---------------------
 * On uClibc httpd the Family-B overflow copy happens HERE (getval's unbounded copy),
 * not in a libc strcpy -- and LD_PRELOAD interposes GetValue reliably whereas it does
 * NOT reliably interpose libc strcpy/memcpy. So we drive Layer-4's coverage gradient
 * from here: call grad.so's grad_observe(SINK_GETVALUE, len), resolved at runtime via
 * dlsym by its UNIQUE name (no libc shadowing). NULL in the baseline (no grad.so
 * preloaded) -> skipped. grad_observe itself honours UNIFIRM_GRAD_DISABLE. */
#define SINK_GETVALUE 4
static void (*g_grad_observe)(unsigned, unsigned long) = 0;
static void (*g_grad_state)(unsigned) = 0;   /* state-novelty synthetic-edge entry */
static int  g_grad_done = 0;
static void grad_resolve(void){
    if (g_grad_done) return; g_grad_done = 1;
    g_grad_observe = (void (*)(unsigned, unsigned long))dlsym(RTLD_NEXT, "grad_observe");
    g_grad_state   = (void (*)(unsigned))dlsym(RTLD_NEXT, "grad_observe_state");
    /* Drive grad.so's ablation gate from here, where getenv works (grad.so's own getenv
     * does not read the guest env under uClibc). This disables BOTH the getval-driven
     * gradient and grad.so's libc interposers in one place. */
    /* value-based: present-but-empty or "0" means NOT disabled (env.sh exports the var
     * empty as a documented knob, so a bare presence check would wrongly disable it). */
    const char *d = getenv("UNIFIRM_GRAD_DISABLE");
    int dis = (d && d[0] && d[0] != '0');
    int *en = (int *)dlsym(RTLD_NEXT, "grad_enabled");
    if (en && dis) *en = 0;
    if (getenv("HARNESS_DEBUG")) write(2, g_grad_observe ? "[GRAD] linked\n" : "[GRAD] absent\n", 14);
}

/* ===================== Layer: STATE-GATE (opt-in: HARNESS_STATE_GATE) =========
 * Generalised value-dependent gating of the Layer-4 length-gradient edge.  The
 * embedded table (engine/gradient_feedback/state_gate, built by resolve_gates.py) lists, for every
 * endpoint, each GATED GetValue read together with the RUNTIME-resolved predicate
 * that guards it in the firmware (e.g. wl2g.ssid0.wpapsk_psk is read only when
 * wl2g.ssid0.security == "wpapsk").  When this layer is ON, the gradient edge for a
 * gated read is emitted ONLY when at least one guarding predicate actually holds in
 * the kv store -- so the fuzzer is rewarded for growing a copied value only on a
 * REACHABLE path.  Default OFF => identical to the shared harness (overflow oracle,
 * copy, and Set*->Get* state edge are untouched).
 *
 * KEY RESOLUTION:  gate keys are the RUNTIME keys (xx->index via httpd's sub_8f3d4,
 * and the cfmd active-instance alias .extra.->.ssid0.).  The kv lookup is alias-aware
 * because httpd's own code SetValue/GetValue the ".extra." form while cfmd resolves it
 * to ".ssid0." server-side (STATEFUL's leaf tap confirms).  STATE_GATE_NO_ALIAS=1 forces
 * the runtime key only -- used to DEMONSTRATE why the runtime-correct key matters
 * (a static/mismatched key wrongly suppresses a reachable read).
 *
 * AUTH CONDITION (the dead-term fix):  the prior minimal gate carried a "must be
 * authenticated" prerequisite.  It is DEAD: GoAhead returns 302 to /login BEFORE any
 * /goform handler runs when unauthenticated, so by the time ANY GetValue inside a
 * handler executes, auth is already established -- the term is always true and never
 * discriminates.  We therefore REMOVE auth as a per-read gate term (not emit it into
 * the table) and enforce the REAL upstream precondition structurally: the harness
 * primes the session (login first, cookie replay) so the handler is reached on the
 * authenticated path, exactly as the device requires.  See engine/gradient_feedback/state_gate/REPORT.md
 * for the 302 evidence (unauth request => 302, handler/getval never run => no gated
 * edges). */
#include "../../gradient_feedback/state_gate/state_gate_logic.h"   /* sg_init/sg_norm/sg_key_eq/sg_kv_lookup/sg_term_holds/sg_reachable + table */

static int getval(const char *name, char *buf){
    static int dbg=-1; if(dbg<0) dbg=getenv("HARNESS_DEBUG")?1:0;
    if (dbg && name){ write(2,"GV ",3); write(2,name,strlen(name)); write(2,"\n",1); }
    const char *v = name? kv_get(name) : 0;
    if (!v){ if (buf) buf[0]=0; return 0; }
    unsigned long n = strlen(v);
    if (buf){
        char *d=buf; const char *s=v; while ((*d++=*s++)) {}   /* unbounded (real behaviour) */
        ovf_check(n);                                          /* P2: optional over-long-copy oracle */
        grad_resolve();
        if (g_grad_observe){                                   /* Layer-4 gradient (P1-fix) */
            int emit = 1;
            sg_init();
            if (sg_on && name){
                int r = sg_reachable(name);                    /* STATE-GATE decision */
                if (r == 0){
                    emit = 0;                                  /* gated & prerequisite unmet -> suppress */
                    if (sg_dbg){ write(2,"[GATE-SUPPRESS] ",16); write(2,name,strlen(name)); write(2,"\n",1); }
                } else if (r == 1 && sg_dbg){
                    write(2,"[GATE-PASS] ",12); write(2,name,strlen(name)); write(2,"\n",1);
                }
            }
            if (emit) g_grad_observe(SINK_GETVALUE, n);
        }
        /* state-novelty: this Get* read a value an EARLIER request in this exec had Set ->
         * a cross-request Set*->Get* propagation; emit a synthetic edge keyed by key-class. */
        int ss = kv_sub(name);
        if (g_grad_state && ss >= 1 && ss < g_cur_sub){
            unsigned h = 0; for (const char *p=name; *p; p++) h = h*131u + (unsigned char)*p;
            g_grad_state(h & 31u);
            if (getenv("HARNESS_DEBUG")){ write(2,"[STATE-PROP] ",13); write(2,name,strlen(name)); write(2,"\n",1); }
        }
    }
    return (int)n;
}
int  GetValue(const char *name, char *buf){ return getval(name,buf); }
int  GetCfmValue(const char *name, char *buf){ return getval(name,buf); }
int  GetUrlValue(const char *name, char *buf){ return getval(name,buf); }
int  GetIniFileValue(const char *f, const char *name, char *buf){ (void)f; return getval(name,buf); }
int  vos_get_value_from_file(const char *f, const char *name, char *buf){ (void)f; return getval(name,buf); }
int  envram_get_value(const char *name, char *buf){ return getval(name,buf); }
char *bcm_nvram_get(const char *name){ return (char*)kv_get(name); }

int  SetValue(const char *name, const char *val){ if(name&&val) kv_set(name,val); return 0; }
int  SetUrlValue(const char *name, const char *val){ if(name&&val) kv_set(name,val); return 0; }
int  envram_set_value(const char *name, const char *val){ if(name&&val) kv_set(name,val); return 0; }
int  bcm_nvram_set(const char *name, const char *val){ if(name&&val) kv_set(name,val); return 0; }
int  bcm_nvram_match(const char *name, const char *val){ const char *v=kv_get(name); return v&&val&&!my_strcmp(v,val); }
int  bcm_nvram_commit(void){ return 0; }

int  ConnectCfm(void){ return 1; }             /* non-zero "handle" */
int  DisconnectCfm(void){ return 0; }
int  CommitCfm(const char *a){ (void)a; return 0; }
int  CommitUrlCfm(const char *a){ (void)a; return 0; }
int  UnSetValue(const char *a){ (void)a; return 0; }
int  verify_value(const char *a, const char *b){ (void)a;(void)b; return 1; }

/* ---- single-process + no real command exec (deterministic rehost) ---- */
int fork(void){ return 0; }                    /* always "child": handle inline */
int vfork(void){ return 0; }

/* ---- command-exec sinks: CRASH ORACLE for command injection ----
 * The real doSystemCmd/system build a shell command string from request params and
 * run it. Most GoAhead /goform bugs are COMMAND INJECTION, which produces no SIGSEGV --
 * so the old no-op stub hid the entire bug class from AFL (the injection just succeeds
 * silently). Instead we expand the command and, if a param-injected shell
 * metacharacter (` ; | $( && newline) reached it, we deliberately SIGSEGV so AFL saves
 * the input as a crash = a reachable command-injection vuln. The firmware's own command
 * templates here ("cfm Post ucloud 5", "echo %s > /proc/...") contain none of these
 * tokens, so clean/benign requests never false-trigger (verified: clean req -> exit 0).
 * Enabled for both run_dispatch and run_baseline (both use this .so) so the comparison
 * stays fair. Disable with HARNESS_NO_CMD_ORACLE=1 (e.g. to isolate memory-overflow bugs). */
extern int vsnprintf(char *, unsigned long, const char *, __builtin_va_list);
static int g_cmd_oracle = -1;
static void inj_check(const char *cmd){
    if (g_cmd_oracle < 0) g_cmd_oracle = getenv("HARNESS_NO_CMD_ORACLE") ? 0 : 1;
    if (!g_cmd_oracle || !cmd) return;
    for (const char *p = cmd; *p; p++){
        if (*p=='`' || *p==';' || *p=='|' || *p=='\n' ||
            (*p=='$' && p[1]=='(') || (*p=='&' && p[1]=='&')){
            if (getenv("HARNESS_DEBUG")){ write(2,"[INJECT] ",9); write(2,cmd,strlen(cmd)); write(2,"\n",1); }
            *(volatile int *)0 = 0x44414544;   /* SIGSEGV -> AFL records this input as a crash */
        }
    }
}
int system(const char *cmd){ inj_check(cmd); return 0; }
int doSystemCmd(const char *fmt, ...){
    char cmd[4096]; __builtin_va_list ap; __builtin_va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap); __builtin_va_end(ap);
    inj_check(cmd); return 0;
}
int do_file_cmd(const char *fmt, ...){
    char cmd[4096]; __builtin_va_list ap; __builtin_va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap); __builtin_va_end(ap);
    inj_check(cmd); return 0;
}
void *popen(const char *c, const char *m){ (void)m; inj_check(c); return 0; }

/* ---- no blocking sleeps (THROUGHPUT) ----
 * httpd's init spends ~1s in a single blocking sleep() (a "wait for the bridge/
 * network to come up" delay) BEFORE it listens -- measured as ~98% of every fork-
 * mode exec (1.054s -> 0.045s with these stubbed, ~23x). The condition it waits for
 * is already faked by this harness (br0 is up via ioctl), so the wait is pure dead
 * time under emulation. Returning immediately is safe: verified the full pipeline
 * still logs in and dispatches (HTTP 200) with these in place. Process-wide, but the
 * harness is one-shot (close()->_exit) so there is no long-lived loop to busy-spin. */
unsigned sleep(unsigned s){ (void)s; return 0; }
int usleep(unsigned usec){ (void)usec; return 0; }
int nanosleep(const void *req, void *rem){ (void)req; (void)rem; return 0; }
