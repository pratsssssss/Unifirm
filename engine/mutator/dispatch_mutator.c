/*
 * Layer 3a - Structure-Aware Generation : AFL++ custom mutator.
 *
 * Builds valid "POST /goform/<Endpoint>" (sometimes GET) requests from the
 * Layer-2 grammar (grammar.json): real endpoint names + exact parameter keys,
 * with HTTP framing and Content-Length kept consistent. ~80% structured
 * generation, ~20% raw byte havoc (we do NOT set AFL_CUSTOM_MUTATOR_ONLY, so
 * AFL++'s native havoc/splice still run on top).
 *
 * Self-contained: embedded minimal JSON parser, no external deps.
 * Grammar path from env UNIFIRM_GRAMMAR (default: grammar.json / out/grammar.json).
 *
 * AFL++ custom mutator C API: afl_custom_init / afl_custom_fuzz / afl_custom_deinit.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "composite_sched.h"   /* Layer 3b: composite directed scheduler (command-gated) */

/* env flag helper: true only for a present, non-empty, non-"0"/"false" value */
static int env_true(const char *name){
    const char *v = getenv(name);
    if (!v || !v[0]) return 0;
    if (v[0]=='0' || v[0]=='n' || v[0]=='N' || v[0]=='f' || v[0]=='F') return 0;
    return 1;
}

/* ---------------- RNG (xorshift32) ---------------- */
static uint32_t rng_next(uint32_t *s){ uint32_t x=*s; x^=x<<13; x^=x>>17; x^=x<<5; return *s=x; }
static uint32_t rng_below(uint32_t *s, uint32_t n){ return n? rng_next(s)%n : 0; }

/* ---------------- growable byte buffer ---------------- */
typedef struct { uint8_t *p; size_t len, cap; } sb_t;
static int sb_reserve(sb_t *b, size_t need){
    if (b->cap >= need) return 1;
    size_t nc = b->cap? b->cap : 256;
    while (nc < need) nc <<= 1;
    uint8_t *np = (uint8_t*)realloc(b->p, nc);
    if (!np) return 0;
    b->p = np; b->cap = nc; return 1;
}
static int sb_putn(sb_t *b, const void *s, size_t n){
    if (!sb_reserve(b, b->len+n)) return 0;
    memcpy(b->p+b->len, s, n); b->len += n; return 1;
}
static int sb_puts(sb_t *b, const char *s){ return sb_putn(b, s, strlen(s)); }
static int sb_putc(sb_t *b, char c){ return sb_putn(b, &c, 1); }

/* ---------------- minimal JSON parser (objects/arrays/strings) ---------------- */
typedef enum { JNULL, JBOOL, JNUM, JSTR, JARR, JOBJ } jtype;
typedef struct jval {
    jtype t; char *str; double num; int b;
    struct jval **items; char **keys; size_t n;
} jval;

typedef struct { const char *s; size_t i, len; } jp;
static void jskip(jp *p){ while(p->i<p->len){ char c=p->s[p->i]; if(c==' '||c=='\t'||c=='\n'||c=='\r')p->i++; else break; } }
static jval *jparse(jp *p);

static char *jstr(jp *p){
    /* assumes current char is '"' */
    p->i++; sb_t b={0};
    while (p->i < p->len){
        char c = p->s[p->i++];
        if (c=='"'){ sb_putc(&b,0); return (char*)b.p; }
        if (c=='\\' && p->i<p->len){
            char e = p->s[p->i++];
            switch(e){
                case 'n': sb_putc(&b,'\n'); break; case 't': sb_putc(&b,'\t'); break;
                case 'r': sb_putc(&b,'\r'); break; case '"': sb_putc(&b,'"'); break;
                case '\\': sb_putc(&b,'\\'); break; case '/': sb_putc(&b,'/'); break;
                case 'b': sb_putc(&b,'\b'); break; case 'f': sb_putc(&b,'\f'); break;
                case 'u': { /* \uXXXX -> keep ASCII, else '?' */
                    if (p->i+4<=p->len){ char h[5]={p->s[p->i],p->s[p->i+1],p->s[p->i+2],p->s[p->i+3],0};
                        p->i+=4; long v=strtol(h,0,16); sb_putc(&b, v<128? (char)v : '?'); }
                    break; }
                default: sb_putc(&b, e);
            }
        } else sb_putc(&b, c);
    }
    sb_putc(&b,0); return (char*)b.p;
}
static jval *jnew(jtype t){ jval *v=(jval*)calloc(1,sizeof(jval)); v->t=t; return v; }

static jval *jparse(jp *p){
    jskip(p);
    if (p->i>=p->len) return NULL;
    char c = p->s[p->i];
    if (c=='"'){ jval *v=jnew(JSTR); v->str=jstr(p); return v; }
    if (c=='{'){
        jval *v=jnew(JOBJ); p->i++;
        jskip(p);
        if (p->i<p->len && p->s[p->i]=='}'){ p->i++; return v; }
        while (p->i<p->len){
            jskip(p);
            if (p->s[p->i] != '"') break;
            char *k = jstr(p);
            jskip(p); if (p->i<p->len && p->s[p->i]==':') p->i++;
            jval *val = jparse(p);
            v->items = (jval**)realloc(v->items,(v->n+1)*sizeof(jval*));
            v->keys  = (char**)realloc(v->keys,(v->n+1)*sizeof(char*));
            v->items[v->n]=val; v->keys[v->n]=k; v->n++;
            jskip(p);
            if (p->i<p->len && p->s[p->i]==','){ p->i++; continue; }
            if (p->i<p->len && p->s[p->i]=='}'){ p->i++; break; }
            break;
        }
        return v;
    }
    if (c=='['){
        jval *v=jnew(JARR); p->i++;
        jskip(p);
        if (p->i<p->len && p->s[p->i]==']'){ p->i++; return v; }
        while (p->i<p->len){
            jval *it = jparse(p);
            v->items=(jval**)realloc(v->items,(v->n+1)*sizeof(jval*));
            v->items[v->n++]=it;
            jskip(p);
            if (p->i<p->len && p->s[p->i]==','){ p->i++; continue; }
            if (p->i<p->len && p->s[p->i]==']'){ p->i++; break; }
            break;
        }
        return v;
    }
    if (c=='t'){ p->i+=4; jval *v=jnew(JBOOL); v->b=1; return v; }
    if (c=='f'){ p->i+=5; jval *v=jnew(JBOOL); v->b=0; return v; }
    if (c=='n'){ p->i+=4; return jnew(JNULL); }
    /* number */
    { char *end; double d = strtod(p->s+p->i,&end); jval *v=jnew(JNUM); v->num=d;
      p->i += (end-(p->s+p->i)); return v; }
}
static jval *jget(jval *o, const char *k){
    if (!o || o->t!=JOBJ) return NULL;
    for (size_t i=0;i<o->n;i++) if (o->keys[i] && !strcmp(o->keys[i],k)) return o->items[i];
    return NULL;
}
static void jfree(jval *v){
    if (!v) return;
    if (v->str) free(v->str);
    for (size_t i=0;i<v->n;i++){ if (v->t==JOBJ && v->keys) free(v->keys[i]); jfree(v->items[i]); }
    free(v->items); free(v->keys); free(v);
}

/* ---------------- endpoint model ---------------- */
enum { ROLE_ACTION=0, ROLE_SETTER=1, ROLE_GETTER=2, ROLE_AUTH=3 };
typedef struct { char *path; char **params; size_t nparam;
                 char **enums; size_t nenum;   /* L2-recovered strcmp magic values */
                 int role;                      /* ROLE_* (for stateful Set->Get seq) */
                 int cmd_exec; int min_sink_dist; } endpoint_t;

/* Layer-3b scheduler: per-queue-entry registry (filename -> scheduler seed id) */
typedef struct { char *name; int sid; int ep; int pending; } seedreg_t;

typedef struct {
    uint32_t rng;
    endpoint_t *eps; size_t neps;
    uint8_t *out; size_t out_cap;      /* persistent returned buffer */
    /* ---- composite scheduler (command-gated via UNIFIRM_SCHED) ---- */
    sched_t  *sched;                   /* NULL unless scheduling is enabled */
    int       sched_base;              /* nominal custom-stage iterations (energy base) */
    int      *ep_sink;                 /* endpoint idx -> scheduler sink id */
    seedreg_t *reg; size_t nreg, reg_cap;  /* filename -> seed registry */
    int       cur_ri;                  /* registry idx of seed being fuzzed (-1 none) */
    int       inplace;                 /* P6: use in-place CmpLog-preserving mode for the
                                          non-generate slice (UNIFIRM_INPLACE, default on) */
    /* ---- coverage-expansion toggles (all default ON, individually ablatable) ---- */
    int       use_enum;                /* UNIFIRM_ENUM: co-vary control params with L2 enums */
    int       auth_mix;                /* UNIFIRM_AUTH_MIX: ~50/50 authenticated/unauth split */
    int       seq;                     /* UNIFIRM_SEQ: ~20% 2-request stateful sequences */
    int      *setters; size_t nsetters;/* endpoint idxs with role==setter (SEQ req#1 pool) */
} mut_t;

/* interesting value pool for one "attack" param per request */
static const char *FORMATS[] = { "%s%s%s%s%s%s%s%s%n", "%n%n%n%n", "%x%x%x%x%x%x%x%x", "%99999999d" };
static const char *SHELL[]   = { "`id`", "$(reboot)", ";reboot;", "|cat /etc/passwd", "&&ls", "';id;'" };
static const char *TRAV[]    = { "../../../../../etc/passwd", "....//....//etc/passwd" };
static const char *INTS[]    = { "-1", "0", "2147483647", "2147483648", "4294967295", "99999999999999999999" };
/* Overflow length spread. P0 RE finding: libCfm GetValue's copy-out is strcpy(caller,
 * reply) where the reply rides a ~2KB IPC message buffer, and the verified CVE-2024-2805
 * repro crashed at len=1200 but NOT at 300 -- so a 1024 cap misses the larger-buffer
 * handlers. Top buckets extended to 1536/2048 (the IPC reply ceiling) to reach them;
 * the small buckets still cover the common 32-256B stack buffers at full throughput. */
static const size_t OVERFLOW_LENS[] = { 48, 80, 128, 256, 512, 768, 1024, 1536, 2048 };
#define N_OVERFLOW_LENS (sizeof(OVERFLOW_LENS)/sizeof(OVERFLOW_LENS[0]))

static void gen_attack_value(mut_t *m, sb_t *out){
    int k = rng_below(&m->rng, 6);
    if (k==0){ /* overflow A* */
        size_t L = OVERFLOW_LENS[rng_below(&m->rng, N_OVERFLOW_LENS)];
        for (size_t i=0;i<L;i++) sb_putc(out,'A');
    } else if (k==1){ sb_puts(out, FORMATS[rng_below(&m->rng,4)]); }
      else if (k==2){ sb_puts(out, SHELL[rng_below(&m->rng,6)]); }
      else if (k==3){ sb_puts(out, TRAV[rng_below(&m->rng,2)]); }
      else if (k==4){ sb_puts(out, INTS[rng_below(&m->rng,6)]); }
      else { size_t L=OVERFLOW_LENS[rng_below(&m->rng,N_OVERFLOW_LENS)]; for(size_t i=0;i<L;i++) sb_putc(out, (char)('0'+rng_below(&m->rng,10))); }
}

/* benign default for a key (keeps request semantically plausible) */
static const char *benign_default(const char *name){
    if (strstr(name,"ssid")) return "Guest_WiFi";
    if (strstr(name,"psk")||strstr(name,"password")||strstr(name,"key")||strstr(name,"passwd")) return "12345678";
    if (strstr(name,"mac")) return "00:11:22:33:44:55";
    if (strstr(name,"ip")) return "192.168.0.1";
    if (strstr(name,"enable")||strstr(name,"flag")||strstr(name,"en")) return "1";
    return "1";
}

/* url-encode s into out (encode everything but unreserved) */
static void url_encode(sb_t *out, const char *s, size_t n){
    static const char *hex="0123456789ABCDEF";
    for (size_t i=0;i<n;i++){
        unsigned char c = (unsigned char)s[i];
        if ((c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'||c=='_'||c=='.'||c=='~')
            sb_putc(out,(char)c);
        else { sb_putc(out,'%'); sb_putc(out,hex[c>>4]); sb_putc(out,hex[c&0xf]); }
    }
}

/* ---------------- model loading ---------------- */
static char *read_file(const char *path, size_t *outlen){
    FILE *f = fopen(path,"rb"); if (!f) return NULL;
    fseek(f,0,SEEK_END); long sz=ftell(f); fseek(f,0,SEEK_SET);
    if (sz<0){ fclose(f); return NULL; }
    char *buf=(char*)malloc(sz+1); if(!buf){ fclose(f); return NULL; }
    size_t rd=fread(buf,1,sz,f); fclose(f); buf[rd]=0; if(outlen)*outlen=rd; return buf;
}

static int load_grammar(mut_t *m, const char *path){
    size_t len; char *txt = read_file(path,&len);
    if (!txt) return 0;
    jp p = { txt, 0, len };
    jval *root = jparse(&p);
    free(txt);
    if (!root || root->t!=JOBJ){ jfree(root); return 0; }
    for (size_t i=0;i<root->n;i++){
        jval *ep = root->items[i];
        jval *kind = jget(ep,"kind");
        jval *url  = jget(ep,"url");
        jval *params = jget(ep,"params");
        if (!kind || kind->t!=JSTR || strcmp(kind->str,"goform")) continue;
        if (!url || url->t!=JSTR) continue;  /* skip asp / null-url */
        endpoint_t e; memset(&e,0,sizeof(e));
        e.path = strdup(url->str);
        jval *ce = jget(ep,"cmd_exec_reachable"); e.cmd_exec = (ce && ce->t==JBOOL)? ce->b : 0;
        jval *md = jget(ep,"min_sink_dist");
        e.min_sink_dist = (md && md->t==JNUM && md->num>=0)? (int)md->num : -1;  /* -1 = no reachable sink */
        if (params && params->t==JARR){
            for (size_t j=0;j<params->n;j++){
                jval *pv = params->items[j];
                if (pv && pv->t==JSTR && pv->str[0]){
                    e.params = (char**)realloc(e.params,(e.nparam+1)*sizeof(char*));
                    e.params[e.nparam++] = strdup(pv->str);
                }
            }
        }
        jval *enums = jget(ep,"enums");           /* L2 strcmp magic values for this handler */
        if (enums && enums->t==JARR){
            for (size_t j=0;j<enums->n;j++){
                jval *pv = enums->items[j];
                if (pv && pv->t==JSTR && pv->str[0]){
                    e.enums = (char**)realloc(e.enums,(e.nenum+1)*sizeof(char*));
                    e.enums[e.nenum++] = strdup(pv->str);
                }
            }
        }
        jval *role = jget(ep,"role");             /* endpoint role for stateful sequencing */
        e.role = ROLE_ACTION;
        if (role && role->t==JSTR){
            if      (!strcmp(role->str,"setter"))        e.role = ROLE_SETTER;
            else if (!strcmp(role->str,"getter_action")) e.role = ROLE_GETTER;
            else if (!strcmp(role->str,"auth"))          e.role = ROLE_AUTH;
        }
        m->eps = (endpoint_t*)realloc(m->eps,(m->neps+1)*sizeof(endpoint_t));
        m->eps[m->neps++] = e;
    }
    jfree(root);
    return m->neps>0;
}

/* ---------------- request builder ---------------- */
/* value for a NON-attack param: co-vary control params with an L2-recovered enum (magic
 * value) so intra-handler gates (strcmp(mode,"pppoe") etc.) pass -> deeper branches.
 * UNIFIRM_ENUM=0 falls back to the plausible benign default (prior behaviour). */
static const char *pick_noattack_val(mut_t *m, endpoint_t *e, const char *pname){
    if (m->use_enum && e->nenum>0 && rng_below(&m->rng,2)==0)
        return e->enums[rng_below(&m->rng, e->nenum)];
    return benign_default(pname);
}

/* Emit ONE request for endpoint e into req (APPENDS; req may already hold req#1 of a
 * sequence). auth=1 -> include a Cookie header (the harness swaps it for the real primed
 * session token); auth=0 -> omit Cookie (harness delivers as-is -> real pre-auth path).
 * do_attack=1 -> one param carries an attack payload; 0 -> a clean request (enum/benign
 * values only), used for the Set* first leg of a stateful sequence. allow_get=0 forces
 * POST so the harness can split pipelined requests by Content-Length. */
static void build_one(mut_t *m, endpoint_t *e, size_t max_size, sb_t *req,
                      int auth, int do_attack, int allow_get){
    int use_get = allow_get && (rng_below(&m->rng,100) < 10);   /* ~10% GET */
    sb_t body = {0};
    size_t attack_idx = (do_attack && e->nparam)? rng_below(&m->rng, e->nparam) : (size_t)-1;
    size_t header_budget = 200;  /* approx fixed header overhead (incl. optional cookie) */
    size_t body_cap = (max_size > header_budget + (size_t)strlen(e->path)+16)
                        ? max_size - header_budget - strlen(e->path) - 16 : 32;
    /* Hard cap the request body at 2KB (throughput: AFL's MB-range max_size would let
     * structured requests balloon and tank execs/sec). */
    if (body_cap > 2048) body_cap = 2048;
    for (size_t j=0;j<e->nparam;j++){
        if (body.len > body_cap) break;
        if (body.len) sb_putc(&body,'&');
        url_encode(&body, e->params[j], strlen(e->params[j]));
        sb_putc(&body,'=');
        if (j==attack_idx){
            sb_t v={0}; gen_attack_value(m,&v);
            url_encode(&body,(char*)v.p, v.len);
            free(v.p);
        } else {
            const char *d = pick_noattack_val(m, e, e->params[j]);
            url_encode(&body, d, strlen(d));
        }
    }
    if (e->nparam==0 && do_attack){
        /* No grammar params (Layer2 missed them): spray common GoAhead injectable names. */
        static const char *COMMON[] = {
            "cmdinput","cmd","command","ip","ip_addr","pingIp","host","hostName",
            "mac","ssid","deviceId","data","password","page","time","funcpara1",
            "entrys","list","mitInterface","firewallEn","langType","wl.ssid.0" };
        size_t nc = sizeof(COMMON)/sizeof(COMMON[0]);
        for (size_t j=0;j<nc;j++){
            if (body.len > body_cap) break;
            if (body.len) sb_putc(&body,'&');
            url_encode(&body, COMMON[j], strlen(COMMON[j])); sb_putc(&body,'=');
            if (rng_below(&m->rng,4) != 0){
                const char *sh = SHELL[rng_below(&m->rng, sizeof(SHELL)/sizeof(SHELL[0]))];
                url_encode(&body, sh, strlen(sh));
            } else {
                sb_t v={0}; gen_attack_value(m,&v); url_encode(&body,(char*)v.p,v.len); free(v.p);
            }
        }
    }
    /* assemble request with exact Content-Length */
    char cl[32]; snprintf(cl,sizeof(cl),"%zu", body.len);
    if (use_get){
        sb_puts(req,"GET "); sb_puts(req,e->path);
        sb_putc(req,'?'); sb_putn(req, body.p, body.len);
        sb_puts(req," HTTP/1.1\r\nHost: 192.168.0.1\r\n");
        if (auth) sb_puts(req,"Cookie: password=adminyxt1qw\r\n");
        sb_puts(req,"User-Agent: m\r\nConnection: close\r\n\r\n");
    } else {
        sb_puts(req,"POST "); sb_puts(req,e->path);
        sb_puts(req," HTTP/1.1\r\nHost: 192.168.0.1\r\n");
        if (auth) sb_puts(req,"Cookie: password=adminyxt1qw\r\n");
        sb_puts(req,"Content-Type: application/x-www-form-urlencoded\r\n");
        sb_puts(req,"Content-Length: "); sb_puts(req,cl); sb_puts(req,"\r\n");
        sb_puts(req,"Connection: close\r\n\r\n");
        sb_putn(req, body.p, body.len);
    }
    free(body.p);
}

static size_t build_request(mut_t *m, uint8_t *dst_unused, size_t max_size, sb_t *req){
    (void)dst_unused;
    /* SEQ (~20%): 2-request stateful sequence. req#1 = a clean Set* handler (exercises the
     * setter AND persists its params into the shared cfm store, since state is process-global
     * within one fork exec); req#2 = the attack target behind that state. Both POST so the
     * harness splits them by Content-Length. */
    if (m->seq && m->nsetters>0 && rng_below(&m->rng,100) < 20){
        /* 2-4 request stateful sequence: (L-1) clean Set* legs build up shared cfm/NVRAM
         * state (Set mode -> Set type -> commit), then 1 attack leg behind that state.
         * All POST so the harness splits by Content-Length; harness delivers them in order
         * within one fork exec, so each leg's state persists into the next. */
        int L = 2 + (int)rng_below(&m->rng, 3);        /* sequence length 2..4 */
        size_t budget = max_size / (size_t)L;
        for (int k=0;k<L-1;k++){                        /* clean setter legs */
            endpoint_t *s = &m->eps[ m->setters[rng_below(&m->rng, m->nsetters)] ];
            int a = m->auth_mix ? (rng_below(&m->rng,4) != 0) : 1;   /* ~75% auth */
            build_one(m, s, budget, req, a, 0, 0);
        }
        endpoint_t *t = &m->eps[ rng_below(&m->rng, m->neps) ];      /* attack target leg */
        int at = m->auth_mix ? (rng_below(&m->rng,4) != 0) : 1;
        build_one(m, t, budget, req, at, 1, 0);
        if (req->len > max_size) req->len = max_size;
        return req->len;
    }
    endpoint_t *e = &m->eps[rng_below(&m->rng, m->neps)];
    /* 75% authenticated / 25% unauth: keeps pre-auth reachability (e.g. R7WebsSecurityHandler,
     * CVE-2018-5767) while spending most energy in post-auth handlers where most bugs live. */
    int auth = m->auth_mix ? (rng_below(&m->rng,4) != 0) : 1;
    build_one(m, e, max_size, req, auth, 1, 1);
    if (req->len > max_size) req->len = max_size;            /* final clamp */
    return req->len;
}

/* ---------------- Layer 3b: composite scheduler glue ----------------
 * The scheduler reallocates per-seed ENERGY (custom-stage iterations) toward seeds
 * that (a) target the nearest UNreached dangerous sink (FishFuzz directedness, from
 * grammar's min_sink_dist) and (b) have historically produced new coverage (Thompson
 * bandit). FOX frontier is wired but fed 0 (lower-variance, attributable). Energy is
 * delivered through afl_custom_fuzz_count; seed identity/feedback via queue_get +
 * queue_new_entry. All of it is COMMAND-GATED: no UNIFIRM_SCHED=1 -> flat energy. */

/* match a request's endpoint path to an endpoint index (-1 if none) */
static int seed_endpoint(mut_t *m, const uint8_t *buf, size_t len){
    if (!buf || len < 6) return -1;
    size_t i=0; while (i<len && buf[i]!=' ') i++;        /* skip method */
    i++; size_t ps=i;
    while (i<len && buf[i]!=' ' && buf[i]!='?' && buf[i]!='\r' && buf[i]!='\n') i++;
    size_t pe=i;
    if (pe<=ps) return -1;
    for (size_t k=0;k<m->neps;k++){
        size_t pl=strlen(m->eps[k].path);
        if (pl==(pe-ps) && !memcmp(m->eps[k].path, buf+ps, pl)) return (int)k;
    }
    return -1;
}

/* push one near-sink (directedness) + a bandit reward/penalty + a state-novelty
 * signal into the scheduler. state_nov = 1 iff this seed's endpoint is itself a
 * state-ESTABLISHING setter (ROLE_SETTER) -- see composite_sched.h signal 4. */
static void sched_touch(mut_t *m, int sid, int ep, int new_cov){
    if (!m->sched || sid<0) return;
    int state_nov = (ep>=0 && m->eps[ep].role==ROLE_SETTER) ? 1 : 0;
    if (ep>=0 && m->ep_sink[ep]>=0){
        int nid = m->ep_sink[ep];
        int nd  = m->eps[ep].min_sink_dist<0?0:m->eps[ep].min_sink_dist;
        sched_update(m->sched, sid, new_cov, &nid, &nd, 1, 0, state_nov);  /* frontier_cnt=0 -> FOX off */
    } else {
        sched_update(m->sched, sid, new_cov, NULL, NULL, 0, 0, state_nov);
    }
}

/* find-or-create a registry slot for a queue-entry filename; returns registry index */
static int reg_get(mut_t *m, const char *name, int ep){
    for (size_t i=0;i<m->nreg;i++) if (!strcmp(m->reg[i].name,name)) return (int)i;
    if (m->nreg==m->reg_cap){ m->reg_cap = m->reg_cap?m->reg_cap*2:256;
        m->reg=(seedreg_t*)realloc(m->reg,m->reg_cap*sizeof(seedreg_t)); }
    seedreg_t *r=&m->reg[m->nreg];
    r->name=strdup(name); r->ep=ep; r->pending=0;
    r->sid=sched_add_seed(m->sched, name);
    sched_touch(m, r->sid, ep, 0);               /* seed its initial directedness */
    return (int)m->nreg++;
}

/* ---------------- AFL++ custom mutator API ---------------- */
void *afl_custom_init(void *afl, unsigned int seed){
    (void)afl;
    mut_t *m = (mut_t*)calloc(1,sizeof(mut_t));
    m->rng = seed? seed : 0xDEADBEEF;
    m->cur_ri = -1;
    { const char *ip = getenv("UNIFIRM_INPLACE"); m->inplace = ip ? env_true("UNIFIRM_INPLACE") : 1; }  /* P6: default ON */
    /* coverage-expansion toggles: default ON, each independently ablatable via env=0 */
    { const char *v=getenv("UNIFIRM_ENUM");     m->use_enum = v? env_true("UNIFIRM_ENUM")     : 1; }
    { const char *v=getenv("UNIFIRM_AUTH_MIX"); m->auth_mix = v? env_true("UNIFIRM_AUTH_MIX") : 1; }
    { const char *v=getenv("UNIFIRM_SEQ");      m->seq      = v? env_true("UNIFIRM_SEQ")      : 1; }
    const char *g = getenv("UNIFIRM_GRAMMAR");
    const char *cands[] = { g, "grammar.json", "out/grammar.json",
                            "../static_analysis/out/grammar.json", NULL };
    for (int i=0;cands[i];i++){
        if (cands[i] && load_grammar(m,cands[i])) break;
    }
    if (m->neps==0){
        fprintf(stderr,"[dispatch_mutator] WARN: no grammar loaded; byte-havoc only\n");
    } else {
        /* build the setter pool (SEQ req#1 candidates) and count enum-bearing endpoints */
        size_t n_enum=0;
        for (size_t i=0;i<m->neps;i++){
            if (m->eps[i].role==ROLE_SETTER){
                m->setters=(int*)realloc(m->setters,(m->nsetters+1)*sizeof(int));
                m->setters[m->nsetters++]=(int)i;
            }
            if (m->eps[i].nenum) n_enum++;
        }
        fprintf(stderr,"[dispatch_mutator] loaded %zu goform endpoints "
                "(%zu setters, %zu with enums)\n", m->neps, m->nsetters, n_enum);
        fprintf(stderr,"[dispatch_mutator] coverage toggles: ENUM=%d AUTH_MIX=%d SEQ=%d INPLACE=%d\n",
                m->use_enum, m->auth_mix, m->seq, m->inplace);
        if (m->seq && m->nsetters==0){ m->seq=0; fprintf(stderr,"[dispatch_mutator] SEQ disabled (no setters)\n"); }
    }
    /* composite scheduler: one synthetic sink per endpoint (dist = grammar min_sink_dist) */
    const char *b = getenv("UNIFIRM_SCHED_BASE");
    m->sched_base = b? atoi(b) : 0; if (m->sched_base<=0) m->sched_base = 256;
    if (env_true("UNIFIRM_SCHED") && m->neps>0){
        m->sched = sched_init(seed? seed : 0x1234567u);
        m->ep_sink = (int*)malloc(m->neps*sizeof(int));
        int nsink=0;
        for (size_t i=0;i<m->neps;i++){
            if (m->eps[i].min_sink_dist>=0){
                m->ep_sink[i] = sched_add_sink(m->sched, m->eps[i].min_sink_dist, m->eps[i].cmd_exec);
                nsink++;
            } else m->ep_sink[i] = -1;
        }
        fprintf(stderr,"[dispatch_mutator] composite scheduler ENABLED "
                "(base=%d, %d sink-bearing endpoints)\n", m->sched_base, nsink);
    } else {
        fprintf(stderr,"[dispatch_mutator] composite scheduler OFF (flat energy base=%d); "
                "set UNIFIRM_SCHED=1 to enable\n", m->sched_base);
    }
    return m;
}

/* afl is about to fuzz this queue entry: identify it, apply a bandit penalty if its
 * previous selection yielded nothing, and make it the current seed. */
uint8_t afl_custom_queue_get(void *data, const uint8_t *filename){
    mut_t *m = (mut_t*)data;
    if (m->sched && filename){
        int ri = reg_get(m, (const char*)filename, -1);
        seedreg_t *r = &m->reg[ri];
        if (r->pending) sched_touch(m, r->sid, r->ep, 0);   /* failure: no new cov last round */
        r->pending = 1;
        m->cur_ri = ri;
    }
    return 1;   /* always fuzz the entry */
}

/* energy for the current seed's custom-mutator stage = composite score * base. */
uint32_t afl_custom_fuzz_count(void *data, const uint8_t *buf, size_t buf_size){
    mut_t *m = (mut_t*)data;
    if (!m->sched) return (uint32_t)m->sched_base;          /* OFF: flat neutral energy */
    if (m->cur_ri>=0){
        seedreg_t *r = &m->reg[m->cur_ri];
        if (r->ep<0){ int ep=seed_endpoint(m,buf,buf_size); if (ep>=0){ r->ep=ep; sched_touch(m,r->sid,ep,0); } }
        int e = sched_energy(m->sched, r->sid, m->sched_base);
        return (uint32_t)(e>0? e : 1);
    }
    return (uint32_t)m->sched_base;
}

/* a new coverage-increasing entry was saved: reward its parent (bandit success). */
uint8_t afl_custom_queue_new_entry(void *data, const uint8_t *filename_new,
                                   const uint8_t *filename_orig){
    mut_t *m = (mut_t*)data;
    if (!m->sched) return 0;
    if (filename_orig){
        for (size_t i=0;i<m->nreg;i++) if (!strcmp(m->reg[i].name,(const char*)filename_orig)){
            sched_touch(m, m->reg[i].sid, m->reg[i].ep, 1); m->reg[i].pending=0; break; }
    }
    if (filename_new) reg_get(m, (const char*)filename_new, -1);
    return 0;
}

/* ---------------- P6: in-place, CmpLog-preserving value mutation ----------------
 * Rebuild the INCOMING request keeping its endpoint path, every param KEY, and every
 * param VALUE verbatim EXCEPT one, which gets a fresh attack value. Preserving the other
 * bytes keeps whatever AFL havoc / CmpLog-RedQueen stamped into this seed (magic tokens,
 * solved comparisons) -- so we probe an attack value WITHOUT discarding input-to-state
 * progress, and the request stays structurally valid (past the parser) unlike blind
 * byte-havoc. ADDITIVE: this only replaces the old ~20% byte-havoc slice; the ~80%
 * from-scratch generation (the proven reach) is untouched. Returns req->len, or 0 if buf
 * is not a parseable HTTP request (caller then falls back). */
static size_t inplace_mutate(mut_t *m, const uint8_t *buf, size_t len, size_t max_size, sb_t *req){
    if (!buf || len < 8 || len > 65536) return 0;
    size_t i, l1 = 0;
    for (i = 0; i + 1 < len; i++) if (buf[i]=='\r' && buf[i+1]=='\n'){ l1 = i; break; }
    if (!l1) return 0;
    size_t sp; for (sp = 0; sp < l1; sp++) if (buf[sp]==' ') break;
    if (sp >= l1) return 0;
    size_t ps = sp + 1, pe = ps;
    for (; pe < l1; pe++) if (buf[pe]==' ' || buf[pe]=='?') break;
    if (pe <= ps) return 0;
    int is_get = (buf[0]=='G');
    const uint8_t *src = NULL; size_t srclen = 0;
    if (pe < l1 && buf[pe]=='?'){                       /* query string */
        size_t qs = pe + 1, qe = qs; for (; qe < l1; qe++) if (buf[qe]==' ') break;
        src = buf + qs; srclen = qe - qs;
    } else {                                            /* body after CRLFCRLF */
        size_t b = 0;
        for (i = l1; i + 3 < len; i++) if (buf[i]=='\r'&&buf[i+1]=='\n'&&buf[i+2]=='\r'&&buf[i+3]=='\n'){ b = i+4; break; }
        if (b && b < len){ src = buf + b; srclen = len - b; }
    }
    if (!src || srclen == 0 || srclen > 8192) return 0;
    struct { const uint8_t *k; size_t kl; const uint8_t *v; size_t vl; } kv[64]; int nk = 0;
    size_t j = 0;
    while (j < srclen && nk < 64){
        size_t ks = j; for (; j < srclen && src[j]!='=' && src[j]!='&'; j++);
        size_t kl = j - ks; const uint8_t *kp = src + ks;
        size_t vs = j, vl = 0;
        if (j < srclen && src[j]=='='){ vs = ++j; for (; j < srclen && src[j]!='&'; j++); vl = j - vs; }
        if (kl > 0){ kv[nk].k = kp; kv[nk].kl = kl; kv[nk].v = src + vs; kv[nk].vl = vl; nk++; }
        if (j < srclen && src[j]=='&') j++;
    }
    if (nk == 0) return 0;
    int atk = (int)rng_below(&m->rng, (uint32_t)nk);
    sb_t body = {0};
    for (int k = 0; k < nk; k++){
        if (body.len) sb_putc(&body, '&');
        sb_putn(&body, kv[k].k, kv[k].kl); sb_putc(&body, '=');
        if (k == atk){ sb_t av = {0}; gen_attack_value(m, &av); url_encode(&body, (char*)av.p, av.len); free(av.p); }
        else           sb_putn(&body, kv[k].v, kv[k].vl);   /* verbatim -> preserve tokens */
        if (body.len > 2048) break;                          /* throughput cap */
    }
    int auth = m->auth_mix ? (rng_below(&m->rng,4) != 0) : 1;   /* ~75% auth / 25% unauth */
    if (is_get){
        sb_putn(req, buf, ps);                              /* "<METHOD> " */
        sb_putn(req, buf + ps, pe - ps);                    /* endpoint path (verbatim) */
        sb_putc(req, '?'); sb_putn(req, body.p, body.len);
        sb_puts(req, " HTTP/1.1\r\nHost: 192.168.0.1\r\n");
        if (auth) sb_puts(req, "Cookie: password=adminyxt1qw\r\n");
        sb_puts(req, "Connection: close\r\n\r\n");
    } else {
        char cl[32]; snprintf(cl, sizeof(cl), "%zu", body.len);
        sb_puts(req, "POST "); sb_putn(req, buf + ps, pe - ps);
        sb_puts(req, " HTTP/1.1\r\nHost: 192.168.0.1\r\n");
        if (auth) sb_puts(req, "Cookie: password=adminyxt1qw\r\n");
        sb_puts(req, "Content-Type: application/x-www-form-urlencoded\r\n");
        sb_puts(req, "Content-Length: "); sb_puts(req, cl); sb_puts(req, "\r\nConnection: close\r\n\r\n");
        sb_putn(req, body.p, body.len);
    }
    free(body.p);
    if (req->len > max_size) req->len = max_size;
    return req->len;
}

size_t afl_custom_fuzz(void *data, uint8_t *buf, size_t buf_size,
                       uint8_t **out_buf, uint8_t *add_buf, size_t add_buf_size,
                       size_t max_size){
    (void)add_buf; (void)add_buf_size;
    mut_t *m = (mut_t*)data;
    if (max_size==0) max_size = 65536;

    int structured = (m->neps>0) && (rng_below(&m->rng,100) < 80);
    sb_t req = {0};

    if (structured){
        build_request(m, NULL, max_size, &req);
    } else if (m->inplace && buf_size>8 && inplace_mutate(m, buf, buf_size, max_size, &req)>0){
        /* P6: structure-preserving, CmpLog-token-preserving in-place value mutation
         * (replaces the old blind byte-havoc for the ~20% non-generate slice). */
        goto emit;
    } else {
        /* fallback (buf not a parseable request, or in-place disabled): raw byte havoc on
         * the incoming buf -- AFL's own havoc/splice/CmpLog stages also run. */
        size_t n = buf_size;
        if (n==0){ if (m->neps>0){ build_request(m,NULL,max_size,&req); goto emit; }
                   sb_puts(&req,"GET / HTTP/1.1\r\n\r\n"); goto emit; }
        if (n>max_size) n=max_size;
        sb_putn(&req, buf, n);
        int ops = 1 + rng_below(&m->rng,8);
        for (int k=0;k<ops && req.len>0;k++){
            int kind = rng_below(&m->rng,3);
            if (kind==0){ req.p[rng_below(&m->rng,req.len)] ^= (uint8_t)(1<<rng_below(&m->rng,8)); }
            else if (kind==1){ req.p[rng_below(&m->rng,req.len)] = (uint8_t)rng_below(&m->rng,256); }
            else if (req.len<max_size){ uint8_t c=(uint8_t)rng_below(&m->rng,256); sb_putn(&req,&c,1); }
        }
    }
emit:
    /* copy into persistent buffer owned by the mutator */
    if (req.len > m->out_cap){
        uint8_t *np = (uint8_t*)realloc(m->out, req.len? req.len : 1);
        if (!np){ free(req.p); *out_buf = buf; return buf_size; }
        m->out = np; m->out_cap = req.len? req.len : 1;
    }
    if (req.len) memcpy(m->out, req.p, req.len);
    free(req.p);
    *out_buf = m->out;
    return req.len;
}

void afl_custom_deinit(void *data){
    mut_t *m = (mut_t*)data;
    if (!m) return;
    for (size_t i=0;i<m->neps;i++){
        free(m->eps[i].path);
        for (size_t j=0;j<m->eps[i].nparam;j++) free(m->eps[i].params[j]);
        free(m->eps[i].params);
    }
    if (m->sched){
        for (size_t i=0;i<m->nreg;i++) free(m->reg[i].name);
        free(m->reg); free(m->ep_sink); sched_free(m->sched);
    }
    free(m->eps); free(m->out); free(m);
}
