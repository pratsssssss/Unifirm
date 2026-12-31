/* STATE-GATE core decision logic -- shared by the harness and the standalone unit test
 * so the same code runs in every harness that includes it.
 *
 * The includer must provide, before this header:
 *   int   my_strcmp(const char*, const char*);
 *   char *strstr(const char*, const char*);
 *   char *getenv(const char*);
 *   const char *kv_get(const char*);      -- the harness in-memory NVRAM store
 *   char  g_cur_ep[64];                   -- current request's endpoint (last path seg)
 * and will have included nothing else from this file.
 */
#ifndef STATE_GATE_LOGIC_H
#define STATE_GATE_LOGIC_H
#include "state_gate_table.h"
static int sg_on = -1, sg_noalias = 0, sg_dbg = 0;
static void sg_init(void){
    if (sg_on >= 0) return;
    sg_on      = getenv("HARNESS_STATE_GATE") ? 1 : 0;
    sg_noalias = getenv("STATE_GATE_NO_ALIAS") ? 1 : 0;
    sg_dbg     = getenv("HARNESS_DEBUG") ? 1 : 0;
}
/* copy src->dst replacing the first ".extra." with ".ssid0." (cfmd alias). */
static void sg_norm(char *dst, const char *src){
    const char *e = strstr(src, ".extra.");
    char *d = dst; const char *s = src;
    if (!e){ while ((*d++ = *s++)) {} return; }
    while (s < e) *d++ = *s++;
    const char *rep = ".ssid0."; while (*rep) *d++ = *rep++;
    s = e + 7;                      /* strlen(".extra.") */
    while ((*d++ = *s++)) {}
}
static int sg_key_eq(const char *a, const char *b){
    if (!my_strcmp(a, b)) return 1;
    char na[192], nb[192];
    sg_norm(na, a); sg_norm(nb, b);
    return !my_strcmp(na, nb);
}
static const char *sg_kv_lookup(const char *gk_static, const char *gk_runtime){
    const char *v;
    if (sg_noalias) return kv_get(gk_runtime);     /* mismatch-demo: runtime key only */
    v = kv_get(gk_static);  if (v) return v;
    v = kv_get(gk_runtime); if (v) return v;
    char tmp[192]; sg_norm(tmp, gk_static);        /* alias-swapped fallback */
    return kv_get(tmp);
}
static long sg_atol(const char *s){ long r=0; int neg=0; if(!s) return 0;
    if(*s=='-'){neg=1;s++;} while(*s>='0'&&*s<='9'){ r=r*10+(*s-'0'); s++; } return neg?-r:r; }
static int sg_term_holds(const sg_term_t *t){
    const char *v = sg_kv_lookup(t->gk_static, t->gk_runtime);
    switch (t->op){
        case '=': return v && !my_strcmp(v, t->val);
        case '!': return !(v && !my_strcmp(v, t->val));   /* unset counts as != */
        case '>': return sg_atol(v) >  sg_atol(t->val);
        case '<': return sg_atol(v) <  sg_atol(t->val);
        case 'g': return sg_atol(v) >= sg_atol(t->val);
        case 'l': return sg_atol(v) <= sg_atol(t->val);
    }
    return 1;
}
/* -1 = name not gated (emit normally); 0 = gated & CLOSED (suppress); 1 = gated & OPEN. */
static int sg_reachable(const char *name){
    int is_gated = 0;
    for (int i = 0; i < SG_NSINKS; i++){
        const sg_sink_t *s = &SG_SINKS[i];
        /* scope the gate to the current endpoint: a key gated in handler X must not
         * suppress the same key read UNgated in handler Y (e.g. cgi_debug). */
        if (g_cur_ep[0] && my_strcmp(g_cur_ep, s->endpoint)) continue;
        if (!sg_key_eq(name, s->gated_static) && !sg_key_eq(name, s->gated_runtime)) continue;
        is_gated = 1;
        int all = 1;
        for (int j = 0; j < s->nterms; j++) if (!sg_term_holds(&s->terms[j])){ all = 0; break; }
        if (all) return 1;
    }
    return is_gated ? 0 : -1;
}
#endif
