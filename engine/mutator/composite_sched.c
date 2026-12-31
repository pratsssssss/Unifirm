#include "composite_sched.h"
#include "minjson.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <math.h>

/* ---- tunables (documented in README) ---- */
#define WD 2.0   /* directedness weight */
#define WF 1.0   /* frontier weight     */
#define WS 1.5   /* state-novelty weight  */

typedef struct { int dist; int cmd; int reached; double pr; } sink_t;

typedef struct {
    char *name;
    double alpha, beta;          /* Beta posterior (T-Scheduler) */
    int   *near_id;  int *near_d; int n_near;   /* FishFuzz directedness inputs */
    double frontier;             /* FOX frontier (EMA) */
    double state_nov;            /* state-transition-novelty (EMA), signal 4 */
} seed_t;

struct sched {
    uint32_t rng;
    sink_t *sinks; int nsink; int nsink_cap;
    int reached_sinks;
    seed_t *seeds; int nseed; int nseed_cap;
};

/* ---------- RNG + samplers ---------- */
static uint32_t rnd(uint32_t *s){ uint32_t x=*s; x^=x<<13; x^=x>>17; x^=x<<5; return *s=x; }
static double ru(uint32_t *s){ return ((rnd(s)>>8)+0.5) * (1.0/16777216.0); } /* (0,1) */
static double rnorm(uint32_t *s){
    double u1=ru(s), u2=ru(s); return sqrt(-2.0*log(u1))*cos(6.283185307179586*u2);
}
/* Marsaglia-Tsang Gamma(a,1) for a>0 */
static double rgamma(double a, uint32_t *s){
    if(a<1.0){ double u=ru(s); return rgamma(a+1.0,s)*pow(u,1.0/a); }
    double d=a-1.0/3.0, c=1.0/sqrt(9.0*d);
    for(;;){ double x=rnorm(s), v=1.0+c*x; if(v<=0)continue; v=v*v*v; double u=ru(s);
        if(u<1.0-0.0331*x*x*x*x) return d*v;
        if(log(u)<0.5*x*x+d*(1.0-v+log(v))) return d*v; }
}
static double rbeta(double a, double b, uint32_t *s){
    double x=rgamma(a,s), y=rgamma(b,s); return (x+y)>0? x/(x+y) : 0.5;
}

/* ---------- lifecycle ---------- */
sched_t *sched_init(uint32_t seed){
    sched_t *s=(sched_t*)calloc(1,sizeof(sched_t));
    s->rng = seed? seed : 0x9E3779B9u;
    return s;
}
void sched_free(sched_t *s){
    if(!s) return;
    for(int i=0;i<s->nseed;i++){ free(s->seeds[i].name); free(s->seeds[i].near_id); free(s->seeds[i].near_d); }
    free(s->seeds); free(s->sinks); free(s);
}

int sched_add_sink(sched_t *s, int dist, int cmd){
    if(s->nsink==s->nsink_cap){ s->nsink_cap=s->nsink_cap?s->nsink_cap*2:64;
        s->sinks=(sink_t*)realloc(s->sinks,s->nsink_cap*sizeof(sink_t)); }
    sink_t *k=&s->sinks[s->nsink];
    k->dist = dist<0?0:dist; k->cmd=cmd?1:0; k->reached=0;
    k->pr = (cmd?2.0:1.0);                 /* command-exec sinks are higher value */
    return s->nsink++;
}

int sched_load_sinks(sched_t *s, const char *path){
    mj_val *root=mj_parse_file(path);
    if(!root || root->t!=MJ_ARR){ mj_free(root); return 0; }
    int added=0;
    for(size_t i=0;i<root->n;i++){
        mj_val *row=root->items[i];
        mj_val *d=mj_get(row,"distance"); mj_val *c=mj_get(row,"cmd_exec");
        int dist = (d&&d->t==MJ_NUM)? (int)d->num : -1;
        if(dist<0) continue;                /* unreachable from handlers -> not a target */
        int cmd = (c&&c->t==MJ_BOOL)? c->b : 0;
        sched_add_sink(s,dist,cmd); added++;
    }
    mj_free(root);
    return added;
}

int sched_add_seed(sched_t *s, const char *name){
    if(s->nseed==s->nseed_cap){ s->nseed_cap=s->nseed_cap?s->nseed_cap*2:128;
        s->seeds=(seed_t*)realloc(s->seeds,s->nseed_cap*sizeof(seed_t)); }
    seed_t *e=&s->seeds[s->nseed]; memset(e,0,sizeof(*e));
    e->name=name?strdup(name):NULL;
    e->alpha=1.0; e->beta=1.0;              /* uniform prior (hyperparameter-free) */
    return s->nseed++;
}

void sched_update(sched_t *s, int sid, int new_cov,
                  const int *near_ids, const int *near_d, int n_near, int frontier_cnt,
                  int state_nov_cnt){
    if(sid<0||sid>=s->nseed) return;
    seed_t *e=&s->seeds[sid];
    /* bandit reward: new coverage (or sink progress) succeeds, else failure */
    if(new_cov) e->alpha+=1.0; else e->beta+=1.0;
    /* refresh directedness inputs */
    free(e->near_id); free(e->near_d);
    e->near_id=NULL; e->near_d=NULL; e->n_near=0;
    if(n_near>0){
        e->near_id=(int*)malloc(n_near*sizeof(int));
        e->near_d =(int*)malloc(n_near*sizeof(int));
        memcpy(e->near_id,near_ids,n_near*sizeof(int));
        memcpy(e->near_d, near_d, n_near*sizeof(int));
        e->n_near=n_near;
    }
    /* frontier EMA (FOX): smooth, non-stationary-friendly */
    e->frontier = 0.5*e->frontier + 0.5*(double)frontier_cnt;
    /* state-novelty EMA (signal 4): same smoothing as frontier */
    e->state_nov = 0.5*e->state_nov + 0.5*(double)state_nov_cnt;
}

void sched_mark_sink_reached(sched_t *s, int sid){
    if(sid<0||sid>=s->nsink) return;
    if(!s->sinks[sid].reached){ s->sinks[sid].reached=1; s->reached_sinks++; }
}

/* raw directedness: max over the seed's UNreached near-sinks of pr/(1+dist). */
static double directed_raw(sched_t *s, seed_t *e){
    double best=0.0;
    for(int k=0;k<e->n_near;k++){
        int id=e->near_id[k];
        if(id<0||id>=s->nsink) continue;
        if(s->sinks[id].reached) continue;   /* FishFuzz target mgmt: drop reached */
        double prox = s->sinks[id].pr / (1.0 + (double)(e->near_d[k]<0?0:e->near_d[k]));
        if(prox>best) best=prox;
    }
    return best;
}

/* population maxima for normalization (computed on demand; O(n)) */
static void pop_maxima(sched_t *s, double *dmax, double *fmax, double *smax){
    double dm=0, fm=0, sm=0;
    for(int i=0;i<s->nseed;i++){
        double d=directed_raw(s,&s->seeds[i]); if(d>dm)dm=d;
        if(s->seeds[i].frontier>fm) fm=s->seeds[i].frontier;
        if(s->seeds[i].state_nov>sm) sm=s->seeds[i].state_nov;
    }
    *dmax = dm>0?dm:1.0; *fmax = fm>0?fm:1.0; *smax = sm>0?sm:1.0;   /* avoid /0 */
}

static double shape(sched_t *s, seed_t *e, double dmax, double fmax, double smax){
    double Dn = directed_raw(s,e)/dmax;
    double Fn = e->frontier/fmax;
    double Sn = e->state_nov/smax;
    return 1.0 + WD*Dn + WF*Fn + WS*Sn;
}

double sched_score_mean(sched_t *s, int sid){
    if(sid<0||sid>=s->nseed) return 0.0;
    double dmax,fmax,smax; pop_maxima(s,&dmax,&fmax,&smax);
    seed_t *e=&s->seeds[sid];
    double theta = e->alpha/(e->alpha+e->beta);     /* posterior mean */
    return theta * shape(s,e,dmax,fmax,smax);
}
double sched_score_sample(sched_t *s, int sid){
    if(sid<0||sid>=s->nseed) return 0.0;
    double dmax,fmax,smax; pop_maxima(s,&dmax,&fmax,&smax);
    seed_t *e=&s->seeds[sid];
    double theta = rbeta(e->alpha,e->beta,&s->rng);  /* Thompson sample */
    return theta * shape(s,e,dmax,fmax,smax);
}
int sched_select(sched_t *s){
    if(s->nseed==0) return -1;
    double dmax,fmax,smax; pop_maxima(s,&dmax,&fmax,&smax);
    int best=-1; double bs=-1.0;
    for(int i=0;i<s->nseed;i++){
        seed_t *e=&s->seeds[i];
        double theta=rbeta(e->alpha,e->beta,&s->rng);
        double sc=theta*shape(s,e,dmax,fmax,smax);
        if(sc>bs){ bs=sc; best=i; }
    }
    return best;
}
int sched_energy(sched_t *s, int sid, int base){
    if(sid<0||sid>=s->nseed){ return base>0?base:1; }
    /* single O(n) pass: compute population maxima + mean score + the target's score
     * together (the old version called sched_score_mean per seed, each recomputing
     * pop_maxima -> O(n^2) and a measurable throughput tax on large corpora). */
    double dmax,fmax,smax; pop_maxima(s,&dmax,&fmax,&smax);
    double sum=0.0, target=0.0;
    for(int i=0;i<s->nseed;i++){
        seed_t *e=&s->seeds[i];
        double theta=e->alpha/(e->alpha+e->beta);  /* posterior mean */
        double sc=theta*shape(s,e,dmax,fmax,smax);
        sum+=sc; if(i==sid) target=sc;
    }
    double med = s->nseed? sum/s->nseed : 1.0; if(med<=0) med=1.0;
    double r = target/med;
    if(r<0.25) r=0.25;
    if(r>4.0)  r=4.0;                               /* clamp energy multiplier */
    int e=(int)(base*r+0.5); if(e<1)e=1; return e;
}

int sched_num_sinks(sched_t *s){ return s->nsink; }
int sched_num_unreached_sinks(sched_t *s){ return s->nsink - s->reached_sinks; }
int sched_num_seeds(sched_t *s){ return s->nseed; }
