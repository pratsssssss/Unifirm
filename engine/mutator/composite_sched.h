/*
 * Layer 3b - Composite Directed Scheduler.
 *
 * Fuses FOUR low-overhead signals into one seed scheduler:
 *   1. Multi-sink directedness (FishFuzz-style): score by the NEAREST *unreached*
 *      dangerous sink from sinks.json -> target-count-independent (max, not sum);
 *      sinks are dropped as they are reached (target management).
 *   2. Adaptive bandit energy (T-Scheduler): hyperparameter-free Thompson sampling
 *      over Beta(alpha,beta); reward = seed produced new coverage / reached a sink.
 *   3. Frontier boost (FOX): bonus for seeds on basic blocks with unexplored
 *      outgoing edges. Wired but fed 0 by the current caller (see dispatch_mutator.c);
 *      kept as a live term so re-wiring it needs no scheduler change.
 *   4. State-transition-novelty boost : bonus for seeds
 *      whose endpoint is itself a STATE-ESTABLISHING setter (ROLE_SETTER in the L2
 *      grammar) -- i.e. a seed that can head a Set*->Get* sequence and unlock state
 *      a later request reads. This is a structural proxy, not a live read of the
 *      Layer-4 SINK_TUPLE trace bitmap: AFL++'s custom-mutator hooks
 *      (afl_custom_queue_get/fuzz_count/queue_new_entry) do not hand the mutator the
 *      post-exec trace map, so there is no cheap way to count "how many NEW
 *      SINK_TUPLE buckets did this exact exec hit" from inside this API without
 *      extra shared-memory plumbing. The proxy is honest about what it is: it still
 *      directly implements "reward inputs that create a new authenticated state" by
 *      biasing energy toward the seeds that DO the creating.
 *
 * composite score = theta * (1 + WD*Dnorm + WF*Fnorm + WS*Snorm)
 *   theta   : Thompson sample (selection) / posterior mean (energy)
 *   Dnorm   : directedness normalized across live seeds
 *   Fnorm   : frontier normalized across live seeds
 *   Snorm   : state-novelty normalized across live seeds
 *
 * Self-contained C; the AFL++ glue (afl_custom_queue_get / fuzz_count + a ~3-line
 * coverage-feedback patch) calls this API. See README.
 */
#ifndef COMPOSITE_SCHED_H
#define COMPOSITE_SCHED_H
#include <stdint.h>

typedef struct sched sched_t;

sched_t *sched_init(uint32_t seed);                 /* empty scheduler */
int      sched_load_sinks(sched_t *, const char *sinks_json);  /* -> #targets loaded */
void     sched_free(sched_t *);

/* programmatic sink creation (used by tests / custom targets); returns sink id */
int      sched_add_sink(sched_t *, int handler_distance, int cmd_exec);

/* register a seed; returns seed id (index) */
int      sched_add_seed(sched_t *, const char *name);

/* coverage feedback after fuzzing seed sid.
 *   new_cov       : did it find new coverage/path (bandit reward)
 *   near_sink_ids : sinks this seed is making progress toward (it executed a
 *                   function at `near_dists[k]` call-graph hops from sink k)
 *   frontier_cnt  : # frontier branches the seed sits on
 *   state_nov_cnt : state-transition-novelty signal for this seed (see signal 4
 *                   above) -- 1 if this seed is state-establishing, else 0          */
void     sched_update(sched_t *, int sid, int new_cov,
                      const int *near_sink_ids, const int *near_dists, int n_near,
                      int frontier_cnt, int state_nov_cnt);

/* mark a sink globally reached -> dynamic re-ranking (it stops contributing). */
void     sched_mark_sink_reached(sched_t *, int sink_id);

double   sched_score_mean(sched_t *, int sid);  /* deterministic (posterior mean) */
double   sched_score_sample(sched_t *, int sid);/* Thompson-sampled (stochastic)  */
int      sched_select(sched_t *);               /* argmax sampled score -> sid    */
int      sched_energy(sched_t *, int sid, int base); /* base scaled by mean score */

int      sched_num_sinks(sched_t *);
int      sched_num_unreached_sinks(sched_t *);
int      sched_num_seeds(sched_t *);

#endif
