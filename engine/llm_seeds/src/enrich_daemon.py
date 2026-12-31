#!/usr/bin/env python3
"""
enrich_daemon.py - OFF-LOOP LLM enrichment daemon for UNIFIRM.

End-to-end pipeline:
  1. Establish the live-corpus coverage bar: run every seed in the live corpus
     through the REAL harness (qemu-arm-static + libharness.so + grad hook) and
     accumulate edges / handlers / sinks  (cov.py).
  2. Pick stalled / under-covered handlers (not reached by the live corpus),
     ranked by dangerous-sink reachability.
  3. Per handler: build a prompt from its disasm + params + NVRAM keys + static
     compare constants + stalled-corpus cluster (static_intel.py, prompts.py),
     call the REAL local model (llm_client.py -> llama.cpp + Qwen2.5-0.5B),
     parse its JSON, synthesize request(s) (synth.py).
  4. Validate each candidate through the REAL harness. ACCEPT only if it adds >=1
     new edge over the whole live corpus OR reaches a new handler/sink. Each
     acceptance is folded into the bar (raises it for the next candidate).
  5. Accepted seeds -> engine/llm_seeds/out/accepted/ ; everything logged.

The mutator/engine never calls the model: this runs entirely off-loop.
"""
import os, sys, json, time, hashlib, glob

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cov, static_intel, prompts, synth
from llm_client import LLM

EXT  = os.path.dirname(HERE)
ROOT = os.path.dirname(os.path.dirname(EXT))
GRAMMAR = os.environ.get("GRAMMAR", os.path.join(ROOT, "engine", "static_analysis", "out", "grammar.json"))
SINKS   = os.environ.get("SINKS",   os.path.join(ROOT, "engine", "static_analysis", "out", "sinks.json"))
HTTPD   = os.environ.get("HTTPD",   os.path.join(os.environ.get("ROOTFS", os.path.join(ROOT, "rootfs")), "bin", "httpd"))
LIVE_CORPUS = os.environ.get("LIVE_CORPUS", os.path.join(ROOT, "engine", "mutator", "seeds"))
OUTD        = os.environ.get("LLM_OUT", os.path.join(EXT, "out"))    # run.sh: 2_mutator/llm
ACCEPT_DIR  = os.path.join(OUTD, "accepted")
LOG_DIR     = os.path.join(OUTD, "logs")
os.makedirs(ACCEPT_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)

MAX_HANDLERS = int(os.environ.get("MAX_HANDLERS", "15"))
LOGF = open(os.path.join(LOG_DIR, "run_%d.log" % int(time.time())), "w")


def log(*a):
    line = " ".join(str(x) for x in a)
    print(line, flush=True)
    LOGF.write(line + "\n"); LOGF.flush()


def corpus_coverage(seed_paths, handlers, sinks):
    """Cumulative edges + reached handler/sink sets over a list of seeds."""
    edges = set(); hset = set(); sset = set()
    for sp in seed_paths:
        try:
            req = open(sp, "rb").read()
        except OSError:
            continue
        blocks, rc = cov.run_trace(req)
        e = cov.edges_of(blocks)
        edges |= e
        bs = set(blocks)
        hset |= cov.reached_handlers(bs, handlers)
        for s in cov.reached_sinks(bs, sinks):
            sset.add(s["addr"])
    return edges, hset, sset


def eval_candidate(blob, handlers, sinks):
    blocks, rc = cov.run_trace(blob)
    e = cov.edges_of(blocks)
    bs = set(blocks)
    h = cov.reached_handlers(bs, handlers)
    sk = {s["addr"]: s for s in cov.reached_sinks(bs, sinks)}
    return {"edges": e, "handlers": h, "sinks": sk, "rc": rc, "nblocks": len(bs)}


def main():
    grammar = json.load(open(GRAMMAR))
    sinks = cov.load_sinks(SINKS)
    sinks_raw = json.load(open(SINKS))
    handlers = cov.load_handlers(GRAMMAR)
    url_map = {ep: v.get("url") for ep, v in grammar.items() if v.get("url")}
    image = static_intel.HttpdImage(HTTPD)

    log("=" * 72)
    log("UNIFIRM off-loop LLM enrichment daemon")
    log("harness :", cov.TARGET, "(qemu-arm-static, INST_RANGES scoped)")

    llm = LLM(temp=float(os.environ.get("LLM_TEMP", "0.5")),
              n_predict=int(os.environ.get("LLM_NPRED", "360")))
    log("model   :", llm.name())
    log("=" * 72)

    # ---- 1. live-corpus coverage bar -------------------------------------
    live = sorted(glob.glob(os.path.join(LIVE_CORPUS, "*")))
    live += sorted(glob.glob(os.path.join(ACCEPT_DIR, "*")))  # include prior accepts
    log(f"[bar] measuring live corpus: {len(live)} seeds through the real harness ...")
    t0 = time.time()
    base_edges, base_h, base_sinks = corpus_coverage(live, handlers, sinks)
    log(f"[bar] baseline: {len(base_edges)} edges, {len(base_h)} handlers reached, "
        f"{len(base_sinks)} sink callsites reached  ({time.time()-t0:.0f}s)")
    log(f"[bar] baseline handlers: {sorted(base_h) if base_h else '(none)'}")

    # ---- 2. pick stalled / under-covered handlers ------------------------
    goform = {ep: v for ep, v in grammar.items()
              if v.get("kind") == "goform" and v.get("handler_addr")}
    # rank: unreached handler, cmd-exec first, then by reachable sinks
    def rank_key(item):
        ep, v = item
        reached = v.get("handler") in base_h
        return (reached, not v.get("cmd_exec_reachable"), -int(v.get("reachable_sinks", 0)))
    ranked = sorted(goform.items(), key=rank_key)
    targets = ranked[:MAX_HANDLERS]
    log(f"[select] {len(targets)} under-covered handlers targeted "
        f"(of {len(goform)} goform); cum bar will rise per acceptance.\n")

    # ---- 3/4. generate -> validate -> accept -----------------------------
    cum_edges = set(base_edges); cum_h = set(base_h); cum_sinks = set(base_sinks)
    generated = 0; accepted = 0
    accept_records = []

    for ep, v in targets:
        ctx = static_intel.build_context(ep, grammar, sinks_raw, image)
        # stalled-corpus cluster summary: the existing seed(s) for this endpoint
        seed_file = os.path.join(LIVE_CORPUS, f"seed_{ep}.raw")
        cluster = "no authenticated seed reaches this handler; the baseline seed is "
        if os.path.exists(seed_file):
            body = open(seed_file, "rb").read().split(b"\r\n\r\n", 1)
            cluster += "unauthenticated (no Cookie) -> 302 redirect, handler never runs. "
            cluster += "Body: " + (body[1][:120].decode("latin1") if len(body) > 1 else "(empty)")
        else:
            cluster += "absent."
        prompt = prompts.build_prompt(ctx, cluster)

        t0 = time.time()
        raw = llm.complete(prompt)
        dt = time.time() - t0
        generated += 1
        cand = prompts.parse_reply(raw)
        log(f"--- [{generated}] {ep}  (handler {ctx['handler']} @ {ctx['handler_addr']}, "
            f"sinks={ctx['reachable_sinks']}, cmd_exec={ctx['cmd_exec_reachable']})")
        log(f"    model {dt:.1f}s raw[:200]: {raw[:200]!r}")
        if not cand:
            log("    parse: FAILED -> skip")
            continue
        log(f"    parsed: auth={cand.get('auth')} params={list((cand.get('params') or {}).keys())[:6]} "
            f"nvram={list((cand.get('nvram') or {}).keys())[:4]} seq={len(cand.get('sequence') or [])}")

        blob, meta = synth.synth_requests(cand, url_map, ep, ctx["url"])
        res = eval_candidate(blob, handlers, sinks)

        new_edges = res["edges"] - cum_edges
        new_h = res["handlers"] - cum_h
        new_sinks = set(res["sinks"].keys()) - cum_sinks

        verdict = "REJECT"
        if new_edges or new_h or new_sinks:
            verdict = "ACCEPT"
            accepted += 1
            # write accepted seed
            h = hashlib.sha1(blob).hexdigest()[:10]
            fname = f"llm_{ep}_{meta['auth']}_{h}.raw"
            fpath = os.path.join(ACCEPT_DIR, fname)
            open(fpath, "wb").write(blob)
            # fold into the bar (raise it)
            cum_edges |= res["edges"]; cum_h |= res["handlers"]
            cum_sinks |= set(res["sinks"].keys())
            newsink_desc = [f"{res['sinks'][a]['sink']}@{hex(a)}"
                            + ("(CMD)" if res['sinks'][a]['cmd_exec'] else "")
                            for a in list(new_sinks)[:6]]
            log(f"    ACCEPT -> {fname}")
            log(f"      +{len(new_edges)} new edges | +handlers {sorted(new_h) or '[]'} "
                f"| +{len(new_sinks)} new sinks {newsink_desc}")
            accept_records.append({
                "endpoint": ep, "file": fname, "auth": meta["auth"],
                "n_requests": meta["n_requests"], "rc": res["rc"],
                "new_edges": len(new_edges),
                "new_handlers": sorted(new_h),
                "new_sinks": newsink_desc,
                "raw_completion_head": raw[:160],
            })
        else:
            log(f"    REJECT (edges {len(res['edges'])}, no gain over bar of {len(cum_edges)})")

    # ---- 5. summary ------------------------------------------------------
    log("\n" + "=" * 72)
    log(f"PASS COMPLETE: generated={generated}  accepted={accepted}")
    log(f"final bar: {len(cum_edges)} edges (+{len(cum_edges)-len(base_edges)} over baseline), "
        f"{len(cum_h)} handlers (+{len(cum_h)-len(base_h)}), "
        f"{len(cum_sinks)} sinks (+{len(cum_sinks)-len(base_sinks)})")
    log(f"accepted seeds in: {ACCEPT_DIR}")
    summ = {
        "model": llm.name(),
        "baseline_edges": len(base_edges), "baseline_handlers": sorted(base_h),
        "baseline_sinks": len(base_sinks),
        "generated": generated, "accepted": accepted,
        "final_edges": len(cum_edges), "final_handlers": len(cum_h),
        "final_sinks": len(cum_sinks),
        "accepts": accept_records,
    }
    json.dump(summ, open(os.path.join(OUTD, "summary.json"), "w"), indent=1)
    log("summary.json written.")
    return summ


if __name__ == "__main__":
    main()
