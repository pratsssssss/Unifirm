# Layer 2b results (AC15 V15.03.05.18, 2026-12-06)

Coverage = share of httpd code (layer2 function bytes, 815,276 B) that ran when every input was replayed once under
cov.so (`cov/cover.sh`). Raw data: `test/l2b/` (seeds, campaigns, .cov, measure.log, compare.md).

## Seeds only (no fuzzing)
| seed set | inputs | httpd code | handlers /181 | sinks /1601 | cmd sinks /176 |
|---|---|---|---|---|---|
| layer3 seeds run.sh writes today (no Cookie) | 264 | 10.15% | 18 | 84 | 3 |
| real routes + Cookie, empty body | 180 | 27.89% | 169 | 352 | 38 |
| real routes + Cookie + real fields (1 per route) | 180 | 29.37% | 169 | 396 | 41 |
| full layer2b seeds (+ enum variant, GET pages) | 252 | 31.69% | 171 | 432 | 47 |
| real routes + fields, NO Cookie | 180 | 6.71% | 10 | 54 | 2 |

## Fuzzing, 3 runs per arm, 30 min, 2 cores each, persistent mode, same engine
`ab.sh`; arm A = run folder test/p10_persist (grammar/dict/seeds of today's run.sh), arm B = + layer2b. Six runs at
once on 12 of 16 cores (execs/s is lower than a run alone: same for both arms).

| metric | A median (runs) | B median (runs) | B/A |
|---|---|---|---|
| httpd code | 16.51% (16.66, 15.94, 16.51) | 37.24% (37.09, 37.24, 37.53) | 2.26× |
| code reachable from route handlers | 18.58% | 49.42% | 2.66× |
| route handlers entered /181 | 51 (52, 50, 51) | 171 (171, 171, 171) | 3.35× |
| sink call sites reached /1601 | 183 (188, 179, 183) | 563 (561, 563, 582) | 3.08× |
| command-exec sinks reached /176 | 22 (22, 24, 19) | 66 (66, 67, 66) | 3.00× |
| libcommon code | 1.93% | 6.56% | 3.40× |
| libCfm code | 2.01% | 2.01% | 1.00× (harness stubs GetValue/SetValue) |
| edges_found (AFL) | 8,240 | 16,149 | 1.96× |
| execs/s (2 instances) | 416 (503, 321, 416) | 627 (479, 641, 627) | 1.50× |
| saved crashes (raw, not deduplicated) | 359 | 403 | 1.12× |

Every B run is above every A run on every coverage metric (A12 = 1.00; exact Mann-Whitney two-sided p = 0.10, the
smallest value possible with 3 + 3 runs). Fuzzing adds +6.4 pp (A: 10.2 → 16.5) and +5.6 pp (B: 31.7 → 37.2) on top
of the seeds.
