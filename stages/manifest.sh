# stages/manifest.sh -- single source of truth for the stage pipeline.
# shellcheck shell=bash
#
# STAGE_ORDER        the fixed order stages run in; run.sh filters it by what a run wants.
# STAGE_WORKDIR[s]   the work/ subdirectory stage s owns, or "" if it writes no numbered
#                    folder of its own. This is the ONE place the numbered scheme lives:
#                    reorder or renumber here and run.sh + the logical-name view follow.
#                    run.sh exposes these under work/.by-name/<stage> (see link_stage_dirs),
#                    so consumers need not hard-code 5_dispatch(_bsp), 2_mutator/stateful, ...
STAGE_ORDER="unpack arch detect bootcheck static interfaces mutator sequences llm gradient nonnet baseline dispatch multinode coverage nonnet_wait netsvc netsvc_wait triage rootcause summary result patchdiff"

declare -A STAGE_WORKDIR=(
  [unpack]=0_unpack
  [arch]=0_unpack
  [detect]=0_unpack
  [bootcheck]=0_unpack
  [static]=1_static
  [interfaces]=1_static
  [mutator]=2_mutator
  [sequences]=2_mutator/stateful
  [llm]=2_mutator/llm
  [gradient]=3_gradient
  [nonnet]=8_nonnet
  [baseline]=4_baseline
  [dispatch]=5_dispatch
  [multinode]=5_dispatch_bsp
  [coverage]=
  [nonnet_wait]=
  [netsvc]=8_netsvc
  [netsvc_wait]=
  [triage]=6_triage
  [rootcause]=7_rootcause
  [summary]=
  [result]=9_web
  [patchdiff]=10_patchdiff
)
