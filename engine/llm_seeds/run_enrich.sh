#!/usr/bin/env bash
# OFF-LOOP LLM enrichment pass for UNIFIRM.
# Stands up the local model (llama.cpp + Qwen2.5-0.5B GGUF, both under tools/ and
# model/), measures the live corpus through the REAL harness, generates candidates
# with the model, validates them, and injects coverage-positive ones into
# out/accepted/.  Nothing here touches the fuzzer loop -- it is fully off-loop.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export ROOTFS="${ROOTFS:?set ROOTFS (run.sh llm stage does)}"
# keep per-run qemu trace files on tmpfs, deleted immediately after parse
export TMPDIR="${TMPDIR:-/tmp}"
export MAX_HANDLERS="${MAX_HANDLERS:-15}"
# never write .pyc into the read-only bundled engine/static_analysis/_pylibs (keeps existing folders pristine)
export PYTHONDONTWRITEBYTECODE=1
exec python3 -B -I "$HERE/src/enrich_daemon.py" "$@"
