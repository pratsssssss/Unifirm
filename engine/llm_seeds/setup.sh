#!/usr/bin/env bash
# One-time setup for the optional llm stage (run.sh LLM=1): the local model and llama.cpp's command-line tool.
# Neither is kept in the repo (about 0.5 GB). Runs on the host or inside unifirm (needs curl + python3).
#
#   bash engine/llm_seeds/setup.sh
#
#   model/qwen2.5-0.5b-instruct-q4_k_m.gguf     Qwen2.5-0.5B-Instruct, Q4_K_M (Hugging Face, Qwen/Qwen2.5-0.5B-Instruct-GGUF)
#   tools/llama.cpp/build/bin/llama-cli         llama.cpp prebuilt CPU Ubuntu x64 build (GitHub ggml-org/llama.cpp);
#                                               with LLAMA_BUILD=1 and cmake on PATH it is built from source instead
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p model tools
M=model/qwen2.5-0.5b-instruct-q4_k_m.gguf
if [ ! -s "$M" ]; then
  echo "downloading $M"
  curl -fL --retry 3 -o "$M.part" \
    "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/main/qwen2.5-0.5b-instruct-q4_k_m.gguf"
  mv "$M.part" "$M"
fi
B=tools/llama.cpp/build/bin
if [ ! -x "$B/llama-cli" ]; then
  if [ "${LLAMA_BUILD:-0}" = 1 ]; then
    git clone --depth 1 https://github.com/ggml-org/llama.cpp tools/llama.cpp
    (cd tools/llama.cpp && cmake -B build -DLLAMA_CURL=OFF && cmake --build build -j --target llama-cli)
  else
    # "latest" can be a release without binaries, so take the newest build release that has the CPU Ubuntu x64
    # archive (llama-bNNNN-bin-ubuntu-x64.tar.gz; older builds used .zip)
    url=$(curl -fsSL "https://api.github.com/repos/ggml-org/llama.cpp/releases?per_page=20" \
      | python3 -c 'import json,re,sys
for r in json.load(sys.stdin):
    a=[x["browser_download_url"] for x in r["assets"] if re.fullmatch(r"llama-b\d+-bin-ubuntu-x64\.(tar\.gz|zip)", x["name"])]
    if a: print(a[0]); break')
    [ -n "$url" ] || { echo "no llama-*-bin-ubuntu-x64 archive in the last 20 llama.cpp releases" >&2; exit 2; }
    echo "downloading $url"
    curl -fL --retry 3 -o tools/llama.pkg "$url"
    rm -rf tools/llama_unz; mkdir -p tools/llama_unz "$B"
    python3 -c 'import sys,tarfile,zipfile
p,d=sys.argv[1],sys.argv[2]
(zipfile.ZipFile(p).extractall(d) if zipfile.is_zipfile(p) else tarfile.open(p).extractall(d))' tools/llama.pkg tools/llama_unz
    cli=$(find tools/llama_unz -name llama-cli -type f | head -n 1)
    [ -n "$cli" ] || { echo "no llama-cli in $url" >&2; exit 2; }
    cp -a "$(dirname "$cli")"/. "$B"/; chmod +x "$B"/llama-* 2>/dev/null || true
    rm -rf tools/llama.pkg tools/llama_unz
  fi
fi
"$B/llama-cli" --version 2>&1 | head -n 2 || true
echo "ready: $M, $B/llama-cli"
