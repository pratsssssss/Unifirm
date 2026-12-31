#!/usr/bin/env bash
# build-afl-qemu.sh <runner family> <new output directory>
# Builds one AFL++ v4.32c QEMU user-mode runner for a MIPS32 runner family (mips32le = qemu target mipsel,
# mips32be = qemu target mips) in its own new directory, and writes saptang-architecture.json next to it:
# family, endianness, QEMU CPU target, pinned AFL++/QemuAFL commits, the profile ids it may run, and the runner's
# SHA256 (fuzz.py and the pipeline's arch stage recompute and check it before every campaign).
#
#   harness/architecture/build-afl-qemu.sh mips32le /afl-mipsel
#   harness/architecture/build-afl-qemu.sh mips32be /afl-mips
#
# A profile id from profiles.json is accepted in place of the family (the family is taken from the profile).
# SAPTANG_AFL_SOURCE=<AFL++ v4.32c checkout with qemu_mode/qemuafl> copies that checkout instead of cloning
# (needed offline). Both backends name their runner afl-qemu-trace, so every family needs its own directory.
set -euo pipefail
usage() { echo "usage: $0 {mips32le|mips32be|<mips32 profile id>} NEW_OUTPUT_DIRECTORY" >&2; exit 2; }
[ "$#" -eq 2 ] || usage
wanted=$1
requested_dest=$2
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
profile_file="$repo_root/harness/architecture/profiles.json"
profile_data=$(python3 - "$profile_file" "$wanted" <<'PY'
import json,sys
profiles=[p for p in json.load(open(sys.argv[1],encoding="utf-8"))["profiles"] if not p.get("recognition_only")]
want=sys.argv[2]
fam=[p for p in profiles if p.get("runner_family")==want]
if not fam:
    fam=[p for p in profiles if p.get("id")==want]
if not fam or not fam[0].get("runner_family","").startswith("mips32"):
    raise SystemExit(2)
targets={p["qemu_cpu_target"] for p in profiles if p.get("runner_family")==fam[0]["runner_family"]}
if len(targets)!=1:
    raise SystemExit(2)
print(fam[0]["runner_family"]+"|"+targets.pop())
PY
) || usage
runner_family=${profile_data%%|*}
cpu_target=${profile_data#*|}
dest=$(realpath -m -- "$requested_dest")
case "$dest/" in "$repo_root/"*) echo "refusing output inside the code folder: $dest" >&2; exit 2 ;; esac
[ ! -e "$dest" ] || { echo "output path already exists: $dest" >&2; exit 2; }
for tool in git make gcc meson ninja python3 pkg-config; do command -v "$tool" >/dev/null || { echo "missing native build tool: $tool" >&2; exit 2; }; done
mkdir -p "$(dirname "$dest")"
mkdir "$dest"
source_dir="$dest"
expected_afl=c340a022e2546488c15f85593d0f37e30eeaab3a
if [ -n "${SAPTANG_AFL_SOURCE:-}" ]; then
  source_root=$(realpath -- "${SAPTANG_AFL_SOURCE}")
  case "$source_root/" in "$repo_root/"*) echo "refusing source inside the code folder: $source_root" >&2; exit 2 ;; esac
  [ -d "$source_root/.git" ] && [ -d "$source_root/qemu_mode" ] || {
    echo "SAPTANG_AFL_SOURCE must be an AFL++ git checkout" >&2; exit 2;
  }
  [ "$(git -C "$source_root" rev-parse HEAD)" = "$expected_afl" ] || {
    echo "SAPTANG_AFL_SOURCE has an unexpected AFL++ revision" >&2; exit 2;
  }
  rmdir "$dest"; cp -a -- "$source_root" "$dest"
else
  rmdir "$dest"; git clone --depth 1 --branch v4.32c https://github.com/AFLplusplus/AFLplusplus.git "$dest"
fi
actual_afl=$(git -C "$source_dir" rev-parse HEAD)
[ "$actual_afl" = "$expected_afl" ] || { echo "unexpected AFL++ commit: $actual_afl" >&2; exit 1; }
actual_qemu=$(cat "$source_dir/qemu_mode/QEMUAFL_VERSION")
[ "$actual_qemu" = ef1cd9a8cb ] || { echo "unexpected QEMUAFL_VERSION: $actual_qemu" >&2; exit 1; }
make -C "$source_dir" -j"$(nproc)" NO_NYX=1 afl-fuzz afl-showmap afl-tmin
(
  cd "$source_dir/qemu_mode"
  CPU_TARGET="$cpu_target" NO_PYTHON=1 ./build_qemu_support.sh
)
qemu_commit=$(git -C "$source_dir/qemu_mode/qemuafl" rev-parse HEAD)
qemu_prefix=$(printf "%s" "$qemu_commit" | cut -c1-10)
[ "$qemu_prefix" = "$actual_qemu" ] || { echo "QEMU AFL checkout mismatch: $qemu_commit" >&2; exit 1; }
[ -x "$source_dir/afl-fuzz" ] && [ -x "$source_dir/afl-showmap" ] && [ -x "$source_dir/afl-qemu-trace" ]
python3 - "$source_dir/saptang-architecture.json" "$profile_file" "$runner_family" "$cpu_target" "$qemu_commit" "$source_dir/afl-qemu-trace" "$actual_afl" <<'PY'
import hashlib,json,sys
manifest_path,profiles_path,family,cpu_target,qemu_commit,runner_path,afl_commit=sys.argv[1:]
profiles=json.loads(open(profiles_path,encoding="utf-8").read())["profiles"]
selected=[p for p in profiles if p.get("runner_family")==family and not p.get("recognition_only")]
if not selected:
    raise SystemExit("runner family has no executable capability profiles")
capabilities={p["id"]:p.get("runner_manifest") for p in selected}
manifest={"schema_version":3,"runner_family":family,"profile_ids":sorted(capabilities),
          "profile_capabilities":capabilities,"architecture":"mips","elf_class":32,
          "endianness":"little" if family=="mips32le" else "big",
          "qemu_cpu_target":cpu_target,"afl_commit":afl_commit,"qemuafl_commit":qemu_commit,
          "runner_file":"afl-qemu-trace",
          "runner_sha256":hashlib.sha256(open(runner_path,"rb").read()).hexdigest()}
with open(manifest_path,"w",encoding="utf-8") as stream:
    json.dump(manifest,stream,indent=2,sort_keys=True)
    stream.write("\n")
PY
echo "runner_family=$runner_family"
echo "cpu_target=$cpu_target"
echo "afl_commit=$actual_afl"
echo "qemuafl_commit=$qemu_commit"
echo "runner=$source_dir/afl-qemu-trace"
echo "manifest=$source_dir/saptang-architecture.json"
