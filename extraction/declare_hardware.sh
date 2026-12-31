#!/usr/bin/env bash
# declare_hardware.sh — capture the exact machine spec for throughput normalization.
# Records the hardware of the run (CPU model, cores, RAM).
# Run this ONCE on the machine you benchmark on. Commit the output with your results.
set -euo pipefail

out="${1:-results/hardware.json}"
mkdir -p "$(dirname "$out")"

cpu_model=$(lscpu 2>/dev/null | sed -n 's/^Model name:[[:space:]]*//p' | head -1)
sockets=$(lscpu 2>/dev/null | sed -n 's/^Socket(s):[[:space:]]*//p' | head -1)
cores_per_socket=$(lscpu 2>/dev/null | sed -n 's/^Core(s) per socket:[[:space:]]*//p' | head -1)
threads_per_core=$(lscpu 2>/dev/null | sed -n 's/^Thread(s) per core:[[:space:]]*//p' | head -1)
logical=$(nproc --all 2>/dev/null || echo 0)
: "${sockets:=1}"; : "${cores_per_socket:=0}"; : "${threads_per_core:=1}"
phys_cores=$(( sockets * cores_per_socket ))
[ "$phys_cores" -eq 0 ] && phys_cores="$logical"

mem_kb=$(sed -n 's/^MemTotal:[[:space:]]*\([0-9]*\).*/\1/p' /proc/meminfo)
mem_gb=$(awk "BEGIN{printf \"%.1f\", ${mem_kb:-0}/1048576}")
governor=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo "unknown")
kernel=$(uname -sr)
host_arch=$(uname -m)

cat > "$out" <<EOF
{
  "cpu_model": "${cpu_model:-unknown}",
  "sockets": ${sockets},
  "physical_cores": ${phys_cores},
  "logical_cpus": ${logical},
  "threads_per_core": ${threads_per_core},
  "ram_gb": ${mem_gb},
  "cpu_governor": "${governor}",
  "kernel": "${kernel}",
  "host_arch": "${host_arch}"
}
EOF

echo "[declare_hardware] wrote $out:"
cat "$out"

# Fairness warning: 'ondemand'/'powersave' governors make throughput non-deterministic.
if [ "$governor" != "performance" ] && [ "$governor" != "unknown" ]; then
  echo "[declare_hardware] WARNING: governor is '$governor', not 'performance'." >&2
  echo "  For stable execs/sec set: sudo cpupower frequency-set -g performance" >&2
fi
