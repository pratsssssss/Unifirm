# stage: result  (sourced by run.sh inside the stage loop; relies on run.sh's env)
# shellcheck shell=bash

      say "result: findings/ and metrics/ in $OUT"
      RES=$OUT; WRES=$O/9_web          # WRES: the web findings as drafted here; finalize.py makes the final folders
      rm -rf "$RES/findings" "$RES/findings.csv" "$RES/rootcause" "$RES/nonnet" "$RES/constraints_declaration.md" "$RES/README.txt" "$RES/REPORT.md" "$WRES"
      find "$MET" -mindepth 1 ! -name stage_times.csv ! -name summary.txt ! -name real_coverage.json ! -name unsupported_stages.csv -delete
      cp "$O/0_unpack/arch.json" "$MET/arch.json" 2>/dev/null || true
      cp "$O/0_unpack/firmware.json" "$MET/firmware_format.json" 2>/dev/null || true
      budget=$(cat "$O/5_dispatch/budget_secs.txt" 2>/dev/null || cat "$O/4_baseline/budget_secs.txt" 2>/dev/null || echo "$SECS")
      { echo "firmware=$FW"
        echo "sha256=$(sha256sum "$FW" | cut -d' ' -f1)"
        echo "fuzz_budget_secs=$budget (engine: 60 s stability check + budget; baseline: budget + 60 s)"
        echo "cores_per_campaign=$CORES"
        echo "cpuset=${CPUSET:-any}"
        echo "baseline=$(cat "$O/4_baseline/baseline_mode.txt" 2>/dev/null || echo "not run (add the baseline tag)")"
        echo "state_gate=$(cat "$O/5_dispatch/state_gate.txt" 2>/dev/null || echo no)"
        echo "stateful_seeds=$(ls "$O/2_mutator/stateful/seeds" 2>/dev/null | wc -l)"
        echo "rctriage_findings=$(ls -d "$O"/7_rootcause/findings/F*/ 2>/dev/null | wc -l)"
        echo "stages=$(echo $STAGES)"
        echo "arch=${ARCH_FAMILY:-unknown} profile=${ARCH_PROFILE:-} abi=${ARCH_ABI:-} mips16=${ARCH_MIPS16:-n/a} qemu=${QEMU_USER:-} runner=${ARCH_AFL:-}"
        echo "unsupported_stages=${ARCH_UNSUPPORTED:-none}"
        echo "firmware_format=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["container_chain"])' "$O/0_unpack/firmware.json" 2>/dev/null || echo unknown)"
        echo "rootfs_from=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["container_format"])' "$O/0_unpack/extract.json" 2>/dev/null || echo "legacy SquashFS carve")"
        echo "run=$RUN"
        echo "made=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "code_folder=$P"
      } > "$MET/run_info.txt"
      bash extraction/declare_hardware.sh "$MET/hardware.json" >/dev/null 2>&1 || true

      i=0; n121=0; n78=0
      if [ -f "$O/0_unpack/target.env" ] && [ -d "$O/6_triage" ]; then
      need_target
      # how to start the web server under the harness (finalize.py replays and writes repro.sh from this)
      { printf 'ROOTFS=%s\nTARGET=%s\nGUEST_LIBDL=%s\nTARGET_ARGS=%s\nHOST_DIRS=%s\nPROFILE=%s\n' "$R" "$TARGET" "$GUEST_LIBDL" "$TARGET_ARGS" "${HOST_DIRS:-}" "$PROFILE"
        printf 'HARNESS_ENV=%s\n' "$(harness_env)"
      } > "$O/replay.env"
      # web findings, first draft (finalize.py turns them into the final folders): one folder each, + findings.csv
      mkdir -p "$WRES/findings"
      echo "id,family,cwe,endpoint,param,method,login_needed,reproduced,faulting_pc,pc_bytes_from_input,crashes_in_group,found_by" > "$WRES/findings.csv"
      # which handlers store each config key (triage/reporting/stored_by.py, static), for the "stored by:" line
      fb python3 -I triage/reporting/stored_by.py "$R" $MODULES > "$O/6_triage/stored_by.tsv" 2>/dev/null || true
      # root cause of each finding's input from the rctriage stage, if it ran (triage/reporting/rootcause_link.py)
      fb python3 -I triage/reporting/rootcause_link.py "$C" > "$O/6_triage/rootcause.tsv" 2>/dev/null || true
      for fd in "$O"/6_triage/findings/*/; do
        [ -f "$fd/repro.txt" ] || continue
        i=$((i + 1)); id=$(printf 'F%02d' "$i")
        kv() { sed -n "s/^$1=//p" "$fd/repro.txt" | head -1 | tr -d '\r\n' || true; }
        csvf() { printf '%s' "$1" | tr ',"' '__'; }   # fuzzed names must not shift CSV columns
        ep=$(kv endpoint); prm=$(kv param); fam=$(kv family); cwe=$(kv cwe); pc=$(kv faulting_pc); nc=$(kv crashes_in_group)
        [ "$prm" = None ] && prm=-
        head=$(tr -d '\000\r' < "$fd/input.raw" | sed '/^$/q' || true)   # sed quits early: tr may get SIGPIPE
        method=$(printf '%s\n' "$head" | head -1 | cut -d' ' -f1 || true)
        if printf '%s\n' "$head" | grep -qi '^cookie:'; then login=yes; else login=no; fi
        rep=$(awk -v ep="$ep" -v p="$prm" '$4==ep && $5==p {print $7; exit}' "$O/6_triage/triage.log")
        # faulting PC made of input bytes? (0x38373932 = "8792" or "2978", checked in both byte orders)
        pcin=n/a
        if [[ "$pc" =~ ^0x[0-9a-fA-F]{8}$ ]] && ! [[ "${pc:2}" =~ ^(..)*(00|0[aA]) ]]; then
          pcin=no
          for b in "${pc:2:2}${pc:4:2}${pc:6:2}${pc:8:2}" "${pc:8:2}${pc:6:2}${pc:4:2}${pc:2:2}"; do
            grep -qaF -- "$(printf '%b' "$(printf '%s' "$b" | sed 's/../\\x&/g')")" "$fd/input.raw" && pcin=yes
          done
        fi
        by=""
        for e in 4_baseline 5_dispatch; do
          for f in "$O/$e"/*/crashes/id:*; do [ -f "$f" ] && cmp -s "$f" "$fd/input.raw" && { by="$by${by:++}${e#*_}"; break; }; done
        done
        case $cwe in CWE-121) n121=$((n121 + 1)) ;; CWE-78) n78=$((n78 + 1)) ;; esac
        sb=$(awk -F'\t' -v k="$prm" '$1==k {print $2; exit}' "$O/6_triage/stored_by.tsv" 2>/dev/null || true)
        if [ "$prm" = - ]; then stored="-"
        elif [ -n "$sb" ]; then stored="$(echo "$sb" | sed 's/,/, /g') (store '$prm'; check that the stored value comes from a request)"
        else stored="none found (the value must already be in config; no handler that stores '$prm' was found)"; fi

        rcl=$(awk -F'\t' -v k="$(basename "$fd")" '$1==k {print $2; exit}' "$O/6_triage/rootcause.tsv" 2>/dev/null || true)
        out=$WRES/findings/${id}_$(basename "$fd"); mkdir -p "$out"
        cp "$fd/input.raw" "$out/input.raw"
        if [ "$login" = yes ] && [ "$PROFILE" = goahead ]; then
          reach="The request carries a session cookie. The harness logs in first (POST /login/Auth, admin/admin) and then sends it, so an attacker needs a valid login (post-auth)."
        else
          reach="The request has no cookie and the harness sends it without logging in, so no login is needed (pre-auth)."
        fi
        case $fam in
          B*) ctype="SIGSEGV from a stack buffer overflow: an over-long value of '$prm' overwrote saved data on the stack." ;;
          A*) ctype="Shell command injection: a shell character in '$prm' reached system()/popen()/doSystemCmd(). The harness oracle turns this into SIGSEGV; the real router would run the command." ;;
          *)  ctype="$fam" ;;
        esac
        cat > "$out/finding.txt" <<EOF
id:              $id
firmware:        $NAME
endpoint:        $method $ep
parameter:       $prm
classification:  $cwe ($fam)
crash type:      $ctype
faulting PC:     $pc   (PC bytes found in the input: $pcin)
reproduced:      ${rep:-?} (replayed twice by harness/web_harness/triage_crashes.py)
crashes merged:  $nc raw crash files had the same endpoint and parameter
found by:        ${by:-?}
stored by:       $stored
${rcl:+root cause:      $rcl
}reachability:    Any client that can reach the router's web server (LAN side, port 80) can send
                 this HTTP request to $ep. $reach
files:           input.raw = the exact bytes sent to $(basename "$TARGET"); repro.sh = replays it (expect exit 139)
EOF
        echo "$id,$fam,$cwe,$(csvf "$ep"),$(csvf "$prm"),$(csvf "$method"),$login,${rep:-?},$pc,$pcin,$nc,${by:-?}" >> "$WRES/findings.csv"
      done

      # CWE + CVSS 3.1, reachability certificate, disclosure report + CSAF 2.0 per finding (triage/reporting/)
      fb env TARGET="$TARGET" RESULT_DIR="$WRES" METRICS_DIR="$MET" FW_NAME="$NAME" \
        python3 -I triage/reporting/make_reports.py "$C" 2>&1 | tee "$O/6_triage/reportings.log" | tail -n 12
      rm -f "$WRES/constraints_declaration.md"
      fi
      # the final folders: minimal input, repro script, CWE, affected function, auth, prior art; engine.csv + coverage
      fb env FINALIZE_JOBS="$CORES" python3 -I triage/reporting/finalize.py --out "$OUT" --fw "$FW" --secs "$SECS" --code /work --image "$UNIFIRM_IMAGE" 2>&1 | tee "$MET/finalize.log"
      i=$(( $(wc -l < "$OUT/findings.csv") - 1 ))

      cat > "$RES/README.txt" <<EOF
Output of one run.sh run on $NAME ($CORES cores). Start with REPORT.md: the combined result (counts, CWE classes,
root causes, every finding, fuzzing numbers, folder structure). Findings first, numbers second.

REPORT.md           the combined report, made from the files below (triage/reporting/run_report.py)

findings.csv        one line per finding: target, CWE, auth (pre/post/n-a), prior art (known/none), PoC size, ...
findings/<id>_<target>_<where>/
    poc.raw         the minimal reproducing input, raw bytes
    repro.sh        replays poc.raw against the firmware's own binary; prints REPRODUCED. Inside the image it runs directly;
                    from a host it starts the image itself (docker, no network).
    finding.txt     CWE and crash type, affected binary and function, reachability note (pre-auth / post-auth / physical),
                    prior-art check, how it was found
    crash_input.raw the input the fuzzer saved (before minimization)
    extra/          longer reports: report.md (disclosure draft), finding.json, reach.json, csaf.json, root-cause report
metrics/            run_info.txt (firmware sha256, budget, cores, stages, date), stage_times.csv, summary.txt,
                    engine.csv (per target and mode: execs/s, edges, crashes, findings, first crash, edges per CPU-second,
                    findings per core-hour), coverage_<target>_<mode>_<instance>.csv (edges over time, AFL plot_data),
                    hardware.json, finalize.log, row.csv
rootcause/          summary of the root-cause triage of the web findings
work/               working files of every stage (0_unpack ... 9_web); the repro scripts read work/0_unpack/rootfs
EOF

      # REPORT.md: one combined report of this folder (counts, CWE classes, root causes, findings, numbers, folder structure)
      fb python3 -I triage/reporting/run_report.py "$OUT" || echo "run_report: failed (findings are unaffected)" >&2

      # one line for the table across all runs
      read -r _ _ bex _ bed _ bcr <<< "$(stats_of 4_baseline)"
      read -r _ _ dex _ ded _ dcr <<< "$(stats_of 5_dispatch)"
      echo "$NAME,$CORES,$budget,$bex,$bed,$bcr,$(groups_of "$O/6_triage/by_engine/4_baseline.log"),$dex,$ded,$dcr,$(groups_of "$O/6_triage/by_engine/5_dispatch.log"),$i,$n121,$n78,$ONAME,$( [ -f "$O/4_baseline/baseline_mode.txt" ] && tr ',' ';' < "$O/4_baseline/baseline_mode.txt" || echo none)" > "$MET/row.csv"
      # tables: this run folder (RESULTS.csv) and every run folder (ALL_RESULTS.csv), first column = run folder
      hdr="run,firmware,cores,budget_secs,baseline_execs,baseline_edges,baseline_crashes,baseline_groups,engine_execs,engine_edges,engine_crashes,engine_groups,findings,cwe121,cwe78,folder,baseline"
      table() {  # table <row.csv files...>: rows from before baseline modes (15 columns) were made with the fair baseline
        local f; echo "$hdr"
        for f in "$@"; do [ -f "$f" ] || continue
          awk -F, -v r="$(basename "$(dirname "$(dirname "$(dirname "$f")")")")" '{print r "," $0 (NF == 15 ? ",fair" : "")}' "$f"
        done; }
      tmp=$(mktemp "$T/.all.XXXXXX"); table "$T/$RUN"/*/metrics/row.csv > "$tmp"; mv "$tmp" "$T/$RUN/RESULTS.csv"
      tmp=$(mktemp "$T/.all.XXXXXX"); table "$T"/*/*/RESULT/row.csv "$T"/*/*/metrics/row.csv > "$tmp"; mv "$tmp" "$T/ALL_RESULTS.csv"
      # the final findings.csv (after finalize.py: merged by root cause, CWE from rctriage), not the draft counters above
      if [ -f "$RES/findings.csv" ]; then
        echo "findings: $(( $(wc -l < "$RES/findings.csv") - 1 )) ($(tail -n +2 "$RES/findings.csv" | cut -d, -f3 | sort | uniq -c | sort -rn | awk '{printf "%s%s %s", (NR>1?", ":""), $1, $2}')) -> $RES"
      else
        echo "findings: $i ($n121 CWE-121, $n78 CWE-78) -> $RES"
      fi
      echo "tables: $T/$RUN/RESULTS.csv (this run), $T/ALL_RESULTS.csv (all runs)" 
