# nvram adapter, sourced by run.sh (ADAPTER=nvram, or ADAPTER=nvram in target.env).
# Only the differences from the default pipeline live here. See harness/adapters/nvram/README.md.

# detect: harness/web_harness/detect_target.py ran first (PROFILE=generic); add port + factory login
adapter_detect() {
  fb python3 -I harness/adapters/nvram/detect.py "$R" "$C/0_unpack/target.env" 2>&1 | tee -a "$O/0_unpack/detect.log"
  return "${PIPESTATUS[0]}"
}
# harness: arm only the port-80 listener (httpd also opens https), Basic auth for auth-intent requests
adapter_harness_flags() {
  echo "HARNESS_ONE_LISTENER=1 HARNESS_PORT=${HTTP_PORT:-80}${BASIC_AUTH:+ HARNESS_BASIC_AUTH=$BASIC_AUTH}${KEEP_FILES:+ HARNESS_KEEP_FILES=$KEEP_FILES}"
}
# engine (baseline and dispatch alike, fair): fork server at httpd's accept(), after start-up
adapter_engine_env() { [ -n "${ENTRYPOINT:-}" ] && echo " AFL_ENTRYPOINT=$ENTRYPOINT"; return 0; }
# layer2: routes from the web forms and httpd's *.cgi names
adapter_layer2() {
  fb sh -c "cd /work && python3 -I harness/adapters/nvram/routes.py $R $L2/routes.json && python3 -I engine/static_analysis/add_routes.py $L2 $L2/routes.json" \
    2>&1 | tee -a "$O/1_static/layer2.log" | tail -n 2
}
# layer3: each seed also as an auth-intent copy (Cookie line; the harness swaps it for Basic auth)
adapter_layer3() {
  local s
  for s in "$O"/2_mutator/seeds/seed_*.raw; do
    [ -f "$s" ] || continue
    case $s in *_auth.raw) continue ;; esac
    { head -n 1 "$s"; printf 'Cookie: password=adminyxt1qw\r\n'; tail -n +2 "$s"; } > "${s%.raw}_auth.raw"
  done
  echo "seeds with auth copies: $(ls "$O/2_mutator/seeds" | wc -l) files"
}
# rctriage: routes from httpd's handler table (engine/static_analysis/handler_table.py: "x.cgi" -> function pairs in .data),
# nvram config API (model.so nvram_get/acosNvramConfig_get/_set), factory nvram defaults (detect wrote them)
adapter_rctriage() {
  RCT_MODEL_API=nvram; RCT_MODEL_CFG=${DEFAULTS_FILE:-}; RCT_ROUTE_PREFIX=/
  fb python3 -I engine/static_analysis/handler_table.py "$R$TARGET" "$RT/routes.tsv" > "$O/7_rootcause/routes.log" 2>&1 || true
}
