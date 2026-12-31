# cgi adapter, sourced by run.sh (ADAPTER=cgi, or ADAPTER=cgi in target.env).
# Only the differences from the default pipeline live here. See harness/adapters/cgi/README.md.

# detect: the target is htdocs/cgibin (detect_target.py refuses the image as CGI-style; expected)
adapter_detect() {
  fb python3 -I harness/adapters/cgi/detect.py "$R" "$C/0_unpack/target.env" 2>&1 | tee -a "$O/0_unpack/detect.log"
  return "${PIPESTATUS[0]}"
}
# harness: CGI front-end (harness/adapters/cgi/cgi_mode.c): request -> CGI variables, argv[0], body on stdin
# (TRIAGE_CGI=1: triage groups crashes by CGI name, last URL part, and also reads Cookie values)
adapter_harness_flags() { echo "HARNESS_CGI=1 TRIAGE_CGI=1"; }
# bootcheck: one CGI request; a CGI answers with a status line or plain headers
BOOT_REQ='POST /authentication.cgi HTTP/1.1\r\nHost: 192.168.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\n\r\n'
BOOT_OK_RE='^(\[RESP\])?(HTTP/1\.[01] |Status:|Content-Type:)'
# layer2: CGI names cgibin answers to + parameter names
adapter_layer2() {
  fb sh -c "cd /work && python3 -I harness/adapters/cgi/routes.py $R $L2/routes.json && python3 -I engine/static_analysis/add_routes.py $L2 $L2/routes.json" \
    2>&1 | tee -a "$O/1_static/layer2.log" | tail -n 2
}
# rctriage: routes from cgibin's argv[0] dispatch (harness/adapters/cgi/cgi_table.py), no config store (CGI variables)
adapter_rctriage() {
  RCT_MODEL_API=none; RCT_MODEL_CFG=; RCT_ROUTE_PREFIX=/
  fb python3 -I harness/adapters/cgi/cgi_table.py "$R$TARGET" "$RT/routes.tsv" > "$O/7_rootcause/routes.log" 2>&1 || true
}
