#!/usr/bin/env python3
"""cgi adapter routes for layer2: the CGI names cgibin answers to, with parameter names.

    python3 -I harness/adapters/cgi/routes.py <rootfs> <routes.json>

Names: htdocs/web/*.cgi and htdocs/*.cgi links to cgibin, plus every "xxx.cgi" string inside cgibin
(some links are made at boot). /HNAP1/ is added when the image has htdocs/HNAP1 (cgi_mode.c maps it
to hnap.cgi). Parameters: names that the web pages send (name="x", x=...) AND that appear as a
string in cgibin, so only keys cgibin can read are kept.
"""
import json
import os
import re
import sys

root, out = sys.argv[1], sys.argv[2]
cgibin = os.path.join(root, "htdocs/cgibin")
blob = open(cgibin, "rb").read()
names = set()
for d in ("htdocs/web", "htdocs"):
    top = os.path.join(root, d)
    if os.path.isdir(top):
        for f in os.listdir(top):
            fp = os.path.join(top, f)
            if f.endswith(".cgi") and os.path.islink(fp) and os.readlink(fp).endswith("cgibin"):
                names.add(f)
names |= {n.decode() for n in re.findall(rb"[\x00/]([a-z][a-z0-9_]{1,40}\.cgi)\x00", blob)}

# parameter names the web UI sends, kept only if cgibin holds the same string
words = set()
PAT = re.compile(rb"""(?:name\s*=\s*["']|[?&]|\b)([A-Za-z_][A-Za-z0-9_]{1,31})\s*=""")
for d in ("htdocs/web", "htdocs/webinc", "htdocs/phplib", "htdocs/web/js"):
    top = os.path.join(root, d)
    for dp, _, fs in os.walk(top):
        for f in fs:
            if f.endswith((".php", ".js", ".html", ".htm")):
                try:
                    words |= {w.decode() for w in PAT.findall(open(os.path.join(dp, f), "rb").read())}
                except OSError:
                    pass
params = sorted(w for w in words if b"\x00" + w.encode() + b"\x00" in blob)[:48]
# conntrack.cgi faults on every request under the harness (cause not found yet), so it would only add noise
SKIP = {"conntrack.cgi"}
rows = [{"name": n, "url": "/" + n, "params": params} for n in sorted(names - SKIP)]
if os.path.isdir(os.path.join(root, "htdocs/HNAP1")):
    rows.append({"name": "HNAP1", "url": "/HNAP1/", "params": []})
json.dump(rows, open(out, "w"), indent=1)
print(f"cgi routes: {len(rows)} CGI names, {len(params)} parameter names -> {out}")
