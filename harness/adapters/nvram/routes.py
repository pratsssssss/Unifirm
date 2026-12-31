#!/usr/bin/env python3
"""nvram adapter routes for layer2 (the handler table is not decoded, so routes come from the image's files).

    python3 -I harness/adapters/nvram/routes.py <rootfs> <routes.json>

1. Every web form in the image's www pages: action URL (apply.cgi?/page.htm ...) + its input names.
2. Every *.cgi name in /usr/sbin/httpd's strings (handlers in httpd's table), no parameters.
"""
import json
import os
import re
import sys

root, out = sys.argv[1], sys.argv[2]
FORM = re.compile(rb"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
ACTION = re.compile(rb"""action\s*=\s*["']?([^"' >]+)""", re.I)
NAME = re.compile(rb"""<(?:input|select|textarea)\b[^>]*?\bname\s*=\s*["']?([A-Za-z_][\w.\-]{0,63})""", re.I)
routes = {}
for d in ("www", "usr/www", "www.eng"):
    top = os.path.join(root, d)
    for dp, _, fs in os.walk(top):
        for f in sorted(fs):
            if not f.lower().endswith((".htm", ".html", ".asp")):
                continue
            try:
                data = open(os.path.join(dp, f), "rb").read()
            except OSError:
                continue
            for attrs, body in FORM.findall(data):
                m = ACTION.search(attrs)
                if not m:
                    continue
                act = m.group(1).decode("latin1").split()[0]
                if act.startswith(("http:", "https:", "javascript:", "#")):
                    continue
                url = act if act.startswith("/") else "/" + act
                params = sorted({x.decode() for x in NAME.findall(body)})
                r = routes.setdefault(url, {"name": url.lstrip("/"), "url": url, "params": []})
                r["params"] = sorted(set(r["params"]) | set(params))[:64]
httpd = os.path.join(root, "usr/sbin/httpd")
if os.path.exists(httpd):
    for n in sorted(set(re.findall(rb"\x00/?([A-Za-z0-9_\-]{2,40}\.cgi)\x00", open(httpd, "rb").read()))):
        url = "/" + n.decode()
        routes.setdefault(url, {"name": n.decode(), "url": url, "params": []})
rows = list(routes.values())[:400]
json.dump(rows, open(out, "w"), indent=1)
print(f"nvram routes: {len(rows)} ({sum(1 for r in rows if r['params'])} with form parameters) -> {out}")
