#!/usr/bin/env python3
"""
Layer 3a - Seed enrichment (strictly offline, ChatAFL-inspired).

Produces an initial VALID seed corpus (one well-formed POST /goform/<Endpoint>
request per endpoint) from Layer-2 grammar.json, covering every goform endpoint
with its real parameter keys and plausible default values.

Local-LLM enrichment via Ollama is OPTIONAL and localhost-only: if `ollama` is
installed and a model answers, its value suggestions are merged in; on ANY
problem (not installed, timeout, bad output) it falls back cleanly to
deterministic templates. No network beyond a local Ollama daemon is ever used.

Usage: python3 -I enrich_seeds.py [grammar.json] [out_seed_dir]
Env:   OLLAMA_MODEL (default qwen2.5-coder:7b)   NO_OLLAMA=1 to force templates
"""
import json, os, sys, re, shutil, subprocess
from urllib.parse import quote_plus

# ---------- deterministic value templates (always available) ----------
def default_value(key):
    k = key.lower()
    rules = [
        (("ssid",), "home_2024"),
        (("wpapsk", "psk", "passwd", "password", "wep_key", "key"), "password123"),
        (("macbind", "macaddr", "mac"), "00:11:22:33:44:55"),
        (("gateway", "dns", "ipaddr", "serverip", "ip"), "192.168.0.1"),
        (("netmask", "mask"), "255.255.255.0"),
        (("timer", "time", "sec", "interval", "day"), "30"),
        (("port",), "8080"),
        (("url", "server"), "http://192.168.0.1/"),
        (("enable", "flag", "en", "status", "switch", "hide"), "1"),
        (("mode", "type", "security"), "0"),
        (("name", "user"), "admin"),
    ]
    for subs, val in rules:
        if any(s in k for s in subs):
            return val
    return "1"

def build_request(url, params, value_map):
    body_parts = []
    for p in params:
        if not p:
            continue
        v = value_map.get(p) or default_value(p)
        body_parts.append(f"{quote_plus(p)}={quote_plus(str(v))}")
    body = "&".join(body_parts)
    req = (
        f"POST {url} HTTP/1.1\r\n"
        f"Host: 192.168.0.1\r\n"
        f"User-Agent: seed/1.0\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body.encode())}\r\n"
        f"Connection: close\r\n"
        f"\r\n"
        f"{body}"
    )
    return req.encode()

# ---------- optional local Ollama enrichment ----------
def ollama_available():
    if os.environ.get("NO_OLLAMA"):
        return False
    if not shutil.which("ollama"):
        return False
    try:
        out = subprocess.run(["ollama", "list"], capture_output=True, timeout=10, text=True)
        return out.returncode == 0 and len(out.stdout.strip().splitlines()) > 1
    except Exception:
        return False

def ollama_values(endpoint, params):
    model = os.environ.get("OLLAMA_MODEL", "qwen2.5-coder:7b")
    keys = ", ".join(params[:40])
    prompt = (
        "You generate realistic DEFAULT values for a home-router web config form.\n"
        f"Endpoint: /goform/{endpoint}\n"
        f"Parameter keys: {keys}\n"
        "Reply with ONLY a compact JSON object mapping each key to a short, valid "
        "value string (no explanation, no code fences)."
    )
    try:
        r = subprocess.run(["ollama", "run", model], input=prompt,
                           capture_output=True, timeout=90, text=True)
        if r.returncode != 0:
            return None
        m = re.search(r"\{.*\}", r.stdout, re.S)
        if not m:
            return None
        d = json.loads(m.group(0))
        return {k: str(v) for k, v in d.items() if isinstance(k, str)}
    except Exception:
        return None

def main():
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    grammar_path = next((a for a in args if a.endswith(".json")), None) or \
        next((p for p in ("grammar.json", "out/grammar.json", "../static_analysis/out/grammar.json")
              if os.path.exists(p)), "../static_analysis/out/grammar.json")
    out_dir = next((a for a in args if not a.endswith(".json")), "seeds")
    os.makedirs(out_dir, exist_ok=True)

    grammar = json.load(open(grammar_path))
    goform = {e: v for e, v in grammar.items()
              if v.get("kind") == "goform" and v.get("url")}

    use_llm = ollama_available()
    mode = f"Ollama ({os.environ.get('OLLAMA_MODEL','qwen2.5-coder:7b')})" if use_llm \
        else "deterministic templates (offline fallback)"
    print(f"[enrich] grammar={grammar_path}  endpoints={len(goform)}  mode={mode}")

    written = 0; llm_hits = 0
    for ep, v in sorted(goform.items()):
        params = v.get("params", [])
        vmap = {}
        if use_llm and params:
            got = ollama_values(ep, params)
            if got:
                vmap = got; llm_hits += 1
        req = build_request(v["url"], params, vmap)
        path = os.path.join(out_dir, f"seed_{ep}.raw")
        with open(path, "wb") as f:
            f.write(req)
        written += 1

    print(f"[enrich] wrote {written} seeds to {out_dir}/"
          + (f"  (LLM-enriched: {llm_hits})" if use_llm else ""))
    # sanity: re-read one and show it
    sample = sorted(os.listdir(out_dir))[0]
    print(f"[enrich] sample {sample}:")
    print("  " + open(os.path.join(out_dir, sample), "rb").read()
          .decode("latin1").replace("\r\n", "\n  ")[:400])

if __name__ == "__main__":
    main()
