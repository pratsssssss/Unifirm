#!/usr/bin/env python3
"""
synth.py - turn a parsed LLM candidate (auth / params / nvram / sequence) into a
raw HTTP request blob the real harness consumes.

Rules mirror the harness semantics (harness/web_harness/harness.c):
  * auth=="cookie"  -> add a `Cookie:` header so the harness replaces it with the
    real primed session token (authenticated path -> form handler runs). auth=="none"
    sends no cookie (pre-auth path, 302 redirect) -- that is what the deterministic
    baseline always does.
  * params + nvram are merged into the urlencoded POST body; the harness seeds its
    GetValue KV from the body, so these become the values the handler reads.
  * a multi-request "sequence" is emitted as back-to-back Content-Length-framed
    requests; the harness splits them and preserves KV across them (SEQ support).
"""
from urllib.parse import quote_plus


def _one_request(url, params, cookie):
    body_parts = []
    for k, v in params.items():
        if k is None:
            continue
        body_parts.append(f"{quote_plus(str(k))}={quote_plus(str(v))}")
    body = "&".join(body_parts).encode()
    hdr = f"POST {url} HTTP/1.1\r\nHost: 192.168.0.1\r\n".encode()
    if cookie:
        hdr += b"Cookie: password=SESSION\r\n"
    hdr += b"User-Agent: llm-enrich/1.0\r\n"
    hdr += b"Content-Type: application/x-www-form-urlencoded\r\n"
    hdr += f"Content-Length: {len(body)}\r\n".encode()
    hdr += b"Connection: keep-alive\r\n\r\n"
    return hdr + body


def synth_requests(candidate, endpoint_url_map, default_endpoint, default_url):
    """Return (blob_bytes, meta). meta describes what was built."""
    auth = str(candidate.get("auth", "none")).lower()
    cookie = auth in ("cookie", "yes", "true", "auth", "authenticated", "1")

    params = {}
    if isinstance(candidate.get("params"), dict):
        params.update({str(k): v for k, v in candidate["params"].items()})
    # NVRAM keys pre-seed the same KV the handler reads -> merge into the body
    if isinstance(candidate.get("nvram"), dict):
        params.update({str(k): v for k, v in candidate["nvram"].items()})

    seq = candidate.get("sequence")
    blobs = []
    used_eps = []
    if isinstance(seq, list) and seq:
        for i, step in enumerate(seq):
            if not isinstance(step, dict):
                continue
            ep = step.get("endpoint", default_endpoint)
            url = endpoint_url_map.get(ep) or (default_url if ep == default_endpoint
                                               else f"/goform/{ep}")
            sp = {}
            if isinstance(step.get("params"), dict):
                sp = {str(k): v for k, v in step["params"].items()}
            # last step also carries the top-level params/nvram if the step is sparse
            if i == len(seq) - 1 and not sp:
                sp = params
            elif i == len(seq) - 1:
                merged = dict(params); merged.update(sp); sp = merged
            blobs.append(_one_request(url, sp or params, cookie))
            used_eps.append(ep)
    if not blobs:
        blobs.append(_one_request(default_url, params, cookie))
        used_eps.append(default_endpoint)

    meta = {"auth": "cookie" if cookie else "none",
            "n_requests": len(blobs),
            "endpoints": used_eps,
            "n_params": len(params)}
    return b"".join(blobs), meta
