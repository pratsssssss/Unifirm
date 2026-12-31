"""Request editing for triage: split a test case into its pipelined HTTP requests (Content-Length framing, as
harness/web_harness/harness.c split_requests() does), read and change form parameters, and rebuild the test case with correct
Content-Length headers."""
import re
import urllib.parse

MAX_SUBREQ = 4


class Req(list):
    """[head, body] plus the original framing, so an unmodified request is rebuilt byte for byte"""
    def __init__(self, head, body, sep=b"", term=True):
        super().__init__([head, body])
        self.orig = (head, body)
        self.sep, self.term = sep, term


def split(blob):
    """-> list of Req [head (request line + headers, without the blank line), body]; the last one also keeps any
    bytes the harness would not deliver (beyond MAX_SUBREQ requests) in .sep"""
    out, pos = [], 0
    while pos < len(blob) and len(out) < MAX_SUBREQ:
        rest = blob[pos:]
        he = rest.find(b"\r\n\r\n")
        if he < 0:
            out.append(Req(rest, b"", term=False))
            pos = len(blob)
            break
        head = rest[:he]
        m = re.search(rb"(?im)^content-length:\s*(\d+)", head)
        cl = int(m.group(1)) if m else 0
        total = he + 4 + cl
        if total <= 0 or total > len(rest):
            total = len(rest)
        q = pos + total
        while q < len(blob) and blob[q:q + 1] in (b"\r", b"\n", b" "):
            q += 1
        out.append(Req(head, rest[he + 4:total], blob[pos + total:q]))
        pos = q
    if not out:
        return [Req(blob, b"", term=False)]
    out[-1].sep += blob[pos:]
    return out


def join(reqs):
    parts = []
    for r in reqs:
        head, body = r[0], r[1]
        orig = getattr(r, "orig", None)
        if orig is None or body != orig[1]:
            if re.search(rb"(?im)^content-length:", head):
                head = re.sub(rb"(?im)^(content-length:[ \t]*)\d+", lambda m: m.group(1) + str(len(body)).encode(), head)
            elif body:
                head += b"\r\nContent-Length: " + str(len(body)).encode()
        term = getattr(r, "term", True) or body
        parts.append(head + (b"\r\n\r\n" if term else b"") + body + getattr(r, "sep", b""))
    return b"".join(parts)


def _pairs(s):
    return [p for p in s.split(b"&")] if s else []


def params(blob):
    """-> list of (sub-request index, 'query'|'body', name, raw value, decoded value)"""
    res = []
    for i, (head, body) in enumerate(split(blob)):
        line = head.split(b"\r\n", 1)[0]
        parts = line.split(b" ")
        if len(parts) > 1 and b"?" in parts[1]:
            for kv in _pairs(parts[1].split(b"?", 1)[1]):
                k, eq, v = kv.partition(b"=")
                if eq and k:
                    res.append((i, "query", k.decode("latin-1"), v, dec(v)))
        for kv in _pairs(body):
            k, eq, v = kv.partition(b"=")
            if eq and k:
                res.append((i, "body", k.decode("latin-1"), v, dec(v)))
    return res


def dec(v):
    return urllib.parse.unquote_to_bytes(v)


def enc(b):
    return urllib.parse.quote_from_bytes(b, safe="").encode()


def _edit(blob, fn):
    """fn(sub, where, list_of_pairs) -> new list of pairs"""
    reqs = split(blob)
    for i, (head, body) in enumerate(reqs):
        lines = head.split(b"\r\n", 1)
        parts = lines[0].split(b" ")
        if len(parts) > 1 and b"?" in parts[1]:
            path, q = parts[1].split(b"?", 1)
            q2 = b"&".join(fn(i, "query", _pairs(q)))
            parts[1] = path + (b"?" + q2 if q2 else b"")
            lines[0] = b" ".join(parts)
            reqs[i][0] = b"\r\n".join(lines)
        if body:
            reqs[i][1] = b"&".join(fn(i, "body", _pairs(body)))
    return join(reqs)


def set_value(blob, name, value_bytes, sub=None):
    """replace the decoded value of every `name` parameter (optionally only in sub-request `sub`)"""
    n = name.encode("latin-1")

    def fn(i, w, pairs):
        out = []
        for kv in pairs:
            k, eq, v = kv.partition(b"=")
            if k == n and eq and (sub is None or sub == i):
                kv = k + b"=" + enc(value_bytes)
            out.append(kv)
        return out
    return _edit(blob, fn)


def drop_param(blob, idx):
    """remove the idx-th parameter (in params() order)"""
    c = [0]

    def fn(i, w, pairs):
        out = []
        for kv in pairs:
            k, eq, v = kv.partition(b"=")
            if eq and k:
                c[0] += 1
                if c[0] - 1 == idx:
                    continue
            out.append(kv)
        return out
    return _edit(blob, fn)


def drop_request(blob, i):
    reqs = split(blob)
    if len(reqs) < 2:
        return blob
    return join(reqs[:i] + reqs[i + 1:])


def strip_cookie(blob):
    reqs = split(blob)
    for r in reqs:
        # Cookie (GoAhead session) and Authorization (HTTP Basic, nvram adapter) are both credentials
        r[0] = b"\r\n".join(l for l in r[0].split(b"\r\n") if not l.lower().startswith((b"cookie:", b"authorization:")))
    return join(reqs)


def endpoint(blob):
    line = split(blob)[0][0].split(b"\r\n", 1)[0].split(b" ")
    return line[1].split(b"?", 1)[0].decode("latin-1") if len(line) > 1 else "?"


def endpoints(blob):
    """endpoint of every request in the test case, in order (as the harness splits them)"""
    out = []
    for head, _ in split(blob):
        line = head.split(b"\r\n", 1)[0].split(b" ")
        ok = len(line) > 1 and line[0].isalpha() and line[0].isupper() and line[1].startswith(b"/")
        out.append(line[1].split(b"?", 1)[0].decode("latin-1") if ok else "?")   # one entry per request
    return out
