/*
 * http_mutator.c - AFL++ custom mutator for the uhttpd network-service target (host side, architecture-neutral).
 *
 * Reads the route model that engine/netsvc/openwrt_model.py made from the firmware (HTTP_GRAMMAR=<.../grammar.txt>):
 *   ubus_prefix <p>  cgi_prefix <p>  static <path>  cgi <path>  luci <path>  ubus <object> <method>  unauth <o> <m>
 * and per call does one of:
 *   - generate a whole request for one route kind (static file, CGI program, LuCI path, ubus JSON-RPC call, ubus
 *     batch, ubus REST call, ubus list), with values from an interesting-value table;
 *   - replace one header value of the current input (long / format / path / number values);
 *   - replace one JSON string or number value of the current body;
 *   - break the body framing (Content-Length / Transfer-Encoding / chunk sizes).
 * AFL++'s own havoc stage still runs (AFL_CUSTOM_MUTATOR_ONLY is not set): this adds structure, it does not
 * replace byte-level mutation. Deterministic given AFL++'s seed (afl_custom_init's seed).
 *
 * Build: cc -O2 -shared -fPIC -o http_mutator.so http_mutator.c   (engine/netsvc/run_netsvc.sh does it)
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXR 1024
#define OUTCAP (1 << 16)

struct state {
  uint64_t rng;
  char *stat[MAXR], *cgi[MAXR], *luci[MAXR], *uobj[MAXR], *umeth[MAXR];
  int nstat, ncgi, nluci, nubus;
  char ubus_prefix[128], cgi_prefix[128];
  uint8_t *out;
};

static uint64_t rnd(struct state *s) {               /* xorshift64* */
  s->rng ^= s->rng >> 12; s->rng ^= s->rng << 25; s->rng ^= s->rng >> 27;
  return s->rng * 0x2545F4914F6CDD1DULL;
}
static unsigned rn(struct state *s, unsigned n) { return n ? (unsigned)(rnd(s) % n) : 0; }

static const char *VALS[] = {
  "", "0", "-1", "1", "65535", "4294967295", "-2147483648", "99999999999999999999", "0x7fffffff", "1e308", "NaN",
  "true", "null", "[]", "{}", "%s%s%s%n", "%x%x%x%x", "../../../../etc/passwd", "..%2f..%2f..%2fetc%2fshadow",
  "/etc/config/rpcd", "'\"`$(id)`;|&", "\\u0000", "%00", "%ff%fe", "\xc3\x28", "a\r\nX-Injected: 1", "*", "?", "#",
  "00000000000000000000000000000000", "ffffffffffffffffffffffffffffffff", "root", "admin", "uci", "session",
};
#define NVALS (sizeof VALS / sizeof VALS[0])

/* a value: from the table, or a long run of one character, or digits */
static int value(struct state *s, char *dst, int cap) {
  unsigned k = rn(s, 10);
  if (k < 6) return snprintf(dst, cap, "%s", VALS[rn(s, NVALS)]);
  if (k < 8) {
    int n = 64 << rn(s, 8);                          /* 64 .. 8192 */
    if (n > cap - 1) n = cap - 1;
    memset(dst, "AaZ%/9"[rn(s, 6)], n); dst[n] = 0;
    return n;
  }
  return snprintf(dst, cap, "%u", (unsigned)rnd(s));
}

static void add_line(struct state *s, const char *kind, const char *a, const char *b) {
  if (!strcmp(kind, "static") && s->nstat < MAXR) s->stat[s->nstat++] = strdup(a);
  else if (!strcmp(kind, "cgi") && s->ncgi < MAXR) s->cgi[s->ncgi++] = strdup(a);
  else if (!strcmp(kind, "luci") && s->nluci < MAXR) s->luci[s->nluci++] = strdup(a);
  else if ((!strcmp(kind, "ubus") || !strcmp(kind, "unauth")) && b && s->nubus < MAXR) {
    s->uobj[s->nubus] = strdup(a); s->umeth[s->nubus++] = strdup(b);
  } else if (!strcmp(kind, "ubus_prefix")) snprintf(s->ubus_prefix, sizeof s->ubus_prefix, "%s", a);
  else if (!strcmp(kind, "cgi_prefix")) snprintf(s->cgi_prefix, sizeof s->cgi_prefix, "%s", a);
}

void *afl_custom_init(void *afl, unsigned int seed) {
  (void)afl;
  struct state *s = calloc(1, sizeof *s);
  if (!s) return NULL;
  s->rng = 0x9E3779B97F4A7C15ULL ^ seed;
  s->out = malloc(OUTCAP);
  snprintf(s->cgi_prefix, sizeof s->cgi_prefix, "/cgi-bin");
  const char *g = getenv("HTTP_GRAMMAR");
  FILE *f = g ? fopen(g, "r") : NULL;
  char line[1024];
  while (f && fgets(line, sizeof line, f)) {
    char *kind = strtok(line, " \t\r\n"), *a = strtok(NULL, " \t\r\n"), *b = strtok(NULL, " \t\r\n");
    if (kind && a) add_line(s, kind, a, b);
  }
  if (f) fclose(f);
  if (!s->nstat) add_line(s, "static", "/", NULL);
  return s;
}

/* ---------------------------------------------------------------- request generation */
static int gen(struct state *s, char *o, int cap) {
  char v1[8200], v2[8200], body[20000];
  const char *ver = rn(s, 8) ? "HTTP/1.1" : (rn(s, 2) ? "HTTP/1.0" : "HTTP/1.2");
  int n = 0, bl = 0;
  unsigned kind = rn(s, s->ubus_prefix[0] && s->nubus ? 6 : 3);
  value(s, v1, sizeof v1); value(s, v2, sizeof v2);
  switch (kind) {
  case 0: {                                           /* static file */
    const char *p = s->stat[rn(s, s->nstat)];
    static const char *M[] = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "DELETE"};
    n = snprintf(o, cap, "%s %s%s%s %s\r\nHost: 192.168.1.1\r\n", M[rn(s, 6)], p, rn(s, 3) ? "" : "?", rn(s, 3) ? "" : v1, ver);
    static const char *H[] = {"Range: bytes=", "If-Modified-Since: ", "If-None-Match: ", "Accept-Encoding: ",
                              "Authorization: Basic ", "Cookie: sysauth_http=", "If-Range: ", "Connection: "};
    for (int i = rn(s, 4); i > 0 && n < cap; i--) n += snprintf(o + n, cap - n, "%s%s\r\n", H[rn(s, 8)], rn(s, 2) ? v1 : v2);
    break;
  }
  case 1: {                                           /* CGI program */
    const char *p = s->ncgi ? s->cgi[rn(s, s->ncgi)] : "/cgi-bin/luci";
    if (rn(s, 2)) {
      bl = snprintf(body, sizeof body, "sessionid=%s&filename=%s&filemode=%s", v1, v2, rn(s, 2) ? "0644" : v1);
    } else {
      bl = snprintf(body, sizeof body, "--b\r\nContent-Disposition: form-data; name=\"%s\"%s\r\n\r\n%s\r\n--b--\r\n",
                    rn(s, 2) ? "sessionid" : v1, rn(s, 2) ? "; filename=\"x\"" : "", v2);
    }
    n = snprintf(o, cap, "POST %s?%s %s\r\nHost: x\r\nContent-Type: %s\r\n", p, v1, ver,
                 bl && body[0] == '-' ? "multipart/form-data; boundary=b" : "application/x-www-form-urlencoded");
    break;
  }
  case 2: {                                           /* LuCI path */
    const char *p = s->nluci ? s->luci[rn(s, s->nluci)] : "admin";
    if (rn(s, 2)) bl = snprintf(body, sizeof body, "luci_username=%s&luci_password=%s", v1, v2);
    n = snprintf(o, cap, "%s %s/luci/%s %s\r\nHost: x\r\nCookie: sysauth_http=%s\r\n", bl ? "POST" : "GET",
                 s->cgi_prefix, p, ver, rn(s, 2) ? v1 : "00000000000000000000000000000000");
    if (bl) n += snprintf(o + n, cap - n, "Content-Type: application/x-www-form-urlencoded\r\n");
    break;
  }
  default: {                                          /* ubus */
    unsigned i = rn(s, s->nubus);
    const char *sid = rn(s, 3) ? "00000000000000000000000000000000" : v2;
    unsigned form = rn(s, 5);
    if (form == 0) bl = snprintf(body, sizeof body, "{\"jsonrpc\":\"2.0\",\"id\":%u,\"method\":\"list\",\"params\":[\"%s\"]}",
                                 rn(s, 100), rn(s, 2) ? s->uobj[i] : "*");
    else if (form == 1)
      bl = snprintf(body, sizeof body, "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"call\",\"params\":[\"%s\",\"%s\",\"%s\",{\"%s\":\"%s\"}]},"
                    "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"list\",\"params\":[\"%s\"]}]",
                    sid, s->uobj[i], s->umeth[i], v1[0] ? "name" : "x", v1, s->uobj[rn(s, s->nubus)]);
    else
      bl = snprintf(body, sizeof body, "{\"jsonrpc\":\"2.0\",\"id\":%s,\"method\":\"%s\",\"params\":[\"%s\",\"%s\",\"%s\",{\"%s\":%s%s%s}]}",
                    rn(s, 4) ? "1" : "null", rn(s, 8) ? "call" : v2, sid, s->uobj[i], s->umeth[i],
                    rn(s, 2) ? "name" : "path", rn(s, 3) ? "\"" : "", v1, rn(s, 3) ? "\"" : "");
    if (form == 4) {
      n = snprintf(o, cap, "POST %s/call/%s %s\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\n",
                   s->ubus_prefix, s->uobj[i], ver, sid);
      bl = snprintf(body, sizeof body, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"%s\",\"params\":{\"%s\":\"%s\"}}", s->umeth[i], "name", v1);
    } else if (form == 3 && rn(s, 2)) {
      n = snprintf(o, cap, "GET %s/%s/%s %s\r\nHost: x\r\n", s->ubus_prefix, rn(s, 2) ? "list" : "subscribe", s->uobj[i], ver);
      bl = 0;
    } else {
      n = snprintf(o, cap, "POST %s %s\r\nHost: x\r\nContent-Type: application/json\r\n", s->ubus_prefix, ver);
    }
  }
  }
  if (n >= cap) n = cap - 1;
  if (bl > (int)sizeof body - 1) bl = (int)sizeof body - 1;
  if (bl) {
    if (rn(s, 6) == 0) n += snprintf(o + n, cap - n, "Transfer-Encoding: chunked\r\n\r\n%x\r\n%.*s\r\n0\r\n\r\n", bl, bl, body);
    else n += snprintf(o + n, cap - n, "Content-Length: %d\r\n\r\n%.*s", rn(s, 8) ? bl : (int)rn(s, 100000) - 1, bl, body);
  } else if (n < cap) {
    n += snprintf(o + n, cap - n, "\r\n");
  }
  return n < cap ? n : cap - 1;
}

/* ---------------------------------------------------------------- in-place field mutations */
static int replace(uint8_t *o, int cap, const uint8_t *in, int len, int a, int b, const char *v, int vl) {
  if (a < 0 || b < a || b > len || a + vl + (len - b) > cap) return -1;
  memcpy(o, in, a); memcpy(o + a, v, vl); memcpy(o + a + vl, in + b, len - b);
  return a + vl + (len - b);
}

static int mutate_header(struct state *s, const uint8_t *in, int len, uint8_t *o, int cap) {
  int starts[64], ns = 0;
  for (int i = 0; i + 1 < len && ns < 64; i++) {
    if (in[i] == '\n' && i + 1 < len && in[i + 1] != '\r' && in[i + 1] != '\n') starts[ns++] = i + 1;
    if (i + 3 < len && !memcmp(in + i, "\r\n\r\n", 4)) break;
  }
  if (!ns) return -1;
  int a = starts[rn(s, ns)], c = a;
  while (c < len && in[c] != ':' && in[c] != '\n') c++;
  if (c >= len || in[c] != ':') return -1;
  int e = c + 1;
  while (e < len && in[e] != '\r' && in[e] != '\n') e++;
  char v[8200];
  v[0] = ' ';
  int vl = 1 + value(s, v + 1, sizeof v - 1);
  return replace(o, cap, in, len, c + 1, e, v, vl);
}

static int mutate_json(struct state *s, const uint8_t *in, int len, uint8_t *o, int cap) {
  int q[256], nq = 0;
  for (int i = 0; i < len && nq < 256; i++) if (in[i] == '"') q[nq++] = i;
  if (nq < 2) return -1;
  int k = (int)rn(s, nq / 2) * 2;
  char v[8200];
  int vl = value(s, v, sizeof v);
  return replace(o, cap, in, len, q[k] + 1, q[k + 1], v, vl);
}

static int mutate_framing(struct state *s, const uint8_t *in, int len, uint8_t *o, int cap) {
  const char *hdr = "Content-Length:";
  for (int i = 0; i + 15 < len; i++) {
    if (!memcmp(in + i, hdr, 15)) {
      int e = i + 15;
      while (e < len && in[e] != '\r' && in[e] != '\n') e++;
      static const char *L[] = {" 0", " -1", " 4294967296", " 65537", " 99999999", " 1", " 0x10", "  12 34"};
      const char *v = L[rn(s, 8)];
      return replace(o, cap, in, len, i + 15, e, v, (int)strlen(v));
    }
  }
  const char *te = "Transfer-Encoding: chunked\r\n";
  for (int i = 0; i + 1 < len; i++) {
    if (in[i] == '\n') {
      if (rn(s, 2)) return replace(o, cap, in, len, i + 1, i + 1, te, (int)strlen(te));
      break;
    }
  }
  return -1;
}

size_t afl_custom_fuzz(void *data, uint8_t *buf, size_t buf_size, uint8_t **out_buf, uint8_t *add_buf,
                       size_t add_buf_size, size_t max_size) {
  struct state *s = data;
  (void)add_buf; (void)add_buf_size;
  int cap = (int)(max_size < OUTCAP ? max_size : OUTCAP), n = -1;
  unsigned op = rn(s, 10);
  if (op < 4 || buf_size == 0) n = gen(s, (char *)s->out, cap);
  else if (op < 7) n = mutate_header(s, buf, (int)buf_size, s->out, cap);
  else if (op < 9) n = mutate_json(s, buf, (int)buf_size, s->out, cap);
  else n = mutate_framing(s, buf, (int)buf_size, s->out, cap);
  if (n < 0) n = gen(s, (char *)s->out, cap);
  *out_buf = s->out;
  return (size_t)n;
}

void afl_custom_deinit(void *data) {
  struct state *s = data;
  if (!s) return;
  for (int i = 0; i < s->nstat; i++) free(s->stat[i]);
  for (int i = 0; i < s->ncgi; i++) free(s->cgi[i]);
  for (int i = 0; i < s->nluci; i++) free(s->luci[i]);
  for (int i = 0; i < s->nubus; i++) { free(s->uobj[i]); free(s->umeth[i]); }
  free(s->out);
  free(s);
}
