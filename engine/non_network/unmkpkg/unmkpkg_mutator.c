/*
 * unmkpkg_mutator.c -- Structure-aware AFL++ custom mutator for the GoAhead
 * AC15 `unmkpkg` package format.
 *
 * Authorized academic firmware-fuzzing benchmark. Target: a local ARM32
 * `unmkpkg` utility from the supplied AC15 rootfs, driven under QEMU.
 *
 * Package format (verified in P2)
 * -------------------------------
 *   package := entry{1..16} checksum
 *   entry   := namelen(u32 BE) filesize(u32 BE) name[namelen] content[filesize]
 *   checksum := 4 bytes = the P2 checksum word over the body, little-endian.
 *   There is no magic field and no entry-count field.
 *
 * Checksum (P2)
 * -------------
 *   Sum, modulo 2**32, of the big-endian 32-bit words of the zero-right-padded
 *   body; the stored 4 bytes are that total in big-endian order (which is
 *   identical to "byte-swap the total and store little-endian"). Implemented
 *   here independently of the Python checksum.py but producing identical bytes.
 *
 * Mutation philosophy
 * -------------------
 *   This is NOT "random byte havoc followed by checksum repair". The mutator
 *   parses the package into typed entries, performs STRUCTURE-AWARE edits
 *   (mutate/resize names and contents, add/remove/duplicate/splice entries)
 *   while keeping every namelen/filesize field consistent with the bytes it
 *   describes, then re-serializes and appends a correct checksum. The normal
 *   path therefore always emits a structurally valid package.
 *
 *   Deliberately malformed / boundary inputs (e.g. from AFL++'s own havoc and
 *   splice stages, which still run unless AFL_CUSTOM_MUTATOR_ONLY is set) are
 *   handled without crashing: if an input does not parse, the mutator falls
 *   back to wrapping the raw bytes as a single valid entry. Experimental
 *   boundary cases are kept out of the ordinary structure-preserving path.
 *
 * Determinism
 * -----------
 *   Output is a deterministic function of (init seed, input bytes): the
 *   per-call RNG is seeded from the init seed mixed with an FNV-1a hash of the
 *   input, so the same seed and input always yield the same mutation.
 *
 * API: AFL++ 4.21c custom-mutator C API
 *   afl_custom_init / afl_custom_fuzz / afl_custom_deinit, and (P4.2)
 *   afl_custom_init_trim / afl_custom_trim / afl_custom_post_trim for
 *   structure-aware trimming (see the section near the end of this file).
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#ifndef MAX_ENTRIES
#define MAX_ENTRIES 16u
#endif

/* Growth caps for structure-aware edits (also bounded by AFL's max_size). */
#define MAX_NAME_LEN 256u
#define MAX_CONTENT_LEN 4096u
#define MAX_NEW_CONTENT 64u
#define MAX_NEW_NAME 16u

typedef uint8_t u8;

/* ----------------------------- RNG (xorshift32) --------------------------- */
static uint32_t rng_next(uint32_t *s) {
  uint32_t x = *s ? *s : 0x1234567u;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  return *s = x;
}
static uint32_t rng_below(uint32_t *s, uint32_t n) {
  return n ? (rng_next(s) % n) : 0;
}

/* FNV-1a 32-bit hash of the input, mixed into the seed for per-input
 * determinism. */
static uint32_t fnv1a(const uint8_t *p, size_t n) {
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < n; i++) {
    h ^= p[i];
    h *= 16777619u;
  }
  return h;
}

/* 32-bit avalanche finalizer (Murmur3 fmix32). Mixes the monotonic per-call
 * counter into the RNG seed so successive calls on the same input diverge
 * while the sequence stays reproducible for a fixed (seed, input, call index).
 */
static uint32_t mix32(uint32_t x) {
  x ^= x >> 16;
  x *= 0x7feb352du;
  x ^= x >> 15;
  x *= 0x846ca68bu;
  x ^= x >> 16;
  return x;
}

/* ----------------------------- big-endian u32 ----------------------------- */
static uint32_t rd_be32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static void wr_be32(uint8_t *p, uint32_t v) {
  p[0] = (u8)(v >> 24);
  p[1] = (u8)(v >> 16);
  p[2] = (u8)(v >> 8);
  p[3] = (u8)v;
}

/* P2 checksum: write the 4 trailing checksum bytes for `body`/`body_len`. */
static void checksum_into(const uint8_t *body, size_t body_len, uint8_t out4[4]) {
  uint32_t total = 0;
  for (size_t i = 0; i < body_len; i += 4) {
    uint32_t w = 0;
    for (int j = 0; j < 4; j++) {
      uint8_t b = (i + (size_t)j < body_len) ? body[i + j] : 0u;
      w = (w << 8) | b; /* big-endian word of the zero-padded chunk */
    }
    total += w; /* modulo 2**32 via unsigned wraparound */
  }
  wr_be32(out4, total); /* stored big-endian == P2 appended bytes */
}

/* ------------------------------ parsed package ---------------------------- */
typedef struct {
  uint8_t *name;
  uint8_t *content;
  uint32_t namelen;
  uint32_t filesize;
} ent_t;

typedef struct {
  ent_t e[MAX_ENTRIES];
  size_t n;
} pkg_t;

static void pkg_free(pkg_t *p) {
  for (size_t i = 0; i < p->n; i++) {
    free(p->e[i].name);
    free(p->e[i].content);
  }
  p->n = 0;
}

/* Allocate a buffer of at least 1 byte and copy `n` bytes from src. */
static uint8_t *dup_bytes(const uint8_t *src, uint32_t n) {
  uint8_t *b = (uint8_t *)malloc(n ? n : 1);
  if (!b) return NULL;
  if (n) memcpy(b, src, n);
  return b;
}

/*
 * Parse buf[0..len) into `pkg`. Returns 1 on a clean parse (entries own
 * heap copies, caller must pkg_free), 0 on any structural problem. Bounds are
 * checked with size_t arithmetic that cannot overflow, so adversarial u32
 * length fields can never cause an over-read or over-allocation.
 */
static int pkg_parse(const uint8_t *buf, size_t len, pkg_t *pkg) {
  pkg->n = 0;
  if (len < 4) return 0;             /* no room even for the checksum field */
  size_t body_len = len - 4;         /* trailing 4 bytes are the checksum */
  size_t pos = 0;
  while (pos < body_len) {
    if (pkg->n >= MAX_ENTRIES) {     /* more than 16 entries -> malformed */
      pkg_free(pkg);
      return 0;
    }
    if (body_len - pos < 8) {        /* incomplete entry header */
      pkg_free(pkg);
      return 0;
    }
    uint32_t nl = rd_be32(buf + pos);
    uint32_t fs = rd_be32(buf + pos + 4);
    pos += 8;
    size_t remaining = body_len - pos;
    if ((size_t)nl > remaining) {    /* name overruns body */
      pkg_free(pkg);
      return 0;
    }
    if ((size_t)fs > remaining - (size_t)nl) { /* content overruns body */
      pkg_free(pkg);
      return 0;
    }
    ent_t *e = &pkg->e[pkg->n];
    e->name = dup_bytes(buf + pos, nl);
    e->namelen = nl;
    pos += nl;
    e->content = dup_bytes(buf + pos, fs);
    e->filesize = fs;
    pos += fs;
    if (!e->name || !e->content) {
      free(e->name);
      free(e->content);
      pkg_free(pkg);
      return 0;
    }
    pkg->n++;
  }
  if (pos != body_len || pkg->n == 0) { /* leftover bytes or empty package */
    pkg_free(pkg);
    return 0;
  }
  return 1;
}

/* Total serialized size of a package (body + 4-byte checksum). */
static size_t pkg_size(const pkg_t *p) {
  size_t s = 4;
  for (size_t i = 0; i < p->n; i++)
    s += 8u + p->e[i].namelen + p->e[i].filesize;
  return s;
}

/*
 * Shrink the package in place until it serializes within `max_size`:
 * first trim content bytes of trailing entries, then their names (down to 1
 * byte), then drop trailing entries (never below a single entry). Keeps the
 * structure valid throughout.
 *
 * Returns 1 if the package now fits within `max_size`, 0 if it cannot: the
 * smallest valid package is a single entry with a 1-byte name and no content,
 * i.e. 8 (header) + 1 (name) + 0 (content) + 4 (checksum) = 13 bytes, so any
 * `max_size < 13` is unsatisfiable and the caller must emit no output. No floor
 * is applied here, so pkg_fit never reports success above the caller's limit.
 */
static int pkg_fit(pkg_t *p, size_t max_size) {
  while (pkg_size(p) > max_size) {
    size_t over = pkg_size(p) - max_size;
    ent_t *e = &p->e[p->n - 1];
    if (e->filesize > 0) {
      uint32_t cut = (over < e->filesize) ? (uint32_t)over : e->filesize;
      e->filesize -= cut;
    } else if (e->namelen > 1) {
      uint32_t cut = (over < (e->namelen - 1)) ? (uint32_t)over : (e->namelen - 1);
      e->namelen -= cut;
    } else if (p->n > 1) {
      free(e->name);
      free(e->content);
      p->n--;
    } else {
      break; /* single minimal entry (13 bytes): cannot shrink further */
    }
  }
  return pkg_size(p) <= max_size;
}

/*
 * Serialize `pkg` into *out (grown via realloc), returning the byte length.
 * Appends a correct checksum. Returns 0 on allocation failure.
 */
static size_t pkg_serialize(const pkg_t *p, uint8_t **out, size_t *out_cap) {
  size_t need = pkg_size(p);
  if (*out_cap < need) {
    uint8_t *np = (uint8_t *)realloc(*out, need);
    if (!np) return 0;
    *out = np;
    *out_cap = need;
  }
  uint8_t *w = *out;
  size_t pos = 0;
  for (size_t i = 0; i < p->n; i++) {
    wr_be32(w + pos, p->e[i].namelen);
    wr_be32(w + pos + 4, p->e[i].filesize);
    pos += 8;
    if (p->e[i].namelen) memcpy(w + pos, p->e[i].name, p->e[i].namelen);
    pos += p->e[i].namelen;
    if (p->e[i].filesize) memcpy(w + pos, p->e[i].content, p->e[i].filesize);
    pos += p->e[i].filesize;
  }
  checksum_into(w, pos, w + pos); /* body is [0,pos); checksum follows */
  pos += 4;
  return pos;
}

/* ----------------------------- field edits -------------------------------- */
/* Resize entry `e`'s name to new_len (>=1, <=MAX_NAME_LEN), filling any growth
 * with rng bytes (kept NUL-free to remain a usable name). Returns 1 on ok. */
static int resize_name(ent_t *e, uint32_t new_len, uint32_t *rs) {
  if (new_len < 1) new_len = 1;
  if (new_len > MAX_NAME_LEN) new_len = MAX_NAME_LEN;
  uint8_t *nb = (uint8_t *)realloc(e->name, new_len);
  if (!nb) return 0;
  for (uint32_t i = e->namelen; i < new_len; i++) {
    uint8_t c = (uint8_t)(0x21 + rng_below(rs, 0x5d)); /* printable, non-NUL */
    nb[i] = c;
  }
  e->name = nb;
  e->namelen = new_len;
  return 1;
}

static int resize_content(ent_t *e, uint32_t new_len, uint32_t *rs) {
  if (new_len > MAX_CONTENT_LEN) new_len = MAX_CONTENT_LEN;
  uint8_t *cb = (uint8_t *)realloc(e->content, new_len ? new_len : 1);
  if (!cb) return 0;
  for (uint32_t i = e->filesize; i < new_len; i++)
    cb[i] = (uint8_t)rng_below(rs, 256);
  e->content = cb;
  e->filesize = new_len;
  return 1;
}

/* Insert a small, valid entry at index `idx`. Caller guarantees n<MAX_ENTRIES. */
static int insert_entry(pkg_t *p, size_t idx, uint32_t *rs) {
  if (p->n >= MAX_ENTRIES) return 0;
  if (idx > p->n) idx = p->n;
  uint32_t nl = 1 + rng_below(rs, MAX_NEW_NAME);
  uint32_t fs = rng_below(rs, MAX_NEW_CONTENT + 1);
  uint8_t *name = (uint8_t *)malloc(nl);
  uint8_t *content = (uint8_t *)malloc(fs ? fs : 1);
  if (!name || !content) {
    free(name);
    free(content);
    return 0;
  }
  for (uint32_t i = 0; i < nl; i++)
    name[i] = (uint8_t)(0x61 + rng_below(rs, 26)); /* a-z */
  for (uint32_t i = 0; i < fs; i++)
    content[i] = (uint8_t)rng_below(rs, 256);
  for (size_t i = p->n; i > idx; i--) p->e[i] = p->e[i - 1];
  p->e[idx].name = name;
  p->e[idx].namelen = nl;
  p->e[idx].content = content;
  p->e[idx].filesize = fs;
  p->n++;
  return 1;
}

static void remove_entry(pkg_t *p, size_t idx) {
  if (p->n <= 1 || idx >= p->n) return; /* keep at least one entry */
  free(p->e[idx].name);
  free(p->e[idx].content);
  for (size_t i = idx; i + 1 < p->n; i++) p->e[i] = p->e[i + 1];
  p->n--;
}

/* Duplicate entry `idx` (deep copy). Caller guarantees n<MAX_ENTRIES. */
static int dup_entry(pkg_t *p, size_t idx, uint32_t *rs) {
  if (p->n >= MAX_ENTRIES || idx >= p->n) return 0;
  ent_t src = p->e[idx];
  uint8_t *name = dup_bytes(src.name, src.namelen ? src.namelen : 1);
  uint8_t *content = dup_bytes(src.content, src.filesize ? src.filesize : 1);
  if (!name || !content) {
    free(name);
    free(content);
    return 0;
  }
  size_t at = idx + 1;
  for (size_t i = p->n; i > at; i--) p->e[i] = p->e[i - 1];
  p->e[at].name = name;
  p->e[at].namelen = src.namelen;
  p->e[at].content = content;
  p->e[at].filesize = src.filesize;
  p->n++;
  (void)rs;
  return 1;
}

/* Flip/replace one byte inside a buffer. */
static void poke(uint8_t *buf, uint32_t len, uint32_t *rs) {
  if (!len) return;
  uint32_t idx = rng_below(rs, len);
  switch (rng_below(rs, 3)) {
    case 0: buf[idx] ^= (uint8_t)(1u << rng_below(rs, 8)); break; /* bit flip */
    case 1: buf[idx] = (uint8_t)rng_below(rs, 256); break;        /* random  */
    default:
      buf[idx] = (uint8_t)(buf[idx] + 1 - 2 * (int)rng_below(rs, 2)); break;
  }
}

/* -------------------------- the mutator state ----------------------------- */
typedef struct {
  uint32_t seed;     /* seed from afl_custom_init */
  uint32_t calls;    /* monotonic per-mutator call counter (for diversity) */
  uint8_t *out;      /* reusable output buffer (owned) */
  size_t out_cap;    /* capacity of `out` */
  /* structure-aware trimming state (afl_custom_init_trim/trim/post_trim) */
  pkg_t tp;          /* current accepted package (heap-owned when tp_live) */
  int tp_live;
  uint32_t t_entry;  /* entry whose content is being trimmed */
  uint32_t t_try;    /* candidate content length for that entry */
  int32_t t_step;    /* steps taken */
  int32_t t_max;     /* upper bound announced to AFL++ */
  uint8_t *tbuf;     /* candidate buffer (owned) */
  size_t tbuf_cap;
} mutator_t;

/*
 * Build a guaranteed-valid fallback package that wraps the raw input as the
 * content of a single entry. Used when the input does not parse as a package,
 * so the mutator still emits valid structure. Honors max_size via pkg_fit and
 * returns 0 if no valid package fits (i.e. max_size < 13).
 *
 * The entry's name and content are BORROWED (static name, caller's buf), so
 * pkg_fit must not reach its free-entry branch here: with n == 1 it never does
 * (it only trims filesize/namelen or breaks), so no borrowed pointer is freed.
 */
static size_t emit_fallback(mutator_t *m, const uint8_t *buf, size_t buf_size,
                            size_t max_size, u8 **out_buf) {
  pkg_t p;
  p.n = 1;
  static const uint8_t nm[] = {'s', 'e', 'e', 'd'};
  p.e[0].name = (uint8_t *)nm;
  p.e[0].namelen = 4;
  /* Clamp initial content so pkg_size stays small; pkg_fit trims to max_size. */
  uint32_t fs = (uint32_t)((buf_size < max_size) ? buf_size : max_size);
  p.e[0].content = (uint8_t *)buf; /* borrowed, read-only during serialize */
  p.e[0].filesize = fs;
  if (!pkg_fit(&p, max_size)) return 0; /* cannot fit even a 13-byte package */
  size_t n = pkg_serialize(&p, &m->out, &m->out_cap);
  /* name/content were borrowed (not heap-owned here), so do NOT pkg_free. */
  if (!n) return 0;
  *out_buf = m->out;
  return n;
}

/* ------------------------------- AFL++ API -------------------------------- */
mutator_t *afl_custom_init(void *afl, unsigned int seed) {
  (void)afl;
  mutator_t *m = (mutator_t *)calloc(1, sizeof(mutator_t));
  if (!m) return NULL;
  m->seed = (uint32_t)seed ? (uint32_t)seed : 0xA5A5A5A5u;
  m->calls = 0;
  m->out = NULL;
  m->out_cap = 0;
  return m;
}

size_t afl_custom_fuzz(mutator_t *m, uint8_t *buf, size_t buf_size, u8 **out_buf,
                       uint8_t *add_buf, size_t add_buf_size, size_t max_size) {
  /* Reproducible but per-call-varied RNG state: fixed (seed, input, call
   * index) always yields the same output, while successive calls on the same
   * input diverge via the monotonic counter. No wall-clock / global state. */
  uint32_t rs = m->seed ^ fnv1a(buf, buf_size) ^ mix32(m->calls++);
  if (rs == 0) rs = 0x9e3779b9u;

  pkg_t pkg;
  if (!pkg_parse(buf, buf_size, &pkg)) {
    /* Malformed input: emit a valid single-entry fallback (no crash). */
    size_t n = emit_fallback(m, buf, buf_size, max_size, out_buf);
    if (n) return n;
    /* Cannot fit a valid package in max_size: emit nothing (the documented
     * zero-length "no output" signal). out_buf is set non-NULL so AFL's custom
     * stage skips this call and continues rather than ending early. */
    *out_buf = buf;
    return 0;
  }

  /* Apply 1..4 structure-aware operations. */
  uint32_t ops = 1 + rng_below(&rs, 4);
  for (uint32_t k = 0; k < ops; k++) {
    uint32_t choice = rng_below(&rs, 10);
    size_t idx = pkg.n ? (size_t)rng_below(&rs, (uint32_t)pkg.n) : 0;
    ent_t *e = &pkg.e[idx];
    switch (choice) {
      case 0: /* flip bytes in a name */
      case 1:
        poke(e->name, e->namelen, &rs);
        break;
      case 2: /* flip bytes in content */
      case 3:
        poke(e->content, e->filesize, &rs);
        break;
      case 4: /* resize a name */
        resize_name(e, 1 + rng_below(&rs, MAX_NAME_LEN), &rs);
        break;
      case 5: /* resize content */
        resize_content(e, rng_below(&rs, MAX_CONTENT_LEN + 1), &rs);
        break;
      case 6: /* add an entry */
        if (pkg.n < MAX_ENTRIES) insert_entry(&pkg, idx, &rs);
        break;
      case 7: /* duplicate an entry */
        if (pkg.n < MAX_ENTRIES) dup_entry(&pkg, idx, &rs);
        break;
      case 8: /* remove an entry */
        if (pkg.n > 1) remove_entry(&pkg, idx);
        break;
      case 9: /* structure-aware splice from the add_buf partner */
        if (add_buf && add_buf_size && pkg.n < MAX_ENTRIES) {
          pkg_t other;
          if (pkg_parse(add_buf, add_buf_size, &other)) {
            size_t j = (size_t)rng_below(&rs, (uint32_t)other.n);
            if (insert_entry(&pkg, idx, &rs)) {
              /* overwrite the just-inserted entry with a copy of other.e[j] */
              ent_t *dst = &pkg.e[idx];
              uint8_t *nm = dup_bytes(other.e[j].name,
                                      other.e[j].namelen ? other.e[j].namelen : 1);
              uint8_t *ct = dup_bytes(other.e[j].content,
                                      other.e[j].filesize ? other.e[j].filesize : 1);
              if (nm && ct) {
                free(dst->name);
                free(dst->content);
                dst->name = nm;
                dst->namelen = other.e[j].namelen ? other.e[j].namelen : 1;
                dst->content = ct;
                dst->filesize = other.e[j].filesize;
              } else {
                free(nm);
                free(ct);
              }
            }
            pkg_free(&other);
          }
        }
        break;
      default:
        break;
    }
  }

  /* Ensure the result serializes within AFL's max_size, then emit. If it
   * cannot be made to fit (max_size < 13), emit nothing rather than exceed the
   * caller's limit. */
  if (!pkg_fit(&pkg, max_size)) {
    pkg_free(&pkg);
    *out_buf = buf;
    return 0;
  }
  size_t n = pkg_serialize(&pkg, &m->out, &m->out_cap);
  pkg_free(&pkg);
  if (!n) { /* allocation failure: emit nothing (never exceed max_size) */
    *out_buf = buf;
    return 0;
  }
  *out_buf = m->out;
  return n;
}

/* --------------------- structure-aware trimming (P4.2) --------------------
 *
 * AFL++ 4.21c uses a custom trimmer INSTEAD of its stock trimmer when a loaded
 * mutator exports all three of afl_custom_init_trim / afl_custom_trim /
 * afl_custom_post_trim (src/afl-fuzz-run.c trim_case, src/afl-fuzz-mutators.c
 * trim_case_custom). AFL++ runs each candidate and keeps it only if the
 * coverage-trace hash is unchanged.
 *
 * The stock trimmer deletes byte blocks; deleting an aligned zero word (e.g. a
 * zero filesize field) leaves the P2 checksum valid but breaks the structure
 * (P4.1, run F01-B). This trimmer instead:
 *   - only shrinks file CONTENTS (keeps a prefix); never changes names, name
 *     lengths, the number of entries or their order, so filename-boundary and
 *     other intentional cases are preserved byte for byte;
 *   - re-serializes every candidate with a freshly computed checksum, so every
 *     candidate is checksum-valid AND structurally valid; candidates are never
 *     longer than the input, so max_size is respected;
 *   - does not trim at all (0 steps) inputs that do not parse or whose stored
 *     checksum is wrong: such malformed / checksum-rejection cases (e.g. from
 *     stock havoc in the mixed configuration) are kept exactly as they are.
 * Per entry with content: try length 0; if rejected, try half, and keep
 * halving while AFL++ accepts. Steps announced = sum(2 + floor(log2(len))),
 * an upper bound; post_trim returns the bound early when done.
 */
static int checksum_matches(const uint8_t *buf, size_t len) {
  if (len < 4) return 0;
  uint8_t c[4];
  checksum_into(buf, len - 4, c);
  return memcmp(c, buf + len - 4, 4) == 0;
}

static int32_t floor_log2(uint32_t x) {
  int32_t r = 0;
  while (x > 1) { x >>= 1; r++; }
  return r;
}

static void trim_reset(mutator_t *m) {
  if (m->tp_live) pkg_free(&m->tp);
  m->tp_live = 0;
  m->t_entry = 0;
  m->t_try = 0;
  m->t_step = 0;
  m->t_max = 0;
}

/* Select the next entry (index >= from) that still has content to trim. */
static int trim_select(mutator_t *m, uint32_t from) {
  for (uint32_t e = from; e < (uint32_t)m->tp.n; e++) {
    if (m->tp.e[e].filesize > 0) {
      m->t_entry = e;
      m->t_try = 0;
      return 1;
    }
  }
  return 0;
}

int32_t afl_custom_init_trim(mutator_t *m, uint8_t *buf, size_t buf_size) {
  trim_reset(m);
  if (!checksum_matches(buf, buf_size)) return 0;  /* keep as-is */
  if (!pkg_parse(buf, buf_size, &m->tp)) return 0; /* malformed: keep as-is */
  m->tp_live = 1;
  int32_t steps = 0;
  for (size_t e = 0; e < m->tp.n; e++)
    if (m->tp.e[e].filesize > 0) steps += 2 + floor_log2(m->tp.e[e].filesize);
  if (steps == 0 || !trim_select(m, 0)) { trim_reset(m); return 0; }
  m->t_max = steps;
  return steps;
}

size_t afl_custom_trim(mutator_t *m, uint8_t **out_buf) {
  static uint8_t empty;
  if (!m->tp_live) { *out_buf = &empty; return 0; } /* AFL++ skips 0-length */
  ent_t *e = &m->tp.e[m->t_entry];
  uint32_t saved = e->filesize;
  e->filesize = m->t_try;                /* candidate: keep a content prefix */
  size_t n = pkg_serialize(&m->tp, &m->tbuf, &m->tbuf_cap);
  e->filesize = saved;
  if (!n) { *out_buf = &empty; return 0; }
  *out_buf = m->tbuf;
  return n;
}

int32_t afl_custom_post_trim(mutator_t *m, uint8_t success) {
  if (!m->tp_live) return m->t_max;
  m->t_step++;
  ent_t *e = &m->tp.e[m->t_entry];
  int advance = 0;
  if (success) {
    e->filesize = m->t_try;              /* commit the shorter prefix */
    if (m->t_try == 0) advance = 1;
    else if (m->t_try / 2 == 0) advance = 1;
    else m->t_try /= 2;
  } else if (m->t_try == 0 && e->filesize >= 2) {
    m->t_try = e->filesize / 2;          /* emptying rejected: try half */
  } else {
    advance = 1;                         /* this entry cannot shrink further */
  }
  if (advance && !trim_select(m, m->t_entry + 1)) return m->t_max;
  if (m->t_step >= m->t_max) return m->t_max;
  return m->t_step;
}

void afl_custom_deinit(mutator_t *m) {
  if (!m) return;
  trim_reset(m);
  free(m->tbuf);
  free(m->out);
  free(m);
}
