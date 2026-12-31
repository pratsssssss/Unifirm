/*
 * reset.c -- P4-only AFL++ helper module (NOT a mutator).
 *
 * Purpose: give every target execution a clean extraction environment.
 * In QEMU mode AFL++ must exec the ARM ELF directly, so a shell wrapper cannot
 * reset state between executions. AFL++ 4.21c calls afl_custom_post_run() after
 * EVERY afl_fsrv_run_target() (src/afl-fuzz-run.c:fuzz_run_target), including
 * calibration and trimming. This module uses that hook to delete everything the
 * target wrote under the reset directory and recreate the empty extraction dir.
 *
 * It defines no afl_custom_fuzz, so it does not mutate anything; AFL++ only
 * warns about the missing symbol and every other custom-mutator path in
 * fuzz_one() is NULL-guarded, so stock mutation is unchanged.
 *
 * Safety (fails closed; afl_custom_init returns NULL and AFL++ refuses to start):
 *   - NONNET_RESET_DIR must be set and strictly BELOW /tmp/ (sandbox tmpfs): "/tmp"
 *     and "/tmp/" themselves, empty/"."/".." components, any ".." substring,
 *     relative paths and paths outside /tmp are rejected (P4.1; P4.0 accepted
 *     "/tmp/" itself, which would also have wiped AFL_TMPDIR);
 *   - if NONNET_RESET_DIR already exists it must be a real directory, not a
 *     symlink (P4.1).
 *   - nftw(FTW_PHYS | FTW_DEPTH | FTW_MOUNT): never follows symlinks and never
 *     crosses into another mount; the reset directory itself is kept.
 *
 * Env:
 *   NONNET_RESET_DIR    directory whose contents are wiped after each run (required)
 *   NONNET_RESET_MKDIR  sub-directory recreated after each wipe (default "x")
 *   NONNET_RESET_STATS  file to write reset counters to at deinit (optional)
 */
#define _XOPEN_SOURCE 700
#include <ftw.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
  char dir[256];
  char mk[512];
  char stats[512];
  unsigned long long resets;
  unsigned long long removed;
  unsigned long long errors;
} reset_t;

static reset_t *g; /* nftw callbacks take no user pointer */

static int rm_cb(const char *path, const struct stat *sb, int flag,
                 struct FTW *ftw) {
  (void)sb;
  if (ftw->level == 0) return 0; /* keep the reset dir itself */
  int rc = (flag == FTW_DP || flag == FTW_D) ? rmdir(path) : unlink(path);
  if (rc == 0) g->removed++; else g->errors++;
  return 0; /* keep walking */
}

/*
 * Accept only an absolute path strictly BELOW /tmp: "/tmp/" followed by one
 * or more components, none of them empty, "." or "..". This rejects "/tmp",
 * "/tmp/", "/tmp//x", "/tmp/.", "/tmp/../etc", anything outside /tmp and
 * relative paths. Any ".." substring is also rejected (P4.0 rule, kept).
 * A trailing "/" after a valid component is allowed ("/tmp/w/").
 */
static int valid_reset_dir(const char *d) {
  if (!d) return 0;
  size_t n = strlen(d);
  if (n < 6 || n >= 200) return 0;
  if (strncmp(d, "/tmp/", 5) != 0) return 0;
  if (strstr(d, "..")) return 0;
  const char *p = d + 5;
  int comps = 0;
  while (*p) {
    const char *q = strchr(p, '/');
    size_t len = q ? (size_t)(q - p) : strlen(p);
    if (len == 0) return 0;                          /* empty component: "//" */
    if (len == 1 && p[0] == '.') return 0;           /* "."  */
    comps++;
    if (!q) break;
    p = q + 1;                                       /* "" here = trailing '/' */
  }
  return comps >= 1;
}

void *afl_custom_init(void *afl, unsigned int seed) {
  (void)afl; (void)seed;
  const char *d = getenv("NONNET_RESET_DIR");
  if (!valid_reset_dir(d)) {
    fprintf(stderr, "[reset] refusing: NONNET_RESET_DIR must be a directory strictly below /tmp/ "
                    "(no empty, '.' or '..' components)\n");
    return NULL;
  }
  /* If it already exists it must be a real directory, never a symlink:
     mkdir(<dir>/x) below would otherwise follow the link. */
  struct stat sb;
  if (lstat(d, &sb) == 0 && !S_ISDIR(sb.st_mode)) {
    fprintf(stderr, "[reset] refusing: NONNET_RESET_DIR exists and is not a real directory\n");
    return NULL;
  }
  reset_t *s = calloc(1, sizeof *s);
  if (!s) return NULL;
  snprintf(s->dir, sizeof s->dir, "%s", d);
  const char *m = getenv("NONNET_RESET_MKDIR");
  snprintf(s->mk, sizeof s->mk, "%s/%s", d, (m && *m && !strchr(m, '/')) ? m : "x");
  const char *st = getenv("NONNET_RESET_STATS");
  if (st) snprintf(s->stats, sizeof s->stats, "%s", st);
  mkdir(s->dir, 0700);
  mkdir(s->mk, 0700);
  g = s;
  return s;
}

void afl_custom_post_run(void *data) {
  reset_t *s = data;
  g = s;
  nftw(s->dir, rm_cb, 32, FTW_PHYS | FTW_DEPTH | FTW_MOUNT);
  mkdir(s->mk, 0700);
  s->resets++;
}

void afl_custom_deinit(void *data) {
  reset_t *s = data;
  if (!s) return;
  if (s->stats[0]) {
    FILE *f = fopen(s->stats, "w");
    if (f) {
      fprintf(f, "resets=%llu\nremoved=%llu\nerrors=%llu\n", s->resets,
              s->removed, s->errors);
      fclose(f);
    }
  }
  free(s);
}
