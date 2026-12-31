/*
 * mutator_cli.c -- Standalone driver around the real AFL++ custom mutator, so
 * the validation script can run the mutator's genuine output through the ARM32
 * target under QEMU (rather than re-implementing mutation in Python).
 *
 * Usage: mutator_cli <seed.pkg> <out_dir> <count> <afl_seed> [max_size]
 *
 * It calls afl_custom_init(NULL, afl_seed) once, then iteratively mutates:
 * each mutation's output is fed back as the next input, producing a chain of
 * `count` packages written as <out_dir>/mut_000.pkg, mut_001.pkg, ...
 * Because afl_custom_fuzz is deterministic in (seed, input), the whole chain is
 * reproducible.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void *afl_custom_init(void *afl, unsigned int seed);
size_t afl_custom_fuzz(void *data, uint8_t *buf, size_t buf_size,
                       uint8_t **out_buf, uint8_t *add_buf, size_t add_buf_size,
                       size_t max_size);
void afl_custom_deinit(void *data);

int main(int argc, char **argv) {
  if (argc < 5) {
    fprintf(stderr,
            "usage: %s <seed.pkg> <out_dir> <count> <afl_seed> [max_size]\n",
            argv[0]);
    return 2;
  }
  const char *seed_path = argv[1];
  const char *out_dir = argv[2];
  int count = atoi(argv[3]);
  unsigned afl_seed = (unsigned)strtoul(argv[4], NULL, 0);
  size_t max_size = (argc > 5) ? (size_t)strtoul(argv[5], NULL, 0) : 4096;

  FILE *f = fopen(seed_path, "rb");
  if (!f) { perror("open seed"); return 1; }
  fseek(f, 0, SEEK_END);
  long sz = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (sz < 0) { fclose(f); return 1; }

  size_t cap = (size_t)sz > max_size ? (size_t)sz : max_size;
  cap += 16;
  uint8_t *cur = (uint8_t *)malloc(cap ? cap : 1);
  if (!cur) { fclose(f); return 1; }
  size_t curlen = fread(cur, 1, (size_t)sz, f);
  fclose(f);

  void *m = afl_custom_init(NULL, afl_seed);
  if (!m) { free(cur); return 1; }

  int rc = 0;
  for (int i = 0; i < count; i++) {
    uint8_t *out = NULL;
    size_t r = afl_custom_fuzz(m, cur, curlen, &out, NULL, 0, max_size);
    if (r == 0 || !out) { rc = 1; break; }

    char path[1024];
    snprintf(path, sizeof path, "%s/mut_%03d.pkg", out_dir, i);
    FILE *of = fopen(path, "wb");
    if (!of) { perror("write mut"); rc = 1; break; }
    fwrite(out, 1, r, of);
    fclose(of);

    /* Copy out into cur for the next iteration (out is reused by the mutator). */
    if (r > cap) {
      uint8_t *nc = (uint8_t *)realloc(cur, r);
      if (!nc) { rc = 1; break; }
      cur = nc;
      cap = r;
    }
    memcpy(cur, out, r);
    curlen = r;
  }

  afl_custom_deinit(m);
  free(cur);
  return rc;
}
