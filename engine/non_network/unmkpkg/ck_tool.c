/*
 * ck_tool.c -- Direct cross-language harness for the C checksum.
 *
 * Includes the mutator translation unit so it can call the C `checksum_into()`
 * routine directly (it is static), then prints the 4 P2 checksum bytes (hex)
 * for a body read from a file. It compares the C
 * implementation byte-for-byte against both Python implementations, so the C
 * checksum is exercised directly rather than inferred only from target
 * acceptance.
 *
 * Usage: ck_tool <body_file>   (reads the raw body; prints 8 hex chars)
 */

#include <stdio.h>
#include <stdlib.h>

#include "unmkpkg_mutator.c" /* brings in static checksum_into() */

int main(int argc, char **argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: %s <body_file>\n", argv[0]);
    return 2;
  }
  FILE *f = fopen(argv[1], "rb");
  if (!f) { perror("open"); return 1; }
  if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return 1; }
  long sz = ftell(f);
  if (sz < 0) { fclose(f); return 1; }
  rewind(f);
  uint8_t *body = (uint8_t *)malloc((size_t)sz ? (size_t)sz : 1);
  if (!body) { fclose(f); return 1; }
  size_t n = fread(body, 1, (size_t)sz, f);
  fclose(f);

  uint8_t out[4];
  checksum_into(body, n, out);
  printf("%02x%02x%02x%02x\n", out[0], out[1], out[2], out[3]);
  free(body);
  return 0;
}
